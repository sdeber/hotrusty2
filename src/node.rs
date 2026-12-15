//! Consensus nodes.
//!
//! * [`Request`] — a proposal request carrying a one-shot result handle.
//! * [`AbstractNode`] — shared running/request state.
//! * [`LeaderNode`] — proposes blocks, collects votes, forms and commits QCs.
//! * [`ReplicaNode`] — receives proposals, votes and tracks confirm QCs.
//!
//! Request results use `tokio::sync::oneshot`; shared mutable state uses `Mutex`.
//!
//! Because Rust traits cannot take `&Arc<Self>`, each node installs a small
//! *handler* object that holds a `Weak` reference back to the node.  That keeps
//! the object graph acyclic (node → request → state machine → handler → weak) so
//! nothing leaks.

use std::collections::VecDeque;
use std::sync::{Arc, Weak};

use tokio::sync::{oneshot, Mutex};
use tokio::task::JoinHandle;
use tokio::time::{interval, Duration, MissedTickBehavior};

use crate::consensus::HotrustyConsensusLayer;
use crate::data::validator::{VoteValidator, VoteValidatorImpl};
use crate::data::validation::{DataType, DataValidationErrorType};
use crate::data::{
    BlockHeader, BlockProposal, BlockProposalResult, QuorumCertificate, Vote,
};
use crate::environment::{NodeEnvironment, ValidatorSet};
use crate::error::{BlockChainError, Result};
use crate::state_machine::{
    BlockProposalContext, BlockProposalEvent, BlockProposalStateMachine, BlockProposalStateHandler,
};

/// A request for a block proposal, with a one-shot result handle.
pub struct Request {
    header: Mutex<BlockHeader>,
    result: Mutex<Option<oneshot::Sender<Option<BlockProposalResult>>>>,
    state_machine: Mutex<Option<Arc<BlockProposalStateMachine>>>,
}

impl Request {
    /// Construct a request for `header`; returns the request and its receiver.
    pub fn new(
        header: BlockHeader,
    ) -> (Arc<Request>, oneshot::Receiver<Option<BlockProposalResult>>) {
        let (tx, rx) = oneshot::channel();
        let request = Arc::new(Request {
            header: Mutex::new(header),
            result: Mutex::new(Some(tx)),
            state_machine: Mutex::new(None),
        });
        (request, rx)
    }

    /// A clone of the block header.
    pub async fn header(&self) -> BlockHeader {
        self.header.lock().await.clone()
    }

    /// Replace the block header.
    pub async fn set_header(&self, header: BlockHeader) {
        *self.header.lock().await = header;
    }

    /// The state machine, if attached.
    pub async fn state_machine(&self) -> Option<Arc<BlockProposalStateMachine>> {
        self.state_machine.lock().await.clone()
    }

    /// Attach a state machine.
    pub async fn set_state_machine(&self, machine: Arc<BlockProposalStateMachine>) {
        *self.state_machine.lock().await = Some(machine);
    }

    /// Close the request with a result (`None` signals failure).
    pub async fn close(&self, result: Option<BlockProposalResult>) {
        if let Some(tx) = self.result.lock().await.take() {
            let _ = tx.send(result);
        }
    }
}

/// Shared running/request state for both node kinds.
pub struct AbstractNode {
    in_progress: Mutex<Option<Arc<Request>>>,
    confirmed: Mutex<Option<Arc<Request>>>,
    running: Mutex<bool>,
}

impl AbstractNode {
    /// Construct the shared state, inheriting a confirmed request if provided.
    pub fn new(prev_confirmed: Option<Arc<Request>>) -> Self {
        AbstractNode {
            in_progress: Mutex::new(None),
            confirmed: Mutex::new(prev_confirmed),
            running: Mutex::new(false),
        }
    }

    /// The request for the confirmed proposal.
    pub async fn request_for_confirmed_proposal(&self) -> Option<Arc<Request>> {
        self.confirmed.lock().await.clone()
    }

    /// Whether the node is running.
    pub async fn is_running(&self) -> bool {
        *self.running.lock().await
    }
}

// ---------------------------------------------------------------------------
// Leader node
// ---------------------------------------------------------------------------

/// The leader node.
pub struct LeaderNode {
    base: Arc<AbstractNode>,
    environment: Arc<dyn NodeEnvironment>,
    validator_set: Arc<dyn ValidatorSet>,
    consensus: Weak<HotrustyConsensusLayer>,
    pending: Mutex<VecDeque<Arc<Request>>>,
    heartbeat_task: Mutex<Option<JoinHandle<()>>>,
    /// Weak self handle used by the state-handler callbacks.
    self_ref: Mutex<Weak<LeaderNode>>,
}

impl LeaderNode {
    /// Construct a leader node.
    pub fn new(
        prev_confirmed: Option<Arc<Request>>,
        environment: Arc<dyn NodeEnvironment>,
        validator_set: Arc<dyn ValidatorSet>,
        consensus: Weak<HotrustyConsensusLayer>,
    ) -> Arc<LeaderNode> {
        Arc::new(LeaderNode {
            base: Arc::new(AbstractNode::new(prev_confirmed)),
            environment,
            validator_set,
            consensus,
            pending: Mutex::new(VecDeque::new()),
            heartbeat_task: Mutex::new(None),
            self_ref: Mutex::new(Weak::new()),
        })
    }

    /// Initialise the weak self-reference (call once after wrapping in `Arc`).
    pub async fn bind_self(self: &Arc<Self>) {
        *self.self_ref.lock().await = Arc::downgrade(self);
    }

    fn consensus(&self) -> Option<Arc<HotrustyConsensusLayer>> {
        self.consensus.upgrade()
    }

    /// The shared base state.
    pub fn base(&self) -> &Arc<AbstractNode> {
        &self.base
    }

    /// Start the node (idempotent).
    pub async fn start(self: &Arc<Self>) {
        {
            let mut running = self.base.running.lock().await;
            if *running {
                return;
            }
            *running = true;
        }
        if let Some(consensus) = self.consensus() {
            consensus.extend_current_view().await;
        }
        let this = Arc::clone(self);
        let handle = tokio::spawn(async move {
            let mut ticker = interval(Duration::from_secs(
                crate::constants::LEADER_HEARTBEAT_INTERVAL_SECONDS,
            ));
            ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                if !this.base.is_running().await {
                    break;
                }
                if this.base.in_progress.lock().await.is_none() {
                    if let Err(e) = this.propose_heartbeat_block().await {
                        log::error!("failed to propose heartbeat block: {e}");
                    }
                }
            }
        });
        *self.heartbeat_task.lock().await = Some(handle);
    }

    /// Stop the node, optionally returning the confirmed request for migration.
    pub async fn stop(&self, migrate_confirmed: bool) -> Option<Arc<Request>> {
        {
            let mut running = self.base.running.lock().await;
            if !*running {
                return None;
            }
            *running = false;
        }
        if let Some(consensus) = self.consensus() {
            consensus.end_current_view().await;
        }
        if let Some(handle) = self.heartbeat_task.lock().await.take() {
            handle.abort();
        }
        if let Some(request) = self.base.in_progress.lock().await.take() {
            request.close(None).await;
        }
        let pending: Vec<_> = self.pending.lock().await.drain(..).collect();
        for request in pending {
            request.close(None).await;
        }
        let confirmed = self.base.confirmed.lock().await.take();
        match confirmed {
            Some(request) if migrate_confirmed => Some(request),
            Some(request) => {
                request.close(None).await;
                None
            }
            None => None,
        }
    }

    /// Propose a new block, returning the receiver for the committed result.
    pub async fn propose_new_block(
        self: &Arc<Self>,
        payload_digest: impl Into<String>,
        commit_immediately: bool,
    ) -> Option<oneshot::Receiver<Option<BlockProposalResult>>> {
        if !self.base.is_running().await {
            return None;
        }
        let payload_digest = payload_digest.into();
        let mut header = BlockHeader::new();
        header.payload_digest = payload_digest.clone();
        header.is_business = commit_immediately;
        let (request, receiver) = Request::new(header);
        self.pending.lock().await.push_back(request);
        if commit_immediately {
            let mut commit_header = BlockHeader::new();
            commit_header.payload_digest = format!("commit: {}", payload_digest);
            let (commit_request, _commit_rx) = Request::new(commit_header);
            self.pending.lock().await.push_back(commit_request);
        }
        self.drive_next_proposal().await;
        Some(receiver)
    }

    async fn propose_heartbeat_block(self: &Arc<Self>) -> Result<()> {
        let consensus = match self.consensus() {
            Some(c) => c,
            None => return Ok(()),
        };
        let high_qc = consensus.get_high_qc().await.unwrap_or_default();
        let payload = format!(
            "heartbeat_{}",
            crate::crypto::sha256_hex(&high_qc.to_json_string())
        );
        let _ = self.propose_new_block(payload, false).await;
        Ok(())
    }

    async fn drive_next_proposal(self: &Arc<Self>) {
        if !self.base.is_running().await {
            return;
        }
        if self.base.in_progress.lock().await.is_some() {
            return;
        }
        let request = match self.pending.lock().await.pop_front() {
            Some(r) => r,
            None => return,
        };
        let consensus = match self.consensus() {
            Some(c) => c,
            None => {
                self.pending.lock().await.push_front(request);
                return;
            }
        };
        let current_view = consensus.current_view_number().await;
        if !consensus.am_i_leader().await {
            log::info!("not the leader in view {current_view}; stopping the view");
            consensus.stop_current_view().await;
            self.pending.lock().await.push_front(request);
            return;
        }
        match self.build_and_broadcast(request, current_view, &consensus).await {
            Ok(request) => {
                *self.base.in_progress.lock().await = Some(request);
            }
            Err(e) => log::error!("failed to propose a new block: {e}"),
        }
    }

    async fn build_and_broadcast(
        self: &Arc<Self>,
        request: Arc<Request>,
        current_view: i64,
        consensus: &Arc<HotrustyConsensusLayer>,
    ) -> Result<Arc<Request>> {
        let header = request.header().await;
        let mut proposal = BlockProposal::new(
            header,
            self.validator_set.validator_ids().into_iter().collect(),
        );
        let high_qc = consensus.get_high_qc().await.unwrap_or_default();
        proposal.block_header.populate_justification(
            &high_qc,
            current_view,
            self.environment.node_id(),
        )?;
        proposal.sign(self.environment.key_pair())?;

        let handler: Arc<dyn BlockProposalStateHandler> =
            Arc::new(LeaderHandler { node: Arc::downgrade(self) });
        let machine = BlockProposalStateMachine::build(
            handler,
            proposal.clone(),
            Arc::clone(&self.validator_set),
            self.environment.byzantine_generals(),
        );
        request.set_state_machine(Arc::clone(&machine)).await;

        // The request must be recorded as in-progress *before* the Propose event
        // fires, because the resulting vote (and any replica votes that race in)
        // resolve the proposal through `in_progress`.
        *self.base.in_progress.lock().await = Some(Arc::clone(&request));

        let mut context = BlockProposalContext::new();
        context.event = Some(BlockProposalEvent::Propose);
        context.proposal = Some(proposal.clone());
        if let Err(e) = machine.fire_event(context).await {
            // Roll back the in-progress record so a later proposal can proceed.
            *self.base.in_progress.lock().await = None;
            return Err(e);
        }

        let vote = Vote::create(
            &proposal,
            self.environment.node_id(),
            self.environment.key_pair(),
        )?;
        self.on_vote(vote).await?;
        Ok(request)
    }

    /// Accept a vote.
    pub async fn on_vote(self: &Arc<Self>, vote: Vote) -> Result<()> {
        let request = self
            .base
            .in_progress
            .lock()
            .await
            .clone()
            .ok_or_else(|| BlockChainError::io_msg("no in-progress proposal to vote on"))?;
        let machine = request
            .state_machine()
            .await
            .ok_or_else(|| BlockChainError::io_msg("in-progress proposal has no state machine"))?;
        let header = machine.block_header().await;
        let validators = self.validator_set.validators();
        let validator = VoteValidatorImpl::new(&header, &validators);
        validator.validate(&vote)?;

        let mut context = BlockProposalContext::new();
        context.event = Some(BlockProposalEvent::Vote);
        context.vote = Some(vote);
        machine.fire_event(context).await
    }

    /// Confirm a block after its QC is formed.
    async fn confirm_block(self: &Arc<Self>, confirm_qc: QuorumCertificate) -> Result<()> {
        if self.base.is_running().await == false {
            return Ok(());
        }
        let previous = self.base.confirmed.lock().await.clone();
        if let Some(previous) = previous {
            if let Some(machine) = previous.state_machine().await {
                let mut context = BlockProposalContext::new();
                context.event = Some(BlockProposalEvent::Commit);
                context.commit_qc = Some(confirm_qc.clone());
                machine.fire(BlockProposalEvent::Commit, context).await?;
            }
        }
        {
            let mut in_progress = self.base.in_progress.lock().await;
            let mut confirmed = self.base.confirmed.lock().await;
            *confirmed = in_progress.take();
        }
        if let Some(consensus) = self.consensus() {
            consensus.update_high_qc_and_enter_new_view(confirm_qc).await;
        }
        self.drive_next_proposal().await;
        Ok(())
    }
}

/// The state-handler shim for a leader node.
struct LeaderHandler {
    node: Weak<LeaderNode>,
}

#[async_trait::async_trait]
impl BlockProposalStateHandler for LeaderHandler {
    async fn on_block_proposed(
        &self,
        _state_machine: &BlockProposalStateMachine,
        proposal: &BlockProposal,
    ) -> Result<()> {
        let node = match self.node.upgrade() {
            Some(n) => n,
            None => return Ok(()),
        };
        if let Some(consensus) = node.consensus() {
            let _ = consensus
                .rpc()
                .propose_block_to_replicas(
                    &node.validator_set.validators(),
                    proposal,
                    node.environment.node_id(),
                )
                .await;
        }
        if let Some(consensus) = node.consensus() {
            consensus.extend_current_view().await;
        }
        Ok(())
    }

    async fn on_block_voted(
        &self,
        state_machine: &BlockProposalStateMachine,
        _vote: &Vote,
    ) -> Result<()> {
        let node = match self.node.upgrade() {
            Some(n) => n,
            None => return Ok(()),
        };
        if let Some(consensus) = node.consensus() {
            let header = state_machine.block_header().await;
            consensus.lock_qc(&header.justify_qc).await?;
            consensus.extend_current_view().await;
        }
        Ok(())
    }

    async fn on_block_confirmed(
        &self,
        _state_machine: &BlockProposalStateMachine,
        confirm_qc: &QuorumCertificate,
    ) -> Result<()> {
        let node = match self.node.upgrade() {
            Some(n) => n,
            None => return Ok(()),
        };
        if let Some(consensus) = node.consensus() {
            consensus.extend_current_view().await;
            let destinations = node.environment.all_entries();
            let _ = consensus
                .rpc()
                .broadcast_qc(&destinations, confirm_qc, node.environment.node_id())
                .await;
        }
        node.confirm_block(confirm_qc.clone()).await
    }

    async fn on_block_committed(
        &self,
        _state_machine: &BlockProposalStateMachine,
        _commit_qc: &QuorumCertificate,
    ) -> Result<()> {
        let node = match self.node.upgrade() {
            Some(n) => n,
            None => return Ok(()),
        };
        let request = match node.base.confirmed.lock().await.clone() {
            Some(r) => r,
            None => return Ok(()),
        };
        let proposal = match request.state_machine().await {
            Some(machine) => machine.block_proposal().await,
            None => return Ok(()),
        };
        let result = BlockProposalResult {
            block_header: Some(proposal.block_header.clone()),
            confirm_qc: proposal.confirm_qc.clone(),
            commit_qc: proposal.commit_qc.clone(),
        };
        request.close(Some(result.clone())).await;
        if let Some(consensus) = node.consensus() {
            consensus.dump_committed_block(&result)?;
            let destinations = node.environment.all_entries();
            let _ = consensus
                .rpc()
                .publish_block_to_nodes(&destinations, &result, node.environment.node_id())
                .await;
        }
        Ok(())
    }

    async fn on_block_failed(
        &self,
        _state_machine: &BlockProposalStateMachine,
        proposal: &BlockProposal,
    ) -> Result<()> {
        let node = match self.node.upgrade() {
            Some(n) => n,
            None => return Ok(()),
        };
        let in_progress = node.base.in_progress.lock().await.clone();
        if let Some(request) = in_progress {
            let header = request.header().await;
            if header.block_id == proposal.block_header.block_id {
                request.close(None).await;
                if let Some(consensus) = node.consensus() {
                    consensus
                        .catchup_to_view(proposal.block_header.view_number)
                        .await?;
                }
                node.drive_next_proposal().await;
                return Ok(());
            }
        }
        let confirmed = node.base.confirmed.lock().await.clone();
        if let Some(request) = confirmed {
            let header = request.header().await;
            if header.block_id == proposal.block_header.block_id {
                log::error!(
                    "the confirmed block failed to commit: {}",
                    proposal.to_json_string()
                );
                request.close(None).await;
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Replica node
// ---------------------------------------------------------------------------

/// The replica node.
pub struct ReplicaNode {
    base: Arc<AbstractNode>,
    environment: Arc<dyn NodeEnvironment>,
    consensus: Weak<HotrustyConsensusLayer>,
    self_ref: Mutex<Weak<ReplicaNode>>,
}

impl ReplicaNode {
    /// Construct a replica node.
    pub fn new(
        prev_confirmed: Option<Arc<Request>>,
        environment: Arc<dyn NodeEnvironment>,
        consensus: Weak<HotrustyConsensusLayer>,
    ) -> Arc<ReplicaNode> {
        Arc::new(ReplicaNode {
            base: Arc::new(AbstractNode::new(prev_confirmed)),
            environment,
            consensus,
            self_ref: Mutex::new(Weak::new()),
        })
    }

    /// Initialise the weak self-reference (call once after wrapping in `Arc`).
    pub async fn bind_self(self: &Arc<Self>) {
        *self.self_ref.lock().await = Arc::downgrade(self);
    }

    fn consensus(&self) -> Option<Arc<HotrustyConsensusLayer>> {
        self.consensus.upgrade()
    }

    /// The shared base state.
    pub fn base(&self) -> &Arc<AbstractNode> {
        &self.base
    }

    /// Start the node (idempotent).
    pub async fn start(&self) {
        {
            let mut running = self.base.running.lock().await;
            if *running {
                return;
            }
            *running = true;
        }
        if let Some(consensus) = self.consensus() {
            consensus.extend_current_view().await;
        }
    }

    /// Stop the node, optionally returning the confirmed request for migration.
    pub async fn stop(&self, migrate_confirmed: bool) -> Option<Arc<Request>> {
        {
            let mut running = self.base.running.lock().await;
            if !*running {
                return None;
            }
            *running = false;
        }
        if let Some(consensus) = self.consensus() {
            consensus.end_current_view().await;
        }
        let confirmed = self.base.confirmed.lock().await.take();
        match confirmed {
            Some(request) if migrate_confirmed => Some(request),
            Some(request) => {
                request.close(None).await;
                None
            }
            None => None,
        }
    }

    /// Process a proposal from the leader.
    pub async fn process_block_proposal(
        self: &Arc<Self>,
        proposal: BlockProposal,
    ) -> Result<()> {
        if !self.base.is_running().await {
            return Ok(());
        }
        let consensus = match self.consensus() {
            Some(c) => c,
            None => return Err(BlockChainError::io_msg("consensus layer is gone")),
        };
        let current_view = consensus.current_view_number().await;
        if proposal.block_header.view_number > current_view {
            consensus
                .catchup_to_view(proposal.block_header.view_number)
                .await?;
        }
        if self.base.in_progress.lock().await.is_some() {
            log::warn!("an in-progress proposal exists; abandoning it");
        }
        let (request, _rx) = Request::new(proposal.block_header.clone());
        let handler: Arc<dyn BlockProposalStateHandler> =
            Arc::new(ReplicaHandler { node: Arc::downgrade(self) });
        let machine = BlockProposalStateMachine::build(
            handler,
            proposal.clone(),
            consensus.validator_set(),
            self.environment.byzantine_generals(),
        );
        request.set_state_machine(Arc::clone(&machine)).await;
        *self.base.in_progress.lock().await = Some(request);

        let mut context = BlockProposalContext::new();
        context.event = Some(BlockProposalEvent::Propose);
        context.proposal = Some(proposal);
        machine.fire_event(context).await
    }

    /// Update the state machine when a confirm QC arrives.
    pub async fn on_confirm_qc(self: &Arc<Self>, confirm_qc: QuorumCertificate) -> Result<()> {
        if !self.base.is_running().await {
            return Ok(());
        }
        let request = match self.base.in_progress.lock().await.clone() {
            Some(r) => r,
            None => {
                log::error!("cannot confirm: no in-progress proposal");
                return Ok(());
            }
        };
        let header = request.header().await;
        if header.block_id != confirm_qc.block_id {
            log::error!("the block id does not match");
            return Ok(());
        }
        let machine = request
            .state_machine()
            .await
            .ok_or_else(|| BlockChainError::io_msg("in-progress proposal has no state machine"))?;
        let mut context = BlockProposalContext::new();
        context.event = Some(BlockProposalEvent::FormQuorum);
        context.confirm_qc = Some(confirm_qc);
        machine.fire_event(context).await
    }

    /// Vote for the in-progress proposal, as invoked by the consensus layer.
    pub async fn process_pending_vote(self: &Arc<Self>) -> Result<()> {
        self.vote_for_proposal().await
    }

    /// Vote for the in-progress proposal.
    async fn vote_for_proposal(self: &Arc<Self>) -> Result<()> {
        if !self.base.is_running().await {
            return Ok(());
        }
        let request = match self.base.in_progress.lock().await.clone() {
            Some(r) => r,
            None => {
                log::error!("cannot vote: no in-progress proposal");
                return Ok(());
            }
        };
        let machine = request
            .state_machine()
            .await
            .ok_or_else(|| BlockChainError::io_msg("in-progress proposal has no state machine"))?;
        let proposal = machine.block_proposal().await;
        let consensus = match self.consensus() {
            Some(c) => c,
            None => return Err(BlockChainError::io_msg("consensus layer is gone")),
        };
        if !consensus.is_safe_to_vote(&proposal).await? {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Vote,
                DataValidationErrorType::InvalidViewNumber,
                "Unable to vote because the view number of the vote is less than or equal to the view of the locked block",
            ));
        }
        let vote = Vote::create(
            &proposal,
            self.environment.node_id(),
            self.environment.key_pair(),
        )?;
        let mut context = BlockProposalContext::new();
        context.event = Some(BlockProposalEvent::Vote);
        context.vote = Some(vote);
        machine.fire_event(context).await
    }
}

/// The state-handler shim for a replica node.
struct ReplicaHandler {
    node: Weak<ReplicaNode>,
}

#[async_trait::async_trait]
impl BlockProposalStateHandler for ReplicaHandler {
    async fn on_block_proposed(
        &self,
        _state_machine: &BlockProposalStateMachine,
        _proposal: &BlockProposal,
    ) -> Result<()> {
        let node = match self.node.upgrade() {
            Some(n) => n,
            None => return Ok(()),
        };
        if let Some(consensus) = node.consensus() {
            consensus.extend_current_view().await;
        }
        node.vote_for_proposal().await
    }

    async fn on_block_voted(
        &self,
        state_machine: &BlockProposalStateMachine,
        vote: &Vote,
    ) -> Result<()> {
        let node = match self.node.upgrade() {
            Some(n) => n,
            None => return Ok(()),
        };
        if let Some(consensus) = node.consensus() {
            let leader = consensus
                .current_leader()
                .await
                .ok_or_else(|| BlockChainError::io_msg("no current leader to send the vote to"))?;
            let _ = consensus
                .rpc()
                .send_vote_to_leader(&leader, vote, node.environment.node_id())
                .await;
            let header = state_machine.block_header().await;
            consensus.lock_qc(&header.justify_qc).await?;
        }
        Ok(())
    }

    async fn on_block_confirmed(
        &self,
        _state_machine: &BlockProposalStateMachine,
        confirm_qc: &QuorumCertificate,
    ) -> Result<()> {
        let node = match self.node.upgrade() {
            Some(n) => n,
            None => return Ok(()),
        };
        let previous = node.base.confirmed.lock().await.clone();
        if let Some(previous) = previous {
            if let Some(machine) = previous.state_machine().await {
                let mut context = BlockProposalContext::new();
                context.event = Some(BlockProposalEvent::Commit);
                context.commit_qc = Some(confirm_qc.clone());
                machine.fire(BlockProposalEvent::Commit, context).await?;
            }
        }
        {
            let mut in_progress = node.base.in_progress.lock().await;
            let mut confirmed = node.base.confirmed.lock().await;
            *confirmed = in_progress.take();
        }
        Ok(())
    }

    async fn on_block_committed(
        &self,
        _state_machine: &BlockProposalStateMachine,
        _commit_qc: &QuorumCertificate,
    ) -> Result<()> {
        let node = match self.node.upgrade() {
            Some(n) => n,
            None => return Ok(()),
        };
        let request = match node.base.confirmed.lock().await.clone() {
            Some(r) => r,
            None => return Ok(()),
        };
        let proposal = match request.state_machine().await {
            Some(machine) => machine.block_proposal().await,
            None => return Ok(()),
        };
        let result = BlockProposalResult {
            block_header: Some(proposal.block_header.clone()),
            confirm_qc: proposal.confirm_qc.clone(),
            commit_qc: proposal.commit_qc.clone(),
        };
        request.close(Some(result.clone())).await;
        if let Some(consensus) = node.consensus() {
            consensus.dump_committed_block(&result)?;
        }
        log::info!(
            "replica: committed block {}",
            proposal.block_header.block_id
        );
        Ok(())
    }

    async fn on_block_failed(
        &self,
        _state_machine: &BlockProposalStateMachine,
        _proposal: &BlockProposal,
    ) -> Result<()> {
        Ok(())
    }
}
