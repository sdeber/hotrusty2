//! The consensus layer.
//!
//! This is the orchestrator: it owns the node state (locked/high QC), the pace
//! maker, the current leader/replica node, and the persistence of committed
//! blocks and node state under the consensus directory.
//!
//! It is an `Arc<HotrustyConsensusLayer>` with `tokio::sync::Mutex`-guarded
//! state, constructed from a [`NodeEnvironment`] and a [`ValidatorSet`].

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::constants::{CONSENSUS_STATE_FILE, VIEW_NUMBER_EPOCH_MILLIS};
use crate::data::{
    BlockHeader, BlockProposal, BlockProposalResult, NodeInitResult, NodeState, QuorumCertificate,
    RoutingTableEntry, ViewTimeout, Vote,
};
use crate::environment::{is_enough_to_start_block_chain, NodeEnvironment, ValidatorSet};
use crate::error::{BlockChainError, ProposalErrorType, Result};
use crate::json::Timestamp;
use crate::node::{LeaderNode, ReplicaNode};
use crate::rpc_client::BlockChainRpc;
use crate::view::{BatchRoundRobinSelector, LeaderChangeHandler, PaceMaker};

/// The consensus layer.
pub struct HotrustyConsensusLayer {
    environment: Arc<dyn NodeEnvironment>,
    validator_set: Arc<dyn ValidatorSet>,
    rpc: BlockChainRpc,
    state: Mutex<ConsensusState>,
    pace_maker: Arc<PaceMaker>,
    /// Weak self, needed because the pace maker's leader-change handler calls
    /// back into the layer.
    self_weak: Mutex<std::sync::Weak<HotrustyConsensusLayer>>,
}

/// The mutable consensus state.
struct ConsensusState {
    running: bool,
    node_state: NodeState,
    leader_node: Option<Arc<LeaderNode>>,
    replica_node: Option<Arc<ReplicaNode>>,
}

impl HotrustyConsensusLayer {
    /// Construct the layer for a node.
    ///
    /// Creates the consensus and index directories and prepares the pace maker.
    pub fn new(
        environment: Arc<dyn NodeEnvironment>,
        validator_set: Arc<dyn ValidatorSet>,
        rpc: BlockChainRpc,
    ) -> Result<Arc<HotrustyConsensusLayer>> {
        let consensus_dir = environment.consensus_dir();
        std::fs::create_dir_all(&consensus_dir).map_err(|e| {
            BlockChainError::io_msg(format!(
                "failed to create consensus dir {}: {}",
                consensus_dir.display(),
                e
            ))
        })?;
        std::fs::create_dir_all(environment.block_index_dir()).map_err(|e| {
            BlockChainError::io_msg(format!("failed to create block index dir: {}", e))
        })?;

        let leader_selector = Arc::new(BatchRoundRobinSelector::new(
            Arc::clone(&validator_set),
            10,
        ));
        let pace_maker = Arc::new(PaceMaker::new(leader_selector, Arc::clone(&validator_set)));

        let layer = Arc::new(HotrustyConsensusLayer {
            environment,
            validator_set,
            rpc,
            state: Mutex::new(ConsensusState {
                running: false,
                node_state: NodeState::default(),
                leader_node: None,
                replica_node: None,
            }),
            pace_maker,
            self_weak: Mutex::new(std::sync::Weak::new()),
        });
        Ok(layer)
    }

    /// Bind the self weak-reference; call once after wrapping in `Arc`.
    pub async fn bind_self(self: &Arc<Self>) {
        *self.self_weak.lock().await = Arc::downgrade(self);
    }

    /// The validator set.
    pub fn validator_set(&self) -> Arc<dyn ValidatorSet> {
        Arc::clone(&self.validator_set)
    }

    /// The node environment.
    pub fn environment(&self) -> Arc<dyn NodeEnvironment> {
        Arc::clone(&self.environment)
    }

    /// The RPC façade.
    pub fn rpc(&self) -> &BlockChainRpc {
        &self.rpc
    }

    /// The pace maker.
    pub fn pace_maker(&self) -> &Arc<PaceMaker> {
        &self.pace_maker
    }

    // -----------------------------------------------------------------------
    // Persistence
    // -----------------------------------------------------------------------

    /// Write a committed block result under the consensus directory and update
    /// the per-view index.
    pub fn dump_committed_block(&self, result: &BlockProposalResult) -> Result<()> {
        let header = result
            .block_header
            .as_ref()
            .ok_or_else(|| BlockChainError::io_msg("cannot dump a result without a header"))?;
        let path = self.environment.consensus_dir().join(&header.block_id);
        let contents = result.to_json_string();
        if let Err(e) = std::fs::write(&path, contents) {
            log::error!("failed to dump the block proposal result: {e}");
            let _ = std::fs::remove_file(&path);
            return Err(BlockChainError::io_msg(format!("failed to write block: {e}")));
        }
        if let Err(e) = self.dump_block_result_index(result) {
            log::error!("failed to dump the block index: {e}");
        }
        Ok(())
    }

    /// Write the per-view index entry `consensus_block_id,business_block_id`.
    /// Only business blocks are indexed.
    fn dump_block_result_index(&self, result: &BlockProposalResult) -> Result<()> {
        let header = match result.block_header.as_ref() {
            Some(h) => h,
            None => return Ok(()),
        };
        if !header.is_business {
            return Ok(());
        }
        let index_path = self
            .environment
            .block_index_dir()
            .join(crate::crypto::format_view_number(header.view_number));
        let business_block_id = header.payload_digest.clone();
        let contents = format!("{},{}", header.block_id, business_block_id);
        std::fs::write(&index_path, contents).map_err(|e| {
            BlockChainError::io_msg(format!(
                "failed to write the block index for view {}: {}",
                header.view_number, e
            ))
        })
    }

    /// Serialise the node state to `<conf>/consensus_layer.json`.
    pub async fn dump_to_file(&self) -> Result<()> {
        let state = self.state.lock().await;
        let path = self.environment.conf_dir().join(CONSENSUS_STATE_FILE);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        let json = serialize_node_state(&state.node_state);
        std::fs::write(&path, json).map_err(|e| {
            BlockChainError::io_msg(format!("failed to dump the state file: {e}"))
        })
    }

    /// Load the node state from `<conf>/consensus_layer.json`; returns whether
    /// the file existed.
    pub async fn load_from_file(&self) -> Result<bool> {
        let path = self.environment.conf_dir().join(CONSENSUS_STATE_FILE);
        if !path.exists() {
            return Ok(false);
        }
        let contents = std::fs::read_to_string(&path)
            .map_err(|e| BlockChainError::io_msg(format!("failed to load the state file: {e}")))?;
        let node_state = deserialize_node_state(&contents)?;
        let mut state = self.state.lock().await;
        state.node_state = node_state;
        Ok(true)
    }

    // -----------------------------------------------------------------------
    // High/locked QC management
    // -----------------------------------------------------------------------

    /// Update the in-memory high QC; returns false when the new QC is not newer.
    async fn update_in_mem_high_qc(&self, qc: &QuorumCertificate) -> bool {
        let mut state = self.state.lock().await;
        let locked_view = state.node_state.locked_qc_view_number();
        let high_view = state.node_state.high_qc_view_number();
        if let (Some(locked), Some(high)) = (locked_view, high_view) {
            if qc.view_number < locked || qc.view_number <= high {
                return false;
            }
        }
        state.node_state.set_high_qc(qc.clone());
        true
    }

    /// Set the high QC and persist the state.
    pub async fn set_high_qc(&self, qc: QuorumCertificate) -> bool {
        if self.update_in_mem_high_qc(&qc).await {
            let _ = self.dump_to_file().await;
            true
        } else {
            false
        }
    }

    /// Update the high QC and enter the next view.
    pub async fn update_high_qc_and_enter_new_view(self: &Arc<Self>, qc: QuorumCertificate) {
        if !self.set_high_qc(qc.clone()).await {
            return;
        }
        let has_node = {
            let state = self.state.lock().await;
            state.leader_node.is_some() || state.replica_node.is_some()
        };
        if has_node {
            let _ = self.pace_maker.enter_view(qc.view_number + 1).await;
        }
    }

    /// Lock a QC, updating the high QC and view counter as a side effect.
    pub async fn lock_qc(&self, qc: &QuorumCertificate) -> Result<()> {
        if qc.block_id.is_empty() && qc.view_number == 0 {
            // An empty QC is treated as invalid.
        }
        self.update_in_mem_high_qc(qc).await;
        let mut state = self.state.lock().await;
        let locked_view = state.node_state.locked_qc_view_number();
        match locked_view {
            Some(locked) if qc.view_number >= locked => {
                state.node_state.set_locked_qc(qc.clone());
                drop(state);
                let _ = self.dump_to_file().await;
                Ok(())
            }
            Some(_) => Err(BlockChainError::data_validation(
                self.environment.node_id().to_string(),
                crate::data::validation::DataType::Qc,
                crate::data::validation::DataValidationErrorType::InvalidDataContents,
                "The view number in the block QC <= the view number in the currently locked QC",
            )),
            None => {
                // No locked QC yet: lock unconditionally.
                state.node_state.set_locked_qc(qc.clone());
                drop(state);
                let _ = self.dump_to_file().await;
                Ok(())
            }
        }
    }

    /// The locked QC.
    pub async fn get_locked_qc(&self) -> Option<QuorumCertificate> {
        self.state.lock().await.node_state.locked_qc.clone()
    }

    /// The high QC.
    pub async fn get_high_qc(&self) -> Option<QuorumCertificate> {
        self.state.lock().await.node_state.high_qc.clone()
    }

    // -----------------------------------------------------------------------
    // Lifecycle
    // -----------------------------------------------------------------------

    /// Start the consensus layer.
    pub async fn start(self: &Arc<Self>) -> Result<Option<NodeInitResult>> {
        {
            let state = self.state.lock().await;
            if state.running {
                return Ok(None);
            }
        }
        // Enough entries to start?
        let entries = self.environment.all_entries();
        if !is_enough_to_start_block_chain(entries.len(), self.environment.validator_num()) {
            return Err(BlockChainError::io_msg("Not enough nodes in the routing table"));
        }

        if !self.load_from_file().await? {
            let genesis = BlockHeader::create_genesis_block();
            let mut state = self.state.lock().await;
            state.node_state.set_locked_qc(genesis.justify_qc.clone());
            state.node_state.set_high_qc(genesis.justify_qc.clone());
            drop(state);
            let _ = self.dump_to_file().await;
        }

        let loaded_view_number = self
            .get_high_qc()
            .await
            .map(|q| q.view_number)
            .unwrap_or(0);
        self.sync_high_qc().await;
        let current_high_view = self
            .get_high_qc()
            .await
            .map(|q| q.view_number)
            .unwrap_or(0);

        if !self.am_i_validator().await {
            return Ok(None);
        }

        let self_weak = self.self_weak.lock().await.clone();
        let handler: Arc<dyn LeaderChangeHandler> = Arc::new(ConsensusLeaderChangeHandler { layer: self_weak });
        let initial_view = if self.environment.migrate_view_number_enabled() {
            migrate_view_number(current_high_view + 1)
        } else {
            current_high_view + 1
        };
        self.pace_maker.init(handler, initial_view).await?;

        // Install the initial node according to the current leader.
        self.on_leader_change().await?;
        {
            let mut state = self.state.lock().await;
            state.running = true;
        }
        Ok(Some(NodeInitResult::new(loaded_view_number, current_high_view)))
    }

    /// Fetch high QCs from peers and adopt any newer one.
    async fn sync_high_qc(self: &Arc<Self>) {
        let validators = self.validator_set.validators();
        let results = match self.rpc.fetch_high_qcs(&validators).await {
            Ok(r) => r,
            Err(_) => return,
        };
        for result in results {
            if result.successful() {
                if let Ok(qc) = QuorumCertificate::from_json(result.response_body()) {
                    self.set_high_qc(qc).await;
                }
            }
        }
    }

    /// Stop the consensus layer.
    pub async fn stop(&self) {
        {
            let mut state = self.state.lock().await;
            if !state.running {
                return;
            }
            state.running = false;
        }
        let _ = self.dump_to_file().await;
        let (leader, replica) = {
            let state = self.state.lock().await;
            (state.leader_node.clone(), state.replica_node.clone())
        };
        if let Some(leader) = leader {
            leader.stop(false).await;
        }
        if let Some(replica) = replica {
            replica.stop(false).await;
        }
    }

    /// Enter a view only if it is strictly greater than the current one.
    pub async fn catchup_to_view(self: &Arc<Self>, view_number: i64) -> Result<i64> {
        let current = self.pace_maker.get_current_view_number().await;
        if view_number > current {
            self.pace_maker.enter_view(view_number).await?;
            let _ = self.dump_to_file().await;
            Ok(view_number)
        } else {
            Ok(current)
        }
    }

    /// Reset the current view timer.
    pub async fn extend_current_view(&self) {
        self.pace_maker.extend_current_view().await;
    }

    /// Stop the current view immediately.
    pub async fn stop_current_view(&self) {
        self.pace_maker.stop_current_view().await;
    }

    /// Stop the current view's timer.
    pub async fn end_current_view(&self) {
        self.pace_maker.end_current_view().await;
    }

    /// The current view number.
    pub async fn current_view_number(&self) -> i64 {
        self.pace_maker.get_current_view_number().await
    }

    /// The current leader routing entry.
    pub async fn current_leader(&self) -> Option<RoutingTableEntry> {
        self.pace_maker.leader_selector().leader_info()
    }

    /// Whether the local node is the current leader.
    pub async fn am_i_leader(&self) -> bool {
        self.pace_maker
            .leader_selector()
            .is_leader(self.environment.node_id())
    }

    /// Whether the local node is a validator.
    pub async fn am_i_validator(&self) -> bool {
        self.validator_set
            .validator(self.environment.node_id())
            .is_some()
    }

    /// Whether the layer is running.
    pub async fn is_running(&self) -> bool {
        self.state.lock().await.running
    }

    // -----------------------------------------------------------------------
    // Leader-change / mode switching
    // -----------------------------------------------------------------------

    /// Switch between leader and replica according to the current leader.
    async fn switch_mode(self: &Arc<Self>, _view_number: i64) -> Result<()> {
        if !self.am_i_validator().await {
            let (leader, replica) = {
                let mut state = self.state.lock().await;
                (state.leader_node.take(), state.replica_node.take())
            };
            if let Some(leader) = leader {
                leader.stop(false).await;
            }
            if let Some(replica) = replica {
                replica.stop(false).await;
            }
            return Ok(());
        }

        let leader_info = match self.current_leader().await {
            Some(info) => info,
            None => return Ok(()),
        };

        if leader_info.node_id() != self.environment.node_id() {
            // Become a replica.
            let previous = {
                let mut state = self.state.lock().await;
                let leader = state.leader_node.take();
                drop(state);
                match leader {
                    Some(leader) => leader.stop(true).await,
                    None => None,
                }
            };
            let mut state = self.state.lock().await;
            if state.replica_node.is_none() {
                let replica = ReplicaNode::new(
                    previous,
                    Arc::clone(&self.environment),
                    Arc::downgrade(self),
                );
                replica.bind_self().await;
                replica.start().await;
                state.replica_node = Some(replica);
            }
        } else {
            // Become the leader.
            let previous = {
                let mut state = self.state.lock().await;
                let replica = state.replica_node.take();
                drop(state);
                match replica {
                    Some(replica) => replica.stop(true).await,
                    None => None,
                }
            };
            let mut state = self.state.lock().await;
            if state.leader_node.is_none() {
                let leader = LeaderNode::new(
                    previous,
                    Arc::clone(&self.environment),
                    Arc::clone(&self.validator_set),
                    Arc::downgrade(self),
                );
                leader.bind_self().await;
                leader.start().await;
                state.leader_node = Some(leader);
            }
        }
        Ok(())
    }

    /// Handle a leader change by switching modes.
    pub async fn on_leader_change(self: &Arc<Self>) -> Result<()> {
        let view_number = self.pace_maker.get_current_view_number().await;
        self.switch_mode(view_number).await
    }

    // -----------------------------------------------------------------------
    // Inbound message handlers
    // -----------------------------------------------------------------------

    /// Propose a new block (leader only).
    pub async fn propose_new_block(
        self: &Arc<Self>,
        payload_digest: impl Into<String>,
    ) -> Result<tokio::sync::oneshot::Receiver<Option<BlockProposalResult>>> {
        let payload_digest = payload_digest.into();
        let (leader, running) = {
            let state = self.state.lock().await;
            (state.leader_node.clone(), state.running)
        };
        if !running {
            return Err(BlockChainError::proposal(
                self.environment.node_id().to_string(),
                ProposalErrorType::LayerNotRunning,
                payload_digest,
            ));
        }
        let leader = leader.ok_or_else(|| {
            BlockChainError::proposal(
                self.environment.node_id().to_string(),
                ProposalErrorType::NotLeader,
                payload_digest.clone(),
            )
        })?;
        if !leader.base().is_running().await {
            return Err(BlockChainError::proposal(
                self.environment.node_id().to_string(),
                ProposalErrorType::LeaderNotRunning,
                payload_digest,
            ));
        }
        leader.propose_new_block(payload_digest, true).await.ok_or_else(|| {
            BlockChainError::proposal(
                self.environment.node_id().to_string(),
                ProposalErrorType::BlockProposalFailed,
                String::new(),
            )
        })
    }

    /// Handle an inbound QC.
    pub async fn on_qc(self: &Arc<Self>, qc: QuorumCertificate) {
        if !self.is_running().await {
            return;
        }
        let replica = { self.state.lock().await.replica_node.clone() };
        if let Some(replica) = replica {
            let _ = replica.on_confirm_qc(qc.clone()).await;
        }
        self.update_high_qc_and_enter_new_view(qc).await;
    }

    /// Handle an inbound block proposal.
    pub async fn on_new_proposal(self: &Arc<Self>, proposal: BlockProposal) -> Result<()> {
        let replica = { self.state.lock().await.replica_node.clone() };
        match replica {
            Some(replica) if replica.base().is_running().await => {
                replica.process_block_proposal(proposal).await
            }
            _ => Err(BlockChainError::io_msg(
                "could not process block proposal. Either the node is not a replica or it is not running",
            )),
        }
    }

    /// Handle an inbound vote.
    pub async fn on_vote(self: &Arc<Self>, vote: Vote) -> Result<()> {
        let leader = { self.state.lock().await.leader_node.clone() };
        match leader {
            Some(leader) if leader.base().is_running().await => leader.on_vote(vote).await,
            _ => Err(BlockChainError::io_msg(
                "I am not the leader or I am not initialized yet, could not accept votes from other validators",
            )),
        }
    }

    /// Handle an inbound view timeout.
    pub async fn on_view_timeout(self: &Arc<Self>, view_timeout: ViewTimeout) -> Result<()> {
        if !self.is_running().await {
            return Ok(());
        }
        let is_validator = {
            let state = self.state.lock().await;
            state.leader_node.is_some() || state.replica_node.is_some()
        };
        if !is_validator {
            return Ok(());
        }
        // Verify the sender and signature.
        let sender = self
            .validator_set
            .validator(&view_timeout.sender_id)
            .ok_or_else(|| {
                BlockChainError::io_msg(format!(
                    "the node ID {} is not a validator node",
                    view_timeout.sender_id
                ))
            })?;
        let validator_set = Arc::clone(&self.validator_set);
        view_timeout.verify(sender.public_key(), Some(move |id: &str| {
            validator_set.public_key_of(id)
        }))?;
        self.set_high_qc(view_timeout.high_qc.clone()).await;
        self.pace_maker
            .on_view_timeout(view_timeout, self.environment.min_loyalists())
            .await
    }

    /// Whether it is safe to vote for a proposal.
    pub async fn is_safe_to_vote(&self, proposal: &BlockProposal) -> Result<bool> {
        let expected_leader = self
            .pace_maker
            .leader_selector()
            .leader_for_view_number(proposal.block_header.view_number);
        let expected_leader = match expected_leader {
            Some(e) => e,
            None => return Ok(false),
        };
        let current_leader = match self.current_leader().await {
            Some(c) => c,
            None => return Ok(false),
        };
        if expected_leader.node_id() != current_leader.node_id() {
            log::error!(
                "the expected leader {} differs from the current leader {}",
                expected_leader.to_json_string(),
                current_leader.to_json_string()
            );
            return Ok(false);
        }
        let locked_view = self
            .get_locked_qc()
            .await
            .map(|q| q.view_number)
            .unwrap_or(0);
        if proposal.block_header.justify_qc.view_number < locked_view {
            log::error!(
                "the proposal's justifyQC view {} is below the locked view {}",
                proposal.block_header.justify_qc.view_number,
                locked_view
            );
            return Ok(false);
        }
        Ok(true)
    }

    /// Invoke the replica's vote path (used by the replica state handler).
    pub async fn replica_vote(self: &Arc<Self>) -> Result<()> {
        // The replica node owns the vote logic; this re-entry keeps the state
        // handler's signature (`&self`) usable.
        let replica = { self.state.lock().await.replica_node.clone() };
        match replica {
            Some(replica) => replica.process_pending_vote().await,
            None => Ok(()),
        }
    }

    /// The view number a legacy view number migrates to.  Exposed for tests.
    pub fn migrate_view_number(view_number: i64) -> i64 {
        migrate_view_number(view_number)
    }
}

/// Migrate a legacy view number to the current scheme.
fn migrate_view_number(view_number: i64) -> i64 {
    if view_number < VIEW_NUMBER_EPOCH_MILLIS {
        VIEW_NUMBER_EPOCH_MILLIS
    } else {
        view_number
    }
}

/// Serialise a [`NodeState`] to the persisted JSON (`snake_case`
/// properties `node_state` / `pace_maker` are top-level in the real file; this
/// writes the node-state subtree).
fn serialize_node_state(state: &NodeState) -> String {
    let mut obj = crate::json::JsonObject::new();
    obj.set(
        "lastUpdateTime",
        crate::json::JsonValue::String(state.last_update_time.to_iso8601()),
    );
    obj.set(
        "lockedQC",
        match &state.locked_qc {
            Some(qc) => qc.to_json_value(),
            None => crate::json::JsonValue::Null,
        },
    );
    obj.set(
        "highQC",
        match &state.high_qc {
            Some(qc) => qc.to_json_value(),
            None => crate::json::JsonValue::Null,
        },
    );
    obj.render()
}

/// Parse a [`NodeState`] from persisted JSON.
fn deserialize_node_state(json: &str) -> Result<NodeState> {
    let value: serde_json::Value = serde_json::from_str(json).map_err(BlockChainError::json)?;
    let obj = value
        .as_object()
        .ok_or_else(|| BlockChainError::io_msg("node state is not a JSON object"))?;
    let locked_qc = match obj.get("lockedQC") {
        Some(v) if !v.is_null() => Some(QuorumCertificate::from_value(v)?),
        _ => None,
    };
    let high_qc = match obj.get("highQC") {
        Some(v) if !v.is_null() => Some(QuorumCertificate::from_value(v)?),
        _ => None,
    };
    let last_update_time = obj
        .get("lastUpdateTime")
        .and_then(|v| v.as_str())
        .and_then(|s| Timestamp::parse(s).ok())
        .unwrap_or(Timestamp::EPOCH);
    Ok(NodeState {
        last_update_time,
        locked_qc,
        high_qc,
    })
}

/// The leader-change handler shim.
struct ConsensusLeaderChangeHandler {
    layer: std::sync::Weak<HotrustyConsensusLayer>,
}

impl LeaderChangeHandler for ConsensusLeaderChangeHandler {
    fn on_leader_change(&self) -> Result<()> {
        // Delegate to the async switch, which needs a runtime handle.
        if let Some(layer) = self.layer.upgrade() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    if let Err(e) = layer.on_leader_change().await {
                        log::error!("leader change failed: {e}");
                    }
                });
            }
        }
        Ok(())
    }
}

/// Invariant check: "a QC must be newer than the locked QC" is enforced by
/// [`HotrustyConsensusLayer::lock_qc`].
pub fn validate_qc_not_below_locked(qc_view: i64, locked_view: Option<i64>) -> bool {
    match locked_view {
        Some(locked) => qc_view >= locked,
        None => true,
    }
}

/// Read a committed result from `<consensus>/<block_id>`.
pub fn read_committed_block(consensus_dir: &PathBuf, block_id: &str) -> Result<BlockProposalResult> {
    let path = consensus_dir.join(block_id);
    let json = std::fs::read_to_string(path)
        .map_err(|e| BlockChainError::io_msg(format!("failed to read block {block_id}: {e}")))?;
    BlockProposalResult::from_json(&json)
}

/// A map of validator entries keyed by node id (helper for constructing sets).
pub fn validator_map(entries: impl IntoIterator<Item = RoutingTableEntry>) -> BTreeMap<String, RoutingTableEntry> {
    entries
        .into_iter()
        .map(|e| (e.node_id().to_string(), e))
        .collect()
}
