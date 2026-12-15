//! Block-proposal state machine.
//!
//! States and transitions:
//!
//! ```text
//! Initialised --Propose-->     Proposed    (proposeBlock)
//! Proposed    --Vote-->        Voting      (processVote)
//! Voting      --Vote-->        Voting      (processVote, INTERNAL)
//! Voting      --FormQuorum-->  Confirmed   (confirmBlock)
//! Confirmed   --Commit-->      Commited    (commitBlock)
//! *           --Fail-->        Failed      (fail)
//! ```
//!
//! [`BlockProposalStateMachine`] owns the current state and dispatches
//! [`BlockProposalEvent`]s to a [`BlockProposalStateHandler`].  Actions may fire
//! follow-up events (e.g. `FormQuorum` after enough votes) through re-entrant
//! `fire` calls.

use std::sync::Arc;

use tokio::sync::Mutex;

use crate::data::{BlockProposal, QuorumCertificate, Vote};
use crate::environment::ValidatorSet;
use crate::error::{BlockChainError, Result};

/// The states of a block proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockProposalStates {
    Initialised,
    Proposed,
    Voting,
    Confirmed,
    Commited,
    Failed,
}

impl BlockProposalStates {
    /// The enum constant name.
    pub fn name(self) -> &'static str {
        match self {
            BlockProposalStates::Initialised => "Initialised",
            BlockProposalStates::Proposed => "Proposed",
            BlockProposalStates::Voting => "Voting",
            BlockProposalStates::Confirmed => "Confirmed",
            BlockProposalStates::Commited => "Commited",
            BlockProposalStates::Failed => "Failed",
        }
    }

    /// Whether this is a terminal state.
    pub fn is_final(self) -> bool {
        matches!(
            self,
            BlockProposalStates::Commited | BlockProposalStates::Failed
        )
    }
}

/// Events driving the state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockProposalEvent {
    Propose,
    Vote,
    FormQuorum,
    Commit,
    Fail,
}

impl BlockProposalEvent {
    /// The enum constant name.
    pub fn name(self) -> &'static str {
        match self {
            BlockProposalEvent::Propose => "Propose",
            BlockProposalEvent::Vote => "Vote",
            BlockProposalEvent::FormQuorum => "FormQuorum",
            BlockProposalEvent::Commit => "Commit",
            BlockProposalEvent::Fail => "Fail",
        }
    }
}

/// The per-transition context.
#[derive(Default)]
pub struct BlockProposalContext {
    /// The proposal under consideration.
    pub proposal: Option<BlockProposal>,
    /// A vote message.
    pub vote: Option<Vote>,
    /// The confirm QC.
    pub confirm_qc: Option<QuorumCertificate>,
    /// The commit QC.
    pub commit_qc: Option<QuorumCertificate>,
    /// The current event.
    pub event: Option<BlockProposalEvent>,
}

impl BlockProposalContext {
    /// Create an empty context.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Callbacks invoked as the state machine transitions.
#[async_trait::async_trait]
pub trait BlockProposalStateHandler: Send + Sync {
    /// Called when a block is proposed.
    async fn on_block_proposed(
        &self,
        state_machine: &BlockProposalStateMachine,
        proposal: &BlockProposal,
    ) -> Result<()>;

    /// Called when a vote is received.
    async fn on_block_voted(
        &self,
        state_machine: &BlockProposalStateMachine,
        vote: &Vote,
    ) -> Result<()>;

    /// Called when the block is confirmed.
    async fn on_block_confirmed(
        &self,
        state_machine: &BlockProposalStateMachine,
        confirm_qc: &QuorumCertificate,
    ) -> Result<()>;

    /// Called when the block is committed.
    async fn on_block_committed(
        &self,
        state_machine: &BlockProposalStateMachine,
        commit_qc: &QuorumCertificate,
    ) -> Result<()>;

    /// Called when the proposal fails.
    async fn on_block_failed(
        &self,
        state_machine: &BlockProposalStateMachine,
        proposal: &BlockProposal,
    ) -> Result<()>;
}

/// The block-proposal state machine.
pub struct BlockProposalStateMachine {
    inner: Mutex<StateMachineInner>,
    validator_set: Arc<dyn ValidatorSet>,
    byzantine_generals: i32,
}

struct StateMachineInner {
    state: BlockProposalStates,
    block_proposal: BlockProposal,
    handler: Option<Arc<dyn BlockProposalStateHandler>>,
}

impl BlockProposalStateMachine {
    /// Build a state machine for `proposal` starting in `Initialised`.
    pub fn build(
        handler: Arc<dyn BlockProposalStateHandler>,
        proposal: BlockProposal,
        validator_set: Arc<dyn ValidatorSet>,
        byzantine_generals: i32,
    ) -> Arc<BlockProposalStateMachine> {
        Arc::new(BlockProposalStateMachine {
            inner: Mutex::new(StateMachineInner {
                state: BlockProposalStates::Initialised,
                block_proposal: proposal,
                handler: Some(handler),
            }),
            validator_set,
            byzantine_generals,
        })
    }

    /// The current state.
    pub async fn current_state(&self) -> BlockProposalStates {
        self.inner.lock().await.state
    }

    /// A clone of the block proposal.
    pub async fn block_proposal(&self) -> BlockProposal {
        self.inner.lock().await.block_proposal.clone()
    }

    /// The block proposal's header, cloned.
    pub async fn block_header(&self) -> crate::data::BlockHeader {
        self.inner.lock().await.block_proposal.block_header.clone()
    }

    /// Replace the state handler.
    pub async fn set_state_handler(&self, handler: Arc<dyn BlockProposalStateHandler>) {
        self.inner.lock().await.handler = Some(handler);
    }

    /// Fire the event carried in `context`.
    pub async fn fire_event(self: &Arc<Self>, context: BlockProposalContext) -> Result<()> {
        match context.event {
            Some(event) => self.fire(event, context).await,
            None => Err(BlockChainError::unsupported("context has no event")),
        }
    }

    /// Fire `viewExpire` (a `Fail` event with no context).
    pub async fn view_expire(self: &Arc<Self>) -> Result<()> {
        self.fire(BlockProposalEvent::Fail, BlockProposalContext::new())
            .await
    }

    /// Fire an event, applying the matching transition and action.
    ///
    /// Actions that need to fire follow-up
    /// events (e.g. `FormQuorum` after enough votes) call back into `self.fire`.
    /// Care is taken never to hold the state lock across an action or a nested
    /// `fire`, to avoid deadlock.
    pub fn fire<'a>(
        self: &'a Arc<Self>,
        event: BlockProposalEvent,
        context: BlockProposalContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
        Box::pin(async move { self.fire_inner(event, context).await })
    }

    async fn fire_inner(
        self: &Arc<Self>,
        event: BlockProposalEvent,
        context: BlockProposalContext,
    ) -> Result<()> {
        // Determine the transition for (current_state, event) and update state.
        let (from, to, internal) = {
            let mut inner = self.inner.lock().await;
            let from = inner.state;
            match transition(from, event) {
                Some(t) => {
                    inner.state = t.to;
                    (from, t.to, t.internal)
                }
                None => {
                    return Err(BlockChainError::state_transition(
                        String::new(),
                        format!("no transition for event {}", event.name()),
                        from.name(),
                        from.name(),
                    ))
                }
            }
        };

        // Apply the action for this event.  Events fired from inside an action
        // are handled recursively.
        let _ = internal;
        match event {
            BlockProposalEvent::Propose => self.action_propose(&context).await?,
            BlockProposalEvent::Vote => self.action_vote(&context).await?,
            BlockProposalEvent::FormQuorum => self.action_form_quorum(&context).await?,
            BlockProposalEvent::Commit => self.action_commit(&context).await?,
            BlockProposalEvent::Fail => self.action_fail(&context).await?,
        }
        let _ = (from, to);
        Ok(())
    }

    async fn handler(&self) -> Option<Arc<dyn BlockProposalStateHandler>> {
        self.inner.lock().await.handler.clone()
    }

    /// `proposeBlock` action.
    async fn action_propose(self: &Arc<Self>, context: &BlockProposalContext) -> Result<()> {
        let proposal = match &context.proposal {
            Some(p) => p.clone(),
            None => self.block_proposal().await,
        };
        if let Some(handler) = self.handler().await {
            if let Err(e) = handler.on_block_proposed(self, &proposal).await {
                // Log the error and fire Fail.
                let _ = self.fire(BlockProposalEvent::Fail, context_clone(context)).await;
                return Err(e);
            }
        }
        Ok(())
    }

    /// `processVote` (and `voteBlock`) action.
    async fn action_vote(self: &Arc<Self>, context: &BlockProposalContext) -> Result<()> {
        let vote = match &context.vote {
            Some(v) => v.clone(),
            None => return Err(BlockChainError::unsupported("vote event without a vote")),
        };
        let handler = self.handler().await;
        let mut vote_outcome: Result<()> = Ok(());
        if let Some(handler) = &handler {
            vote_outcome = handler.on_block_voted(self, &vote).await;
        }
        if vote_outcome.is_ok() {
            let mut inner = self.inner.lock().await;
            vote_outcome = inner.block_proposal.vote(vote.clone());
        }
        if vote_outcome.is_err() {
            let mut inner = self.inner.lock().await;
            inner.block_proposal.vote_failure(vote);
            let impossible = inner
                .block_proposal
                .impossible_to_succeed(self.byzantine_generals);
            drop(inner);
            if impossible {
                let _ = self.fire(BlockProposalEvent::Fail, context_clone(context)).await;
                return Ok(());
            }
            return Ok(());
        }
        // Enough votes? Prepare the QC and fire FormQuorum.
        self.prepare_qc_if_ready(context).await
    }

    /// Construct the confirm QC once enough votes are collected, then fire
    /// `FormQuorum`.
    async fn prepare_qc_if_ready(self: &Arc<Self>, context: &BlockProposalContext) -> Result<()> {
        let enough = {
            let inner = self.inner.lock().await;
            inner
                .block_proposal
                .enough_vote_collected(self.byzantine_generals)
        };
        if !enough {
            return Ok(());
        }
        let validator_set = Arc::clone(&self.validator_set);
        let qc_result = {
            let inner = self.inner.lock().await;
            let proposal = inner.block_proposal.clone();
            drop(inner);
            proposal_construct_qc(proposal, validator_set).await
        };
        match qc_result {
            Ok(qc) => {
                {
                    let mut inner = self.inner.lock().await;
                    inner.block_proposal.confirm_block(qc.clone());
                }
                let mut next = context_clone(context);
                next.confirm_qc = Some(qc);
                next.event = Some(BlockProposalEvent::FormQuorum);
                self.fire(BlockProposalEvent::FormQuorum, next).await
            }
            Err(e) => {
                let _ = self.fire(BlockProposalEvent::Fail, context_clone(context)).await;
                Err(e)
            }
        }
    }

    /// `confirmBlock` action.
    async fn action_form_quorum(self: &Arc<Self>, context: &BlockProposalContext) -> Result<()> {
        let confirm_qc = match &context.confirm_qc {
            Some(qc) => qc.clone(),
            None => return Err(BlockChainError::unsupported("FormQuorum without a QC")),
        };
        if let Some(handler) = self.handler().await {
            if let Err(e) = handler.on_block_confirmed(self, &confirm_qc).await {
                let _ = self.fire(BlockProposalEvent::Fail, context_clone(context)).await;
                return Err(e);
            }
        }
        Ok(())
    }

    /// `commitBlock` action.
    async fn action_commit(self: &Arc<Self>, context: &BlockProposalContext) -> Result<()> {
        let commit_qc = match &context.commit_qc {
            Some(qc) => qc.clone(),
            None => return Err(BlockChainError::unsupported("Commit without a QC")),
        };
        let handler = self.handler().await;
        if let Some(handler) = handler {
            {
                let mut inner = self.inner.lock().await;
                inner.block_proposal.commit_block(commit_qc.clone());
            }
            if let Err(e) = handler.on_block_committed(self, &commit_qc).await {
                let _ = self.fire(BlockProposalEvent::Fail, context_clone(context)).await;
                return Err(e);
            }
        }
        Ok(())
    }

    /// `fail` action.
    async fn action_fail(self: &Arc<Self>, context: &BlockProposalContext) -> Result<()> {
        if let Some(handler) = self.handler().await {
            let proposal = match &context.proposal {
                Some(p) => p.clone(),
                None => self.block_proposal().await,
            };
            if let Err(e) = handler.on_block_failed(self, &proposal).await {
                return Err(e);
            }
        }
        Ok(())
    }
}

/// Construct a confirm QC from a proposal's collected votes, resolving keys from
/// the validator set.
async fn proposal_construct_qc(
    mut proposal: BlockProposal,
    validator_set: Arc<dyn ValidatorSet>,
) -> Result<QuorumCertificate> {
    proposal.construct_confirm_qc(|id| validator_set.public_key_of(id))
}

fn context_clone(context: &BlockProposalContext) -> BlockProposalContext {
    BlockProposalContext {
        proposal: context.proposal.clone(),
        vote: context.vote.clone(),
        confirm_qc: context.confirm_qc.clone(),
        commit_qc: context.commit_qc.clone(),
        event: context.event,
    }
}

/// The transition function `(state, event) -> transition`.
struct Transition {
    to: BlockProposalStates,
    internal: bool,
}

fn transition(from: BlockProposalStates, event: BlockProposalEvent) -> Option<Transition> {
    use BlockProposalEvent as E;
    use BlockProposalStates as S;
    // Fail applies from any state (the "*" transition).
    if event == E::Fail {
        return Some(Transition {
            to: S::Failed,
            internal: false,
        });
    }
    match (from, event) {
        (S::Initialised, E::Propose) => Some(Transition {
            to: S::Proposed,
            internal: false,
        }),
        (S::Proposed, E::Vote) => Some(Transition {
            to: S::Voting,
            internal: false,
        }),
        (S::Voting, E::Vote) => Some(Transition {
            to: S::Voting,
            internal: true,
        }),
        (S::Voting, E::FormQuorum) => Some(Transition {
            to: S::Confirmed,
            internal: false,
        }),
        (S::Confirmed, E::Commit) => Some(Transition {
            to: S::Commited,
            internal: false,
        }),
        _ => None,
    }
}
