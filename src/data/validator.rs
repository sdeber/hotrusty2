//! Validators for consensus messages.
//!
//! The interfaces ([`BlockProposalValidator`], [`VoteValidator`],
//! [`QuorumCertificateValidator`], [`BlockAncestorChecker`]) are traits.
//! `VoteValidatorImpl` is fully implemented; the proposal validator keeps a fixed
//! ordering of checks; the commit/confirm QC validators remain explicit
//! "unimplemented" stubs.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::data::validation::{DataType, DataValidationErrorType};
use crate::data::{BlockHeader, BlockProposal, QuorumCertificate, RoutingTableEntry, Vote};
use crate::error::{BlockChainError, Result};

/// Validates a block proposal.
pub trait BlockProposalValidator {
    /// Validate the proposal, returning an error on failure.
    fn validate(&self, proposal: &BlockProposal) -> Result<()>;
}

/// Validates a vote.
pub trait VoteValidator {
    /// Validate the vote, returning an error on failure.
    fn validate(&self, vote: &Vote) -> Result<()>;
}

/// Validates a quorum certificate.
pub trait QuorumCertificateValidator {
    /// Validate the QC, returning an error on failure.
    fn validate(&self, qc: &QuorumCertificate) -> Result<()>;
}

/// Tests the ancestor relation between two block ids.
pub trait BlockAncestorChecker {
    /// Return true when `ancestor_id` is an ancestor of `descendant_id`.
    fn is_ancestor(&self, descendant_id: &str, ancestor_id: &str) -> bool;
}

/// The information the proposal validator needs from the consensus layer.
///
/// Values are supplied by the caller so the validator stays pure and testable.
#[derive(Debug, Clone)]
pub struct ProposalValidationContext {
    /// Node id of the current leader.
    pub current_leader_id: String,
    /// View number of the locally locked QC.
    pub locked_qc_view_number: i64,
    /// Resolver for the leader's raw BLS public key.
    pub leader_public_key: [u8; 48],
}

/// The default proposal validator.
pub struct BlockProposalValidatorImpl<'a> {
    context: &'a ProposalValidationContext,
}

impl<'a> BlockProposalValidatorImpl<'a> {
    /// Construct a validator bound to the given consensus context.
    pub fn new(context: &'a ProposalValidationContext) -> Self {
        BlockProposalValidatorImpl { context }
    }
}

impl BlockProposalValidator for BlockProposalValidatorImpl<'_> {
    fn validate(&self, proposal: &BlockProposal) -> Result<()> {
        let mut err_msg = String::new();
        let recomputed = proposal.block_header.compute_block_id().unwrap_or_default();
        if recomputed != proposal.block_header.block_id {
            err_msg.push_str(
                "The recomputed block Id is different from the block Id in the proposed block",
            );
        } else if self.context.current_leader_id != proposal.block_header.leader_id {
            err_msg.push_str("The leader Id in the proposed block is not a leader any more");
        } else if proposal.block_header.parent_id != proposal.block_header.justify_qc.block_id {
            err_msg
                .push_str("The parent ID in the proposed block is not the same as the one in its justifyQC");
        } else if self.context.locked_qc_view_number
            >= proposal.block_header.justify_qc.view_number
        {
            err_msg.push_str(
                "The justifyQC from the proposed block has a view number less than or equal to the view number from the locked QC",
            );
        }

        // Always verify the signature, even when an earlier check failed, so a
        // signature error can surface first.
        proposal.verify_signature(&self.context.leader_public_key)?;

        if !err_msg.is_empty() {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Proposal,
                DataValidationErrorType::InvalidDataContents,
                err_msg,
            ));
        }
        Ok(())
    }
}

/// The default vote validator.
///
/// Holds the header of the block being voted on plus the map of validator
/// routing entries (keyed by node id).
pub struct VoteValidatorImpl<'a> {
    proposed_block_header: &'a BlockHeader,
    validator_node_set: &'a BTreeMap<String, RoutingTableEntry>,
}

impl<'a> VoteValidatorImpl<'a> {
    /// Construct a vote validator for the given proposal and validator set.
    pub fn new(
        proposed_block_header: &'a BlockHeader,
        validator_node_set: &'a BTreeMap<String, RoutingTableEntry>,
    ) -> Self {
        VoteValidatorImpl {
            proposed_block_header,
            validator_node_set,
        }
    }

    fn verify_signature(&self, vote: &Vote) -> Result<()> {
        let validator = self.validator_node_set.get(&vote.voter_id).ok_or_else(|| {
            BlockChainError::data_validation(
                String::new(),
                DataType::Vote,
                DataValidationErrorType::InvalidSignature,
                "Failed to validate the signature",
            )
        })?;
        vote.verify_signature(validator.public_key())
    }
}

impl VoteValidator for VoteValidatorImpl<'_> {
    fn validate(&self, vote: &Vote) -> Result<()> {
        let mut err_msg = String::new();
        if self.proposed_block_header.block_id != vote.block_id {
            err_msg.push_str(&format!(
                "The vote contains a block Id [{}] different from the current proposed block [{}]",
                vote.block_id, self.proposed_block_header.block_id
            ));
        } else if self.proposed_block_header.view_number != vote.view_number {
            err_msg.push_str(&format!(
                "The vote view number {} is different from {}",
                vote.view_number, self.proposed_block_header.view_number
            ));
        } else if !self.validator_node_set.contains_key(&vote.voter_id) {
            err_msg.push_str("The voter is not in the validator list");
        }

        if !err_msg.is_empty() {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Vote,
                DataValidationErrorType::InvalidDataContents,
                err_msg,
            ));
        }
        self.verify_signature(vote)
    }
}

/// The commit QC validator.
///
/// Explicitly unimplemented rather than silently accepting every QC.
pub struct CommitQcValidatorImpl;

impl QuorumCertificateValidator for CommitQcValidatorImpl {
    fn validate(&self, _qc: &QuorumCertificate) -> Result<()> {
        Err(BlockChainError::unsupported("Unimplemented method 'validate'"))
    }
}

/// The confirm QC validator.
///
/// Explicitly unimplemented.
pub struct ConfirmQcValidatorImpl;

impl QuorumCertificateValidator for ConfirmQcValidatorImpl {
    fn validate(&self, _qc: &QuorumCertificate) -> Result<()> {
        Err(BlockChainError::unsupported("Unimplemented method 'validate'"))
    }
}

/// An ancestor checker backed by block-header JSON files on disk.

pub struct BlockAncestorCheckerOnFile {
    data_folder: PathBuf,
}

impl BlockAncestorCheckerOnFile {
    /// Construct a checker rooted at a data folder.
    pub fn new(data_folder: impl Into<PathBuf>) -> Self {
        BlockAncestorCheckerOnFile {
            data_folder: data_folder.into(),
        }
    }

    /// Read the parent id of a block from `<folder>/<id>.json`.
    fn parent_of(&self, block_id: &str) -> Option<String> {
        let path = self.data_folder.join(format!("{}.json", block_id));
        let contents = std::fs::read_to_string(path).ok()?;
        let value: serde_json::Value = serde_json::from_str(&contents).ok()?;
        value
            .get("parentId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    }
}

impl BlockAncestorChecker for BlockAncestorCheckerOnFile {
    fn is_ancestor(&self, descendant_id: &str, ancestor_id: &str) -> bool {
        // Iterative walk.
        let mut current = descendant_id.to_string();
        // Guard against cycles / unbounded chains.
        for _ in 0..1_000_000 {
            match self.parent_of(&current) {
                Some(parent) => {
                    if parent == ancestor_id {
                        return true;
                    }
                    if parent.is_empty() || parent == "none" {
                        return false;
                    }
                    current = parent;
                }
                None => return false,
            }
        }
        false
    }
}
