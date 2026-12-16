//! Block proposals.
//!
//! A proposal wraps a [`BlockHeader`] plus the leader's signature and the
//! validator set.  Votes are accumulated in memory; once enough are collected a
//! confirm QC (and, via the state machine, a commit QC) is attached.  The
//! in-memory vote maps are skipped during serialization, so they never appear in
//! the wire JSON.

use std::collections::{BTreeMap, BTreeSet};

use crate::constants::PROPOSAL_DOMAIN;
use crate::crypto::{b64_encode, bls_verify, b64_mime_decode, sha256_hex, BlsKeyPair};
use crate::error::{BlockChainError, ProposalErrorType, Result};
use serde::{Deserialize, Serialize};

use super::validation::{DataType, DataValidationErrorType};
use super::{BlockHeader, QuorumCertificate, Vote};

/// A block proposal.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "BlockProposalWire", into = "BlockProposalWire")]
pub struct BlockProposal {
    /// The proposed block header.
    pub block_header: BlockHeader,
    /// The leader's Base64 signature.
    pub leader_signature: String,
    /// The validator ids expected to vote.
    pub validator_ids: BTreeSet<String>,
    /// Votes collected so far (in memory only).
    pub votes_collected: BTreeMap<String, Vote>,
    /// Invalid votes collected so far (in memory only, for debugging).
    pub invalid_votes_collected: BTreeMap<String, Vote>,
    /// The confirm QC, once formed.
    pub confirm_qc: Option<QuorumCertificate>,
    /// The commit QC, once committed.
    pub commit_qc: Option<QuorumCertificate>,
}

impl BlockProposal {
    /// Create a proposal for `block_header` with the given validator set.
    pub fn new(block_header: BlockHeader, validator_ids: BTreeSet<String>) -> BlockProposal {
        BlockProposal {
            block_header,
            leader_signature: String::new(),
            validator_ids,
            votes_collected: BTreeMap::new(),
            invalid_votes_collected: BTreeMap::new(),
            confirm_qc: None,
            commit_qc: None,
        }
    }

    /// The string the leader signs: `sha256(domain ‖ blockId)`.
    pub fn to_signature_string(&self) -> String {
        sha256_hex(&format!("{}{}", PROPOSAL_DOMAIN, self.block_header.block_id))
    }

    /// Sign the proposal with the leader's key.
    pub fn sign(&mut self, key: &BlsKeyPair) -> Result<()> {
        if self.block_header.payload_digest.is_empty() {
            // An empty payload is caught later by verify; keep signing.
        }
        let digest = self.to_signature_string();
        self.leader_signature = b64_encode(&key.sign(&digest));
        Ok(())
    }

    /// Verify the leader signature against the claimed leader's public key.

    pub fn verify_signature(&self, leader_public_key: &[u8; 48]) -> Result<()> {
        if self.block_header.payload_digest.is_empty() {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Proposal,
                DataValidationErrorType::InvalidSignature,
                "The payload digest of the block has not been supplied",
            ));
        }
        let sig = b64_mime_decode(&self.leader_signature)
            .or_else(|_| crate::crypto::b64_decode(&self.leader_signature))
            .map_err(|_| {
                BlockChainError::data_validation(
                    String::new(),
                    DataType::Proposal,
                    DataValidationErrorType::InvalidSignature,
                    "Failed to validate the signature",
                )
            })?;
        if sig.len() != 96 {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Proposal,
                DataValidationErrorType::InvalidSignature,
                "Failed to validate the signature",
            ));
        }
        let sig_arr: [u8; 96] = sig.try_into().unwrap();
        if !bls_verify(leader_public_key, &self.to_signature_string(), &sig_arr) {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Proposal,
                DataValidationErrorType::InvalidSignature,
                "Failed to validate the signature",
            ));
        }
        Ok(())
    }

    /// Capture a vote.  Errors on a duplicate voter.
    pub fn vote(&mut self, vote: Vote) -> Result<()> {
        if self.votes_collected.contains_key(&vote.voter_id) {
            return Err(BlockChainError::proposal(
                String::new(),
                ProposalErrorType::DuplicatedVote,
                format!("The voter {} has already voted", vote.voter_id),
            ));
        }
        self.votes_collected.insert(vote.voter_id.clone(), vote);
        Ok(())
    }

    /// Record an invalid vote (debugging only; not counted).
    pub fn vote_failure(&mut self, vote: Vote) {
        self.invalid_votes_collected
            .insert(vote.voter_id.clone(), vote);
    }

    /// True when too many invalid votes have been seen for the proposal to
    /// succeed.
    pub fn impossible_to_succeed(&self, byzantine_generals: i32) -> bool {
        let total_expected = self.validator_ids.len() as i32;
        (total_expected - self.invalid_votes_collected.len() as i32) < (byzantine_generals * 2 + 1)
    }

    /// True when enough votes have been collected to form a QC.
    pub fn enough_vote_collected(&self, byzantine_generals: i32) -> bool {
        self.votes_collected.len() as i32 >= byzantine_generals * 2 + 1
    }

    /// Construct the confirm QC from the collected votes.
    pub fn construct_confirm_qc<F>(&mut self, public_key_of: F) -> Result<QuorumCertificate>
    where
        F: Fn(&str) -> Option<[u8; 48]>,
    {
        let qc = QuorumCertificate::from_votes(
            &self.block_header,
            self.votes_collected.clone(),
            public_key_of,
        )?;
        self.confirm_qc = Some(qc.clone());
        Ok(qc)
    }

    /// Attach a confirm QC.
    pub fn confirm_block(&mut self, qc: QuorumCertificate) {
        self.confirm_qc = Some(qc);
    }

    /// Attach a commit QC.
    pub fn commit_block(&mut self, qc: QuorumCertificate) {
        self.commit_qc = Some(qc);
    }

    /// The wire JSON of the proposal (excludes the in-memory vote maps).
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).expect("block proposal serializes")
    }

    /// The wire rendering as a [`serde_json::Value`].
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("block proposal serializes")
    }

    /// Rebuild a proposal from its JSON representation.
    pub fn from_value(value: &serde_json::Value) -> Result<BlockProposal> {
        serde_json::from_value(value.clone()).map_err(BlockChainError::json)
    }
}

/// Wire layout of the proposal JSON: `"type"` first, then the remaining
/// members alphabetically.  The in-memory vote maps are not serialized.
#[derive(Serialize, Deserialize)]
struct BlockProposalWire {
    #[serde(rename = "type", default = "block_proposal_type")]
    type_name: String,
    #[serde(rename = "blockHeader")]
    block_header: Option<BlockHeader>,
    #[serde(rename = "commitQC", default)]
    commit_qc: Option<QuorumCertificate>,
    #[serde(rename = "confirmQC", default)]
    confirm_qc: Option<QuorumCertificate>,
    #[serde(rename = "leaderSignature", default)]
    leader_signature: String,
    #[serde(rename = "validatorIds", default)]
    validator_ids: BTreeSet<String>,
}

fn block_proposal_type() -> String {
    "BlockProposal".to_string()
}

impl TryFrom<BlockProposalWire> for BlockProposal {
    type Error = BlockChainError;

    fn try_from(wire: BlockProposalWire) -> Result<Self> {
        let block_header = match wire.block_header {
            Some(block_header) => block_header,
            None => return Err(BlockChainError::io_msg("block proposal has no block header")),
        };
        Ok(BlockProposal {
            block_header,
            leader_signature: wire.leader_signature,
            validator_ids: wire.validator_ids,
            votes_collected: BTreeMap::new(),
            invalid_votes_collected: BTreeMap::new(),
            confirm_qc: wire.confirm_qc,
            commit_qc: wire.commit_qc,
        })
    }
}

impl From<BlockProposal> for BlockProposalWire {
    fn from(proposal: BlockProposal) -> Self {
        BlockProposalWire {
            type_name: block_proposal_type(),
            block_header: Some(proposal.block_header),
            commit_qc: proposal.commit_qc,
            confirm_qc: proposal.confirm_qc,
            leader_signature: proposal.leader_signature,
            validator_ids: proposal.validator_ids,
        }
    }
}
