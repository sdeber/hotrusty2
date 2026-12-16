//! Votes.
//!
//! The vote digest is `sha256(domain ‖ json)` where `json` is the view rendering
//! of only `blockId` and `viewNumber`.  Signing uses BLS over that
//! digest string.

use crate::constants::VOTE_DOMAIN;
use crate::crypto::{b64_encode, bls_verify, sha256_hex, BlsKeyPair};
use crate::error::{BlockChainError, Result};
use serde::{Deserialize, Serialize};

use crate::json::{deserialize_view_number, serialize_view_number};

use super::validation::{DataType, DataValidationErrorType};
use super::BlockProposal;

/// A vote on a block proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "VoteWire", into = "VoteWire")]
pub struct Vote {
    /// Id of the voted block.
    pub block_id: String,
    /// View number of the voted block.
    pub view_number: i64,
    /// Node id of the voter.
    pub voter_id: String,
    /// Base64 BLS signature over the digest.
    pub signature: String,
}

impl Default for Vote {
    fn default() -> Self {
        Vote {
            block_id: String::new(),
            view_number: 0,
            voter_id: String::new(),
            signature: String::new(),
        }
    }
}

impl Vote {
    /// Create a vote for `proposal` and sign it with `key`, tagging it with
    /// `voter_id`.
    pub fn create(
        proposal: &BlockProposal,
        voter_id: impl Into<String>,
        key: &BlsKeyPair,
    ) -> Result<Vote> {
        let mut vote = Vote {
            block_id: proposal.block_header.block_id.clone(),
            view_number: proposal.block_header.view_number,
            voter_id: voter_id.into(),
            signature: String::new(),
        };
        vote.sign(key)?;
        Ok(vote)
    }

    /// Create an unsigned vote with explicit fields.
    pub fn new(block_id: impl Into<String>, voter_id: impl Into<String>, view_number: i64) -> Vote {
        Vote {
            block_id: block_id.into(),
            voter_id: voter_id.into(),
            view_number,
            signature: String::new(),
        }
    }

    /// The view rendering of the digest inputs.
    pub fn digest_json(&self) -> String {
        let view = VoteViewWire {
            type_name: "Vote",
            block_id: &self.block_id,
            view_number: self.view_number,
        };
        serde_json::to_string(&view).expect("vote view serializes")
    }

    /// The vote digest: `sha256(domain ‖ viewJson)`.
    pub fn to_digest(&self) -> String {
        sha256_hex(&format!("{}{}", VOTE_DOMAIN, self.digest_json()))
    }

    /// Sign the vote, replacing `signature`.
    pub fn sign(&mut self, key: &BlsKeyPair) -> Result<()> {
        if self.voter_id.is_empty() {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Vote,
                DataValidationErrorType::InvalidNodeId,
                "The voter ID is null or empty",
            ));
        }
        let digest = self.to_digest();
        self.signature = b64_encode(&key.sign(&digest));
        Ok(())
    }

    /// Verify the signature against a raw public key.
    ///
    /// Returns `Ok(())` when valid; an `InvalidSignature` error otherwise.
    pub fn verify_signature(&self, public_key: &[u8; 48]) -> Result<()> {
        if self.signature.is_empty() {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Vote,
                DataValidationErrorType::InvalidSignature,
                "The signature is null",
            ));
        }
        let sig = crate::crypto::b64_mime_decode(&self.signature)
            .or_else(|_| crate::crypto::b64_decode(&self.signature))
            .map_err(|_| {
                BlockChainError::data_validation(
                    String::new(),
                    DataType::Vote,
                    DataValidationErrorType::InvalidSignature,
                    "The signature is not valid base64",
                )
            })?;
        if sig.len() != 96 {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Vote,
                DataValidationErrorType::InvalidSignature,
                "The signature has the wrong length",
            ));
        }
        let sig_arr: [u8; 96] = sig.try_into().unwrap();
        if !bls_verify(public_key, &self.to_digest(), &sig_arr) {
            return Err(BlockChainError::data_validation(
                String::new(),
                DataType::Vote,
                DataValidationErrorType::InvalidSignature,
                "The signature does not verify",
            ));
        }
        Ok(())
    }

    /// The full JSON rendering.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).expect("vote serializes")
    }

    /// The full rendering as a [`serde_json::Value`].
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("vote serializes")
    }

    /// Rebuild a vote from its JSON representation.
    pub fn from_value(value: &serde_json::Value) -> Result<Vote> {
        serde_json::from_value(value.clone()).map_err(BlockChainError::json)
    }
}

/// The view rendering used for the vote digest: `blockId` and `viewNumber` only.
#[derive(Serialize)]
struct VoteViewWire<'a> {
    #[serde(rename = "type")]
    type_name: &'static str,
    #[serde(rename = "blockId")]
    block_id: &'a str,
    #[serde(rename = "viewNumber", serialize_with = "serialize_view_number")]
    view_number: i64,
}

/// Wire layout of the full vote JSON: `"type"` first, then the remaining
/// members alphabetically.
#[derive(Serialize, Deserialize)]
struct VoteWire {
    #[serde(rename = "type", default = "vote_type")]
    type_name: String,
    #[serde(rename = "blockId", default)]
    block_id: String,
    #[serde(rename = "signature", default)]
    signature: String,
    #[serde(
        rename = "viewNumber",
        default,
        serialize_with = "serialize_view_number",
        deserialize_with = "deserialize_view_number"
    )]
    view_number: i64,
    #[serde(rename = "voterId", default)]
    voter_id: String,
}

fn vote_type() -> String {
    "Vote".to_string()
}

impl From<VoteWire> for Vote {
    fn from(wire: VoteWire) -> Self {
        Vote {
            block_id: wire.block_id,
            view_number: wire.view_number,
            voter_id: wire.voter_id,
            signature: wire.signature,
        }
    }
}

impl From<Vote> for VoteWire {
    fn from(vote: Vote) -> Self {
        VoteWire {
            type_name: vote_type(),
            block_id: vote.block_id,
            signature: vote.signature,
            view_number: vote.view_number,
            voter_id: vote.voter_id,
        }
    }
}
