//! Quorum certificates.
//!
//! A QC aggregates the BLS signatures of the collected votes.  The aggregated
//! signature is the sum of the vote signatures' G2 points over the shared vote
//! digest, rendered with the MIME Base64 encoder.  `verify_signature` reconstructs the aggregate from the
//! stored votes and compares it to the stored field.

use std::collections::BTreeMap;

use crate::crypto::{b64_mime_decode, b64_mime_encode, BlsAggregator};
use crate::error::{BlockChainError, Result};
use serde::{Deserialize, Serialize};

use crate::json::{
    deserialize_timestamp_lenient, deserialize_view_number, epoch_timestamp, serialize_timestamp,
    serialize_view_number, OffsetDateTime,
};

use super::BlockHeader;
use super::Vote;

/// A quorum certificate for a block proposal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "QuorumCertificateWire", into = "QuorumCertificateWire")]
pub struct QuorumCertificate {
    /// Votes collected for the block (keyed by voter node id).
    pub vote_collected: BTreeMap<String, Vote>,
    /// Id of the certified block.
    pub block_id: String,
    /// View number of the certified block.
    pub view_number: i64,
    /// MIME-Base64 aggregated signature, when formed.
    pub aggregated_signature: Option<String>,
    /// Id of the parent block.
    pub parent_block_id: String,
    /// Node id of the leader that proposed the block.
    pub leader_id: String,
    /// Time the QC was created.
    pub creation_time: OffsetDateTime,
}

impl Default for QuorumCertificate {
    fn default() -> Self {
        QuorumCertificate {
            vote_collected: BTreeMap::new(),
            block_id: String::new(),
            view_number: 0,
            aggregated_signature: None,
            parent_block_id: String::new(),
            leader_id: String::new(),
            creation_time: OffsetDateTime::UNIX_EPOCH,
        }
    }
}

impl QuorumCertificate {
    /// A QC carrying only the block metadata (no votes, no signature).
    pub fn from_header(header: &BlockHeader) -> QuorumCertificate {
        QuorumCertificate {
            vote_collected: BTreeMap::new(),
            block_id: header.block_id.clone(),
            view_number: header.view_number,
            aggregated_signature: None,
            parent_block_id: header.parent_id.clone(),
            leader_id: header.leader_id.clone(),
            creation_time: OffsetDateTime::now_utc(),
        }
    }

    /// A QC built from the collected votes, with the aggregate signature formed.
    ///
    /// `public_key_of` resolves a voter id to its raw public key.
    pub fn from_votes<F>(
        header: &BlockHeader,
        votes: BTreeMap<String, Vote>,
        public_key_of: F,
    ) -> Result<QuorumCertificate>
    where
        F: Fn(&str) -> Option<[u8; 48]>,
    {
        let mut qc = QuorumCertificate {
            vote_collected: votes,
            block_id: header.block_id.clone(),
            view_number: header.view_number,
            aggregated_signature: None,
            parent_block_id: header.parent_id.clone(),
            leader_id: header.leader_id.clone(),
            creation_time: OffsetDateTime::now_utc(),
        };
        qc.sign(public_key_of)?;
        Ok(qc)
    }

    /// The bare stub rendering used inside a block-id view: `{"type":"QuorumCertificate"}`.
    pub fn view_stub_json_value(&self) -> serde_json::Value {
        serde_json::to_value(QuorumCertificateViewStub {
            type_name: "QuorumCertificate",
        })
        .expect("QC stub serializes")
    }

    /// Reconstruct the aggregated signature from the stored votes.
    ///
    /// Every vote must share the same digest, and the voter's public key must be
    /// resolvable.
    pub fn construct_aggregated_signature<F>(&self, public_key_of: F) -> Result<String>
    where
        F: Fn(&str) -> Option<[u8; 48]>,
    {
        let mut accumulator = BlsAggregator::new();
        let mut vote_digest: Option<String> = None;
        for (voter_id, vote) in &self.vote_collected {
            let digest = vote.to_digest();
            match &vote_digest {
                None => {
                    accumulator.init(digest.as_bytes());
                    vote_digest = Some(digest);
                }
                Some(existing) if existing != &digest => {
                    return Err(BlockChainError::io_msg(format!(
                        "Failed to sign the QC. Reason: the vote is malformed. {}",
                        vote.to_json_string()
                    )));
                }
                _ => {}
            }
            let public_key = public_key_of(voter_id).ok_or_else(|| {
                BlockChainError::io_msg(format!(
                    "Failed to sign the QC. Reason: no public key for voter {}",
                    voter_id
                ))
            })?;
            let sig = b64_mime_decode(&vote.signature)
                .or_else(|_| crate::crypto::b64_decode(&vote.signature))
                .map_err(|_| {
                    BlockChainError::io_msg("Failed to sign the QC. Reason: bad vote signature base64")
                })?;
            if sig.len() != 96 {
                return Err(BlockChainError::io_msg(
                    "Failed to sign the QC. Reason: bad vote signature length",
                ));
            }
            let sig_arr: [u8; 96] = sig.try_into().unwrap();
            accumulator.add(&public_key, &sig_arr)?;
        }
        Ok(b64_mime_encode(&accumulator.signature()))
    }

    /// Sign the QC (populate `aggregated_signature`).
    pub fn sign<F>(&mut self, public_key_of: F) -> Result<()>
    where
        F: Fn(&str) -> Option<[u8; 48]>,
    {
        let signature = self.construct_aggregated_signature(public_key_of)?;
        self.aggregated_signature = Some(signature);
        Ok(())
    }

    /// Verify the aggregated BLS signature against the voters' public keys.
    ///
    /// Every collected vote must share one digest; the stored aggregate
    /// signature must verify under the sum of the voters' BLS public keys.
    pub fn verify_signature<F>(&self, public_key_of: F) -> Result<bool>
    where
        F: Fn(&str) -> Option<[u8; 48]>,
    {
        let mut public_keys: Vec<[u8; 48]> = Vec::with_capacity(self.vote_collected.len());
        let mut vote_digest: Option<String> = None;
        for (voter_id, vote) in &self.vote_collected {
            let digest = vote.to_digest();
            match &vote_digest {
                None => vote_digest = Some(digest),
                Some(existing) if existing != &digest => return Ok(false),
                _ => {}
            }
            let public_key = match public_key_of(voter_id) {
                Some(pk) => pk,
                None => return Ok(false),
            };
            public_keys.push(public_key);
        }
        let digest = match vote_digest {
            Some(d) => d,
            None => return Ok(false),
        };
        let stored = match self.aggregated_signature.as_deref() {
            Some(s) => s,
            None => return Ok(false),
        };
        let stored_bytes = match b64_mime_decode(stored)
            .or_else(|_| crate::crypto::b64_decode(stored))
        {
            Ok(b) if b.len() == 96 => b,
            _ => return Ok(false),
        };
        let stored_arr: [u8; 96] = stored_bytes.try_into().unwrap();
        Ok(crate::crypto::bls_aggregate_verify(
            &public_keys,
            digest.as_bytes(),
            &stored_arr,
        ))
    }

    /// The full JSON rendering.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).expect("quorum certificate serializes")
    }

    /// The full rendering as a [`serde_json::Value`].
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("quorum certificate serializes")
    }

    /// The `votes` sub-object (keyed by node id, sorted).
    pub fn votes_json_value(&self) -> serde_json::Value {
        serde_json::to_value(&self.vote_collected).expect("votes serialize")
    }

    /// Parse a QC from JSON text.
    pub fn from_json(json: &str) -> Result<QuorumCertificate> {
        serde_json::from_str(json).map_err(BlockChainError::json)
    }

    /// Rebuild a QC from its JSON representation.
    pub fn from_value(value: &serde_json::Value) -> Result<QuorumCertificate> {
        serde_json::from_value(value.clone()).map_err(BlockChainError::json)
    }
}

/// The bare `{"type":"QuorumCertificate"}` view stub.
#[derive(Serialize)]
pub(crate) struct QuorumCertificateViewStub {
    #[serde(rename = "type")]
    pub(crate) type_name: &'static str,
}

/// Wire layout of the full QC JSON: `"type"` first, then the remaining
/// members alphabetically.
#[derive(Serialize, Deserialize)]
struct QuorumCertificateWire {
    #[serde(rename = "type", default = "quorum_certificate_type")]
    type_name: String,
    #[serde(rename = "aggregated_signature", default)]
    aggregated_signature: Option<String>,
    #[serde(rename = "blockId", default)]
    block_id: Option<String>,
    #[serde(
        rename = "creationTime",
        default = "epoch_timestamp",
        serialize_with = "serialize_timestamp",
        deserialize_with = "deserialize_timestamp_lenient"
    )]
    creation_time: OffsetDateTime,
    #[serde(rename = "leaderId", default)]
    leader_id: Option<String>,
    #[serde(rename = "parentBlockId", default)]
    parent_block_id: Option<String>,
    #[serde(
        rename = "viewNumber",
        default,
        serialize_with = "serialize_view_number",
        deserialize_with = "deserialize_view_number"
    )]
    view_number: i64,
    #[serde(rename = "votes", default)]
    votes: std::collections::BTreeMap<String, Vote>,
}

fn quorum_certificate_type() -> String {
    "QuorumCertificate".to_string()
}

impl From<QuorumCertificateWire> for QuorumCertificate {
    fn from(wire: QuorumCertificateWire) -> Self {
        QuorumCertificate {
            vote_collected: wire.votes,
            block_id: wire.block_id.unwrap_or_default(),
            view_number: wire.view_number,
            aggregated_signature: wire.aggregated_signature,
            parent_block_id: wire.parent_block_id.unwrap_or_default(),
            leader_id: wire.leader_id.unwrap_or_default(),
            creation_time: wire.creation_time,
        }
    }
}

impl From<QuorumCertificate> for QuorumCertificateWire {
    fn from(qc: QuorumCertificate) -> Self {
        QuorumCertificateWire {
            type_name: quorum_certificate_type(),
            aggregated_signature: qc.aggregated_signature,
            block_id: Some(qc.block_id),
            creation_time: qc.creation_time,
            leader_id: Some(qc.leader_id),
            parent_block_id: Some(qc.parent_block_id),
            view_number: qc.view_number,
            votes: qc.vote_collected,
        }
    }
}
