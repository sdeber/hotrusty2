//! Block headers.
//!
//! The block id is `sha256(json)` (lower-case hex) where `json` is the *view* rendering of only
//! `chainId`, `justifyQC` (empty stub), `parentId`, `payloadDigest` and
//! `viewNumber`.

use serde::{Deserialize, Serialize};

use crate::constants::DEFAULT_CHAIN_ID;
use crate::crypto::sha256_hex;
use crate::error::{BlockChainError, Result};
use crate::json::{deserialize_view_number, serialize_view_number};

use super::quorum_certificate::QuorumCertificateViewStub;
use super::QuorumCertificate;

/// The block header.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "BlockHeaderWire", into = "BlockHeaderWire")]
pub struct BlockHeader {
    /// Chain identifier.
    pub chain_id: String,
    /// Digest of the block payload.
    pub payload_digest: String,
    /// Id of the parent block.
    pub parent_id: String,
    /// View number in which the block was proposed.
    pub view_number: i64,
    /// The QC justifying the parent block.
    pub justify_qc: QuorumCertificate,
    /// The computed block id.
    pub block_id: String,
    /// Node id of the leader that proposed the block.
    pub leader_id: String,
    /// Whether this is a control block (as opposed to a business block).
    pub is_control: bool,
}

impl Default for BlockHeader {
    fn default() -> Self {
        BlockHeader {
            chain_id: DEFAULT_CHAIN_ID.to_string(),
            payload_digest: String::new(),
            parent_id: String::new(),
            view_number: 0,
            justify_qc: QuorumCertificate::default(),
            block_id: String::new(),
            leader_id: String::new(),
            is_control: true,
        }
    }
}

/// Wire layout of the full header JSON: `"type"` first, then the remaining
/// members alphabetically.
#[derive(Serialize, Deserialize)]
struct BlockHeaderWire {
    #[serde(rename = "type", default = "block_header_type")]
    type_name: String,
    #[serde(rename = "blockId", default)]
    block_id: Option<String>,
    #[serde(rename = "chainId", default)]
    chain_id: Option<String>,
    #[serde(rename = "isControl", default)]
    is_control: Option<bool>,
    #[serde(rename = "justifyQC", default)]
    justify_qc: Option<QuorumCertificate>,
    #[serde(rename = "leaderId", default)]
    leader_id: Option<String>,
    #[serde(rename = "parentId", default)]
    parent_id: Option<String>,
    #[serde(rename = "payloadDigest", default)]
    payload_digest: Option<String>,
    #[serde(
        rename = "viewNumber",
        default,
        serialize_with = "serialize_view_number",
        deserialize_with = "deserialize_view_number"
    )]
    view_number: i64,
}

fn block_header_type() -> String {
    "BlockHeader".to_string()
}

impl From<BlockHeaderWire> for BlockHeader {
    fn from(wire: BlockHeaderWire) -> Self {
        BlockHeader {
            chain_id: wire
                .chain_id
                .unwrap_or_else(|| DEFAULT_CHAIN_ID.to_string()),
            payload_digest: wire.payload_digest.unwrap_or_default(),
            parent_id: wire.parent_id.unwrap_or_default(),
            view_number: wire.view_number,
            justify_qc: wire.justify_qc.unwrap_or_default(),
            block_id: wire.block_id.unwrap_or_default(),
            leader_id: wire.leader_id.unwrap_or_default(),
            is_control: wire.is_control.unwrap_or(true),
        }
    }
}

impl From<BlockHeader> for BlockHeaderWire {
    fn from(header: BlockHeader) -> Self {
        BlockHeaderWire {
            type_name: block_header_type(),
            block_id: Some(header.block_id),
            chain_id: Some(header.chain_id),
            is_control: Some(header.is_control),
            justify_qc: Some(header.justify_qc),
            leader_id: Some(header.leader_id),
            parent_id: Some(header.parent_id),
            payload_digest: Some(header.payload_digest),
            view_number: header.view_number,
        }
    }
}

/// The block-id *view* rendering: only `chainId`, the `justifyQC` stub,
/// `parentId`, `payloadDigest` and `viewNumber`.
#[derive(Serialize)]
struct BlockHeaderViewWire<'a> {
    #[serde(rename = "type")]
    type_name: &'static str,
    #[serde(rename = "chainId")]
    chain_id: &'a str,
    #[serde(rename = "justifyQC")]
    justify_qc: QuorumCertificateViewStub,
    #[serde(rename = "parentId")]
    parent_id: &'a str,
    #[serde(rename = "payloadDigest")]
    payload_digest: &'a str,
    #[serde(rename = "viewNumber", serialize_with = "serialize_view_number")]
    view_number: i64,
}

impl BlockHeader {
    /// A new header with the default chain id and empty payload.
    pub fn new() -> Self {
        Self::default()
    }

    /// Populate `justifyQC`, `viewNumber`, `parentId`, `leaderId` and compute the
    /// block id.
    pub fn populate_justification(
        &mut self,
        justify_qc: &QuorumCertificate,
        view_number: i64,
        leader_id: &str,
    ) -> Result<()> {
        self.justify_qc = justify_qc.clone();
        self.view_number = view_number;
        self.parent_id = justify_qc.block_id.clone();
        self.leader_id = leader_id.to_string();
        self.block_id = self
            .compute_block_id()
            .ok_or_else(|| BlockChainError::io_msg("failed to compute the block id"))?;
        Ok(())
    }

    /// The *view* rendering used to derive the block id.
    ///
    /// Only `chainId`, `justifyQC`, `parentId`, `payloadDigest` and `viewNumber`
    /// appear, with the `justifyQC` reduced to its bare
    /// `{"type":"QuorumCertificate"}` stub.
    pub fn block_id_json(&self) -> String {
        let view = BlockHeaderViewWire {
            type_name: "BlockHeader",
            chain_id: &self.chain_id,
            justify_qc: QuorumCertificateViewStub {
                type_name: "QuorumCertificate",
            },
            parent_id: &self.parent_id,
            payload_digest: &self.payload_digest,
            view_number: self.view_number,
        };
        serde_json::to_string(&view).expect("block header view serializes")
    }

    /// Compute the block id from the current mandatory fields, or `None` when a
    /// mandatory field is missing.

    pub fn compute_block_id(&self) -> Option<String> {
        if !self.payload_digest.is_empty()
            && !self.parent_id.is_empty()
            && self.view_number >= 0
            && !self.justify_qc.block_id.is_empty()
        {
            return Some(sha256_hex(&self.block_id_json()));
        }
        // An "empty" QC (no blockId) is an unpopulated default, so treat it as
        // absent.
        None
    }

    /// The full JSON rendering (all properties).
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).expect("block header serializes")
    }

    /// The full rendering as a [`serde_json::Value`].
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("block header serializes")
    }

    /// Basic structural validation.
    pub fn verify_block(&self) -> Result<()> {
        if self.payload_digest.is_empty() {
            return Err(BlockChainError::io_msg("Payload digest is empty"));
        }
        if self.block_id != self.compute_block_id().unwrap_or_default() {
            return Err(BlockChainError::io_msg("Block hash is wrong"));
        }
        Ok(())
    }

    /// The genesis block header.
    pub fn create_genesis_block() -> BlockHeader {
        let mut genesis = BlockHeader::new();
        genesis.block_id = "hotrusty-genesis-block".to_string();
        genesis.leader_id = "dummy".to_string();
        genesis.parent_id = "none".to_string();
        genesis.payload_digest = "hotrusty-genesis-block".to_string();
        genesis.view_number = 0;
        genesis.justify_qc = QuorumCertificate::from_header(&genesis);
        genesis
    }

    /// Parse a header from JSON text.
    pub fn from_json(json: &str) -> Result<BlockHeader> {
        serde_json::from_str(json).map_err(BlockChainError::json)
    }

    /// Rebuild a header from its JSON representation.
    ///
    /// This tolerates the `"type"` discriminator and the string-encoded view
    /// number produced by serde serialization.
    pub fn from_value(value: &serde_json::Value) -> Result<BlockHeader> {
        serde_json::from_value(value.clone()).map_err(BlockChainError::json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_has_expected_ids() {
        let g = BlockHeader::create_genesis_block();
        assert_eq!(g.block_id, "hotrusty-genesis-block");
        assert_eq!(g.justify_qc.block_id, "hotrusty-genesis-block");
    }

    #[test]
    fn block_id_json_layout() {
        let mut qc = QuorumCertificate::default();
        qc.block_id = "qcv0".into();
        qc.view_number = 7;
        let mut h = BlockHeader::new();
        h.payload_digest = "payload-alpha".into();
        h.parent_id = "parent-beta".into();
        h.view_number = 42;
        h.justify_qc = qc;
        assert_eq!(
            h.block_id_json(),
            r#"{"type":"BlockHeader","chainId":"hotrusty_chain","justifyQC":{"type":"QuorumCertificate"},"parentId":"parent-beta","payloadDigest":"payload-alpha","viewNumber":"42"}"#
        );
    }
}
