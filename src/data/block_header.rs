//! Block headers.
//!
//! The block id is `sha256(json)` (lower-case hex) where `json` is the *view* rendering of only
//! `chainId`, `justifyQC` (empty stub), `parentId`, `payloadDigest` and
//! `viewNumber`.

use crate::constants::DEFAULT_CHAIN_ID;
use crate::crypto::sha256_hex;
use crate::error::{BlockChainError, Result};
use crate::json::{JsonObject, JsonValue};

use super::QuorumCertificate;

/// The block header.
#[derive(Debug, Clone, PartialEq)]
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
    /// Whether this is a business block (as opposed to a control block).
    pub is_business: bool,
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
            is_business: false,
        }
    }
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
        let mut obj = JsonObject::typed("BlockHeader");
        obj.set("chainId", self.chain_id.clone());
        obj.set("justifyQC", self.justify_qc.view_stub_json_value());
        obj.set("parentId", self.parent_id.clone());
        obj.set("payloadDigest", self.payload_digest.clone());
        obj.set("viewNumber", JsonValue::view_number(self.view_number));
        obj.render()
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
        self.to_json_value().render()
    }

    /// The full rendering as a [`JsonValue`].
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonObject::typed("BlockHeader");
        obj.set("blockId", self.block_id.clone());
        obj.set("chainId", self.chain_id.clone());
        obj.set("isBussiness", self.is_business);
        obj.set("justifyQC", self.justify_qc.to_json_value());
        obj.set("leaderId", self.leader_id.clone());
        obj.set("parentId", self.parent_id.clone());
        obj.set("payloadDigest", self.payload_digest.clone());
        obj.set("viewNumber", JsonValue::view_number(self.view_number));
        JsonValue::Object(obj)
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

    /// Rebuild a header from its JSON representation.
    ///
    /// This tolerates the `"type"` discriminator and the string-encoded view
    /// number produced by [`to_json_value`](Self::to_json_value).
    pub fn from_value(value: &serde_json::Value) -> Result<BlockHeader> {
        let obj = value
            .as_object()
            .ok_or_else(|| BlockChainError::io_msg("block header is not a JSON object"))?;
        let mut header = BlockHeader::new();
        header.chain_id = get_string(obj, "chainId").unwrap_or_else(|| DEFAULT_CHAIN_ID.to_string());
        header.payload_digest = get_string(obj, "payloadDigest").unwrap_or_default();
        header.parent_id = get_string(obj, "parentId").unwrap_or_default();
        header.view_number = get_view_number(obj, "viewNumber").unwrap_or(0);
        header.block_id = get_string(obj, "blockId").unwrap_or_default();
        header.leader_id = get_string(obj, "leaderId").unwrap_or_default();
        header.is_business = obj
            .get("isBussiness")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(qc) = obj.get("justifyQC") {
            if !qc.is_null() {
                header.justify_qc = QuorumCertificate::from_value(qc)?;
            }
        }
        Ok(header)
    }
}

/// Read a string property, returning `None` when absent or JSON null.
fn get_string(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<String> {
    obj.get(key).and_then(|v| v.as_str()).map(|s| s.to_string())
}

/// Read a view number that may be a JSON string (18-digit) or a number.
fn get_view_number(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<i64> {
    match obj.get(key) {
        Some(serde_json::Value::String(s)) => s.trim().parse::<i64>().ok(),
        Some(serde_json::Value::Number(n)) => n.as_i64(),
        _ => None,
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
