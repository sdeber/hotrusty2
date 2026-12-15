//! Results and small state records:
//! `BlockProposalResult`, `NodeState`, `NodeInitResult` and `ViewIndexPage`.

use crate::crypto::b64_encode;
use crate::error::{BlockChainError, Result};
use crate::json::{JsonObject, JsonValue, Timestamp};
use crate::rpc::block_finder::ViewIndexEntry;

use super::{BlockHeader, QuorumCertificate};

/// The result of a committed block proposal.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BlockProposalResult {
    /// The committed block header.
    pub block_header: Option<BlockHeader>,
    /// The confirm QC.
    pub confirm_qc: Option<QuorumCertificate>,
    /// The commit QC.
    pub commit_qc: Option<QuorumCertificate>,
}

impl BlockProposalResult {
    /// The full JSON rendering.
    pub fn to_json_string(&self) -> String {
        self.to_json_value().render()
    }

    /// The full rendering as a [`JsonValue`].
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonObject::typed("BlockProposalResult");
        obj.set("blockHeader", optional_header_json(self.block_header.as_ref()));
        obj.set("confirmQC", optional_qc_json(self.confirm_qc.as_ref()));
        obj.set("commitQC", optional_qc_json(self.commit_qc.as_ref()));
        JsonValue::Object(obj)
    }

    /// Parse a committed result from the JSON written to disk.
    pub fn from_json(json: &str) -> Result<BlockProposalResult> {
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(BlockChainError::json)?;
        BlockProposalResult::from_value(&value)
    }

    /// Parse a committed result from an already-decoded JSON value.
    pub fn from_value(value: &serde_json::Value) -> Result<BlockProposalResult> {
        let block_header = match value.get("blockHeader") {
            Some(v) if !v.is_null() => Some(BlockHeader::from_value(v)?),
            _ => None,
        };
        let confirm_qc = match value.get("confirmQC") {
            Some(v) if !v.is_null() => Some(QuorumCertificate::from_value(v)?),
            _ => None,
        };
        let commit_qc = match value.get("commitQC") {
            Some(v) if !v.is_null() => Some(QuorumCertificate::from_value(v)?),
            _ => None,
        };
        Ok(BlockProposalResult {
            block_header,
            confirm_qc,
            commit_qc,
        })
    }
}

fn optional_header_json(header: Option<&BlockHeader>) -> JsonValue {
    match header {
        Some(h) => h.to_json_value(),
        None => JsonValue::Null,
    }
}

fn optional_qc_json(qc: Option<&QuorumCertificate>) -> JsonValue {
    match qc {
        Some(q) => q.to_json_value(),
        None => JsonValue::Null,
    }
}

/// The persisted consensus-node state.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeState {
    /// Last time the high QC changed.
    pub last_update_time: Timestamp,
    /// The locked QC.
    pub locked_qc: Option<QuorumCertificate>,
    /// The high QC.
    pub high_qc: Option<QuorumCertificate>,
}

impl Default for NodeState {
    fn default() -> Self {
        NodeState {
            last_update_time: Timestamp::EPOCH,
            locked_qc: None,
            high_qc: None,
        }
    }
}

impl NodeState {
    /// Set the high QC and stamp the update time.
    pub fn set_high_qc(&mut self, qc: QuorumCertificate) {
        self.last_update_time = Timestamp::now();
        self.high_qc = Some(qc);
    }

    /// Set the locked QC.
    pub fn set_locked_qc(&mut self, qc: QuorumCertificate) {
        self.locked_qc = Some(qc);
    }

    /// The high QC's view number, if present.
    pub fn high_qc_view_number(&self) -> Option<i64> {
        self.high_qc.as_ref().map(|q| q.view_number)
    }

    /// The locked QC's view number, if present.
    pub fn locked_qc_view_number(&self) -> Option<i64> {
        self.locked_qc.as_ref().map(|q| q.view_number)
    }
}

/// The result of starting a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeInitResult {
    /// View number of the loaded state.
    pub loaded_view_number: i64,
    /// View number of the high QC.
    pub high_qc_view_number: i64,
}

impl NodeInitResult {
    /// Construct a result.
    pub fn new(loaded_view_number: i64, high_qc_view_number: i64) -> Self {
        NodeInitResult {
            loaded_view_number,
            high_qc_view_number,
        }
    }
}

/// A page of the per-view block index.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ViewIndexPage {
    /// Number of entries on this page.
    pub total_count: i32,
    /// Starting view number of the page.
    pub start_index: i64,
    /// The entries (sorted by view number).
    pub entries: Vec<ViewIndexEntry>,
}

impl ViewIndexPage {
    /// The full JSON rendering.
    pub fn to_json_string(&self) -> String {
        self.to_json_value().render()
    }

    /// The full rendering as a [`JsonValue`].
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonObject::typed("ViewIndexPage");
        obj.set(
            "entries",
            JsonValue::Array(self.entries.iter().map(|e| e.to_json_value()).collect()),
        );
        obj.set("start_index", self.start_index);
        obj.set("total_count", self.total_count as i64);
        JsonValue::Object(obj)
    }
}

/// Render a raw signature byte slice as standard Base64.
pub fn encode_signature(sig: &[u8]) -> String {
    b64_encode(sig)
}
