//! Results and small state records:
//! `BlockProposalResult`, `NodeState`, `NodeInitResult` and `ViewIndexPage`.

use serde::{Deserialize, Serialize};

use crate::crypto::b64_encode;
use crate::error::{BlockChainError, Result};
use crate::json::{
    deserialize_timestamp_lenient, epoch_timestamp, serialize_timestamp, OffsetDateTime,
};
use crate::rpc::block_finder::ViewIndexEntry;

use super::{BlockHeader, QuorumCertificate};

/// The result of a committed block proposal.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(from = "BlockProposalResultWire", into = "BlockProposalResultWire")]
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
        serde_json::to_string(self).expect("block proposal result serializes")
    }

    /// The full rendering as a [`serde_json::Value`].
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("block proposal result serializes")
    }

    /// Parse a committed result from the JSON written to disk.
    pub fn from_json(json: &str) -> Result<BlockProposalResult> {
        serde_json::from_str(json).map_err(BlockChainError::json)
    }

    /// Parse a committed result from an already-decoded JSON value.
    pub fn from_value(value: &serde_json::Value) -> Result<BlockProposalResult> {
        serde_json::from_value(value.clone()).map_err(BlockChainError::json)
    }
}

/// Wire layout of the result JSON: `"type"` first, then the remaining members
/// alphabetically.
#[derive(Serialize, Deserialize)]
struct BlockProposalResultWire {
    #[serde(rename = "type", default = "block_proposal_result_type")]
    type_name: String,
    #[serde(rename = "blockHeader", default, deserialize_with = "crate::json::null_as_default")]
    block_header: Option<BlockHeader>,
    #[serde(rename = "commitQC", default, deserialize_with = "crate::json::null_as_default")]
    commit_qc: Option<QuorumCertificate>,
    #[serde(rename = "confirmQC", default, deserialize_with = "crate::json::null_as_default")]
    confirm_qc: Option<QuorumCertificate>,
}

fn block_proposal_result_type() -> String {
    "BlockProposalResult".to_string()
}

impl From<BlockProposalResultWire> for BlockProposalResult {
    fn from(wire: BlockProposalResultWire) -> Self {
        BlockProposalResult {
            block_header: wire.block_header,
            confirm_qc: wire.confirm_qc,
            commit_qc: wire.commit_qc,
        }
    }
}

impl From<BlockProposalResult> for BlockProposalResultWire {
    fn from(result: BlockProposalResult) -> Self {
        BlockProposalResultWire {
            type_name: block_proposal_result_type(),
            block_header: result.block_header,
            commit_qc: result.commit_qc,
            confirm_qc: result.confirm_qc,
        }
    }
}

/// The persisted consensus-node state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "NodeStateWire", into = "NodeStateWire")]
pub struct NodeState {
    /// Last time the high QC changed.
    pub last_update_time: OffsetDateTime,
    /// The locked QC.
    pub locked_qc: Option<QuorumCertificate>,
    /// The high QC.
    pub high_qc: Option<QuorumCertificate>,
}

impl Default for NodeState {
    fn default() -> Self {
        NodeState {
            last_update_time: OffsetDateTime::UNIX_EPOCH,
            locked_qc: None,
            high_qc: None,
        }
    }
}

impl NodeState {
    /// Set the high QC and stamp the update time.
    pub fn set_high_qc(&mut self, qc: QuorumCertificate) {
        self.last_update_time = OffsetDateTime::now_utc();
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
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(from = "ViewIndexPageWire", into = "ViewIndexPageWire")]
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
        serde_json::to_string(self).expect("view index page serializes")
    }

    /// The full rendering as a [`serde_json::Value`].
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("view index page serializes")
    }
}

/// Wire layout of the view-index page JSON: `"type"` first, then the remaining
/// members alphabetically.
#[derive(Serialize, Deserialize)]
struct ViewIndexPageWire {
    #[serde(rename = "type", default = "view_index_page_type")]
    type_name: String,
    #[serde(rename = "entries", default)]
    entries: Vec<ViewIndexEntry>,
    #[serde(rename = "start_index", default)]
    start_index: i64,
    #[serde(rename = "total_count", default)]
    total_count: i32,
}

fn view_index_page_type() -> String {
    "ViewIndexPage".to_string()
}

impl From<ViewIndexPageWire> for ViewIndexPage {
    fn from(wire: ViewIndexPageWire) -> Self {
        ViewIndexPage {
            total_count: wire.total_count,
            start_index: wire.start_index,
            entries: wire.entries,
        }
    }
}

impl From<ViewIndexPage> for ViewIndexPageWire {
    fn from(page: ViewIndexPage) -> Self {
        ViewIndexPageWire {
            type_name: view_index_page_type(),
            entries: page.entries,
            start_index: page.start_index,
            total_count: page.total_count,
        }
    }
}

/// Wire layout of the persisted node-state JSON (no `"type"` discriminator).
#[derive(Serialize, Deserialize)]
struct NodeStateWire {
    #[serde(rename = "highQC", default)]
    high_qc: Option<QuorumCertificate>,
    #[serde(
        rename = "lastUpdateTime",
        default = "epoch_timestamp",
        serialize_with = "serialize_timestamp",
        deserialize_with = "deserialize_timestamp_lenient"
    )]
    last_update_time: OffsetDateTime,
    #[serde(rename = "lockedQC", default)]
    locked_qc: Option<QuorumCertificate>,
}

impl From<NodeStateWire> for NodeState {
    fn from(wire: NodeStateWire) -> Self {
        NodeState {
            last_update_time: wire.last_update_time,
            locked_qc: wire.locked_qc,
            high_qc: wire.high_qc,
        }
    }
}

impl From<NodeState> for NodeStateWire {
    fn from(state: NodeState) -> Self {
        NodeStateWire {
            high_qc: state.high_qc,
            last_update_time: state.last_update_time,
            locked_qc: state.locked_qc,
        }
    }
}

/// Render a raw signature byte slice as standard Base64.
pub fn encode_signature(sig: &[u8]) -> String {
    b64_encode(sig)
}
