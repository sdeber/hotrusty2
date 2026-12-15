//! System-wide constants used by the consensus layer.
//!
//! Only the values the consensus layer depends on are reproduced here.

/// REST servlet base name, prepended to every blockchain RPC path.
pub const SERVLET_BASE_NAME: &str = "hotrusty2";

/// Directory holding the consensus REST endpoints.
pub const REST_BLOCKCHAIN_DIRECTORY: &str = "/rest/blockchain/";

/// Default chain identifier embedded in every block header.
pub const DEFAULT_CHAIN_ID: &str = "hotrusty_chain";

/// Sub-directory (under the node home) holding consensus state.
pub const DEFAULT_CONSENSUS_DIR: &str = "consensus";

/// Sub-directory of the consensus directory holding the per-view block index.
pub const DEFAULT_BLOCKRESULT_INDEX: &str = "index";

/// Default portfolio directory (relative to the node home).
pub const DEFAULT_PORTFOLIO_DIR: &str = "portfolio";

/// Human readable name of the consensus-state file written under the conf dir.
pub const CONSENSUS_STATE_FILE: &str = "consensus_layer.json";

/// Length, in milliseconds, of a live view.  `LEADER_HEARTBEAT_INTERVAL * 2`.
pub const VIEW_TIMER_SECONDS: u64 = 60;

/// Interval between leader heartbeat blocks, in seconds.
pub const LEADER_HEARTBEAT_INTERVAL_SECONDS: u64 = 30;

/// Number of Byzantine generals in production.
pub const PROD_NUMBER_OF_BYZANTINE_GENERALS: i32 = 4;

/// Number of redundant nodes in production.
pub const PROD_NUMBER_OF_REDUNDANT_NODES: i32 = 1;

/// Number of Byzantine generals in non-production networks.
pub const NON_PROD_NUMBER_OF_BYZANTINE_GENERALS: i32 = 2;

/// Number of redundant nodes in non-production networks.
pub const NON_PROD_NUMBER_OF_REDUNDANT_NODES: i32 = 1;

/// Width, in bits, of an address (and of the truncated SHA used as a block ID).
pub const MAXIMUM_ROUTING_DISTANCE: usize = 128;

/// Width, in bytes, of an address (`MAXIMUM_ROUTING_DISTANCE / 8`).
pub const MAXIMUM_ROUTING_DISTANCE_BYTES: usize = MAXIMUM_ROUTING_DISTANCE / 8;

/// Width, in hex characters, of an address (`MAXIMUM_ROUTING_DISTANCE_BYTES * 2`).
pub const MAXIMUM_ROUTING_DISTANCE_STRING_LENGTH: usize = MAXIMUM_ROUTING_DISTANCE_BYTES * 2;

/// Epoch (milliseconds since the Unix epoch) used by `migrate_view_number`.
///
/// Epoch of `2026-11-10T15:10:00Z` in milliseconds.
pub const VIEW_NUMBER_EPOCH_MILLIS: i64 = 1_794_323_400_000;

/// Default number of validators required before the consensus layer starts.
pub const DEFAULT_MIN_NUMBER_OF_VALIDATORS: i32 = 4;

/// Domain separator mixed into a block-proposal signature digest.
pub const PROPOSAL_DOMAIN: &str = "hotrusty/hotstuff2/proposal";

/// Domain separator mixed into a vote digest.
pub const VOTE_DOMAIN: &str = "hotrusty/hotstuff2/vote";

/// Domain separator mixed into a quorum-certificate digest.
pub const QC_DOMAIN: &str = "hotrusty/hotstuff2/qc";

/// Domain separator mixed into a new-view (view-timeout) digest.
pub const VIEW_TIMEOUT_DOMAIN: &str = "hotrusty/hotstuff2/newview";

/// REST path fragment for proposing a block to replicas.
pub const REST_PROPOSE: &str = "propose";

/// REST path fragment for gossiping a view timeout.
pub const REST_VIEW_TIMEOUT: &str = "viewtimeout";

/// REST path fragment for gossiping a quorum certificate.
pub const REST_QC_GOSSIP: &str = "qcgossip";

/// REST path fragment for publishing a committed block result.
pub const REST_BLOCK_RESULTS: &str = "blockproposalresults";

/// REST path fragment for sending a vote to the leader.
pub const REST_VOTE: &str = "vote";

/// REST path fragment for fetching a peer's high QC.
pub const REST_FETCH_HIGH_QC: &str = "fetchhighqc";

/// REST path fragment for reading a peer's current leader.
pub const REST_GET_CURRENT_LEADER: &str = "getcurrentleader";

/// REST path fragment for creating a block via a remote leader.
pub const REST_CREATE_BLOCK: &str = "createblock";

/// REST path fragment for reading a peer's current view number.
pub const REST_CURRENT_VIEW_NUMBER: &str = "currentviewnumber";

/// Compose the full RPC URL suffix for a blockchain command.
///
/// Compose `SERVLET_BASE_NAME + REST_BLOCKCHAIN_DIRECTORY + command`.
pub fn blockchain_command_path(command: &str) -> String {
    format!("{}{}{}", SERVLET_BASE_NAME, REST_BLOCKCHAIN_DIRECTORY, command)
}
