//! Runtime environment for the consensus layer.
//!
//! Node identity, keys, Byzantine threshold, folders and the validator set are
//! supplied through traits, so a node can be constructed, tested and run without
//! process-wide mutable state.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::data::RoutingTableEntry;
use crate::error::{BlockChainError, Result};

/// The node's own identity, keys, quorum parameters and data folders.
///
/// Supplied to the consensus layer.
pub trait NodeEnvironment: Send + Sync {
    /// The node id (Base64 X.509 public key).
    fn node_id(&self) -> &str;

    /// The node's BLS key pair (private key + derived public key).
    fn key_pair(&self) -> &crate::crypto::BlsKeyPair;

    /// The number of Byzantine generals tolerated.
    fn byzantine_generals(&self) -> i32;

    /// The number of redundant nodes.
    fn redundant_nodes(&self) -> i32;

    /// The required quorum size (2f + r).
    fn min_loyalists(&self) -> i32 {
        self.byzantine_generals() * 2 + self.redundant_nodes()
    }

    /// The total validator count (3f + r).
    fn validator_num(&self) -> i32 {
        self.byzantine_generals() * 3 + self.redundant_nodes()
    }

    /// The consensus data directory.
    fn consensus_dir(&self) -> PathBuf;

    /// The per-view block index directory.
    fn block_index_dir(&self) -> PathBuf {
        self.consensus_dir().join(crate::constants::DEFAULT_BLOCKRESULT_INDEX)
    }

    /// The configuration directory.
    fn conf_dir(&self) -> PathBuf;

    /// All routing-table entries, including non-validators.
    fn all_entries(&self) -> Vec<RoutingTableEntry>;

    /// Whether to migrate legacy view numbers to the current epoch-millisecond
    /// scheme on startup.  Production nodes migrate; tests and offline/simulated
    /// nodes usually want small sequential views, so the
    /// default implementation returns `true` and can be overridden.
    fn migrate_view_number_enabled(&self) -> bool {
        true
    }
}

/// The current validator set.
///
/// behind a lock.  A `ValidatorSet` is cheap to clone (it shares its inner map
/// when instances are wrapped in `Arc`).
pub trait ValidatorSet: Send + Sync {
    /// Look up a validator by node id.
    fn validator(&self, node_id: &str) -> Option<RoutingTableEntry>;

    /// All validators, keyed by node id (sorted by key).
    fn validators(&self) -> BTreeMap<String, RoutingTableEntry>;

    /// The set of validator node ids.
    fn validator_ids(&self) -> Vec<String> {
        self.validators().keys().cloned().collect()
    }

    /// Resolve a validator's raw BLS public key.
    fn public_key_of(&self, node_id: &str) -> Option<[u8; 48]> {
        self.validator(node_id).map(|e| *e.public_key())
    }
}

/// A trivial [`ValidatorSet`] backed by a fixed map.
#[derive(Debug, Clone, Default)]
pub struct FixedValidatorSet {
    validators: BTreeMap<String, RoutingTableEntry>,
}

impl FixedValidatorSet {
    /// Build from a map of node id to entry.
    pub fn new(validators: BTreeMap<String, RoutingTableEntry>) -> Self {
        FixedValidatorSet { validators }
    }

    /// Build from a slice of entries, keyed by node id.
    pub fn from_entries(entries: impl IntoIterator<Item = RoutingTableEntry>) -> Self {
        let validators = entries
            .into_iter()
            .map(|e| (e.node_id().to_string(), e))
            .collect();
        FixedValidatorSet { validators }
    }

    /// Insert or replace a validator.
    pub fn insert(&mut self, entry: RoutingTableEntry) {
        self.validators
            .insert(entry.node_id().to_string(), entry);
    }
}

impl ValidatorSet for FixedValidatorSet {
    fn validator(&self, node_id: &str) -> Option<RoutingTableEntry> {
        self.validators.get(node_id).cloned()
    }

    fn validators(&self) -> BTreeMap<String, RoutingTableEntry> {
        self.validators.clone()
    }
}

/// A convenience handle for a shared validator set.
pub type SharedValidatorSet = Arc<dyn ValidatorSet>;

/// A convenience handle for a shared node environment.
pub type SharedEnvironment = Arc<dyn NodeEnvironment>;

/// Validate that a routing table has enough entries to start the blockchain.
pub fn is_enough_to_start_block_chain(entry_count: usize, validator_num: i32) -> bool {
    entry_count as i32 >= validator_num
}

/// Error helper: the node is not a validator.
pub fn not_a_validator() -> BlockChainError {
    BlockChainError::io_msg("the local node is not a validator")
}

/// Error helper: a routing lookup failed.
pub fn validator_not_found(node_id: &str) -> Result<RoutingTableEntry> {
    Err(BlockChainError::io_msg(format!(
        "validator not found: {}",
        node_id
    )))
}
