//! Test-support utilities: an in-memory [`NodeEnvironment`], a
//! [`crate::environment::ValidatorSet`] builder, and a capture transport.
//!
//! These are compiled only for tests (`cfg(test)` callers and integration
//! tests) but are part of the public API so integration tests can reuse them.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::crypto::BlsKeyPair;
use crate::data::RoutingTableEntry;
use crate::environment::{FixedValidatorSet, NodeEnvironment};
use crate::rpc_client::{NodeResult, Transport};

/// A [`NodeEnvironment`] for tests and examples.
pub struct TestEnvironment {
    key_pair: BlsKeyPair,
    node_id: String,
    byzantine_generals: i32,
    redundant_nodes: i32,
    consensus_dir: PathBuf,
    conf_dir: PathBuf,
    entries: Vec<RoutingTableEntry>,
    migrate_view_number: bool,
}

impl TestEnvironment {
    /// Build an environment from a key pair, folders and the routing entries.
    pub fn new(
        key_pair: BlsKeyPair,
        byzantine_generals: i32,
        redundant_nodes: i32,
        consensus_dir: impl Into<PathBuf>,
        conf_dir: impl Into<PathBuf>,
        entries: Vec<RoutingTableEntry>,
    ) -> Self {
        let node_id = key_pair.node_id();
        TestEnvironment {
            key_pair,
            node_id,
            byzantine_generals,
            redundant_nodes,
            consensus_dir: consensus_dir.into(),
            conf_dir: conf_dir.into(),
            entries,
            migrate_view_number: true,
        }
    }

    /// Disable epoch-millisecond view migration (small sequential views).
    pub fn without_view_migration(mut self) -> Self {
        self.migrate_view_number = false;
        self
    }
}

impl NodeEnvironment for TestEnvironment {
    fn node_id(&self) -> &str {
        &self.node_id
    }

    fn key_pair(&self) -> &BlsKeyPair {
        &self.key_pair
    }

    fn byzantine_generals(&self) -> i32 {
        self.byzantine_generals
    }

    fn redundant_nodes(&self) -> i32 {
        self.redundant_nodes
    }

    fn consensus_dir(&self) -> PathBuf {
        self.consensus_dir.clone()
    }

    fn conf_dir(&self) -> PathBuf {
        self.conf_dir.clone()
    }

    fn all_entries(&self) -> Vec<RoutingTableEntry> {
        self.entries.clone()
    }

    fn migrate_view_number_enabled(&self) -> bool {
        self.migrate_view_number
    }
}

/// Build a validator set from a slice of key pairs, using their node ids.
pub fn validator_set_from_keys(keys: &[BlsKeyPair]) -> FixedValidatorSet {
    let entries = keys
        .iter()
        .enumerate()
        .map(|(i, kp)| {
            RoutingTableEntry::from_public_key(kp.public_key_bytes(), format!("http://node{i}:8080/"))
        });
    FixedValidatorSet::from_entries(entries)
}

/// The routing entries for a slice of key pairs.
pub fn entries_from_keys(keys: &[BlsKeyPair]) -> Vec<RoutingTableEntry> {
    keys.iter()
        .enumerate()
        .map(|(i, kp)| {
            RoutingTableEntry::from_public_key(kp.public_key_bytes(), format!("http://node{i}:8080/"))
        })
        .collect()
}

/// A transport that records every call and returns configurable results.
#[derive(Default)]
pub struct CaptureTransport {
    pub posted: Mutex<Vec<(Vec<String>, String)>>,
    pub gotten: Mutex<Vec<Vec<String>>>,
    /// Per-url canned responses (body, status).
    pub responses: Mutex<BTreeMap<String, (String, i32)>>,
}

impl CaptureTransport {
    /// Create an empty capture transport.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a canned response for a url.
    pub fn respond(&self, url: impl Into<String>, body: impl Into<String>, status: i32) {
        self.responses
            .lock()
            .unwrap()
            .insert(url.into(), (body.into(), status));
    }

    fn result_for(&self, url: String) -> NodeResult {
        match self.responses.lock().unwrap().get(&url) {
            Some((body, status)) => NodeResult::http_response(url, *status, body.clone(), 1),
            None => NodeResult::http_response(url, 202, String::new(), 1),
        }
    }
}

#[async_trait::async_trait]
impl Transport for CaptureTransport {
    async fn post_many(&self, urls: Vec<String>, payload: String) -> Vec<NodeResult> {
        self.posted.lock().unwrap().push((urls.clone(), payload));
        urls.into_iter().map(|u| self.result_for(u)).collect()
    }

    async fn get_many(&self, urls: Vec<String>) -> Vec<NodeResult> {
        self.gotten.lock().unwrap().push(urls.clone());
        urls.into_iter().map(|u| self.result_for(u)).collect()
    }
}
