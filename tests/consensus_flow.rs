//! End-to-end consensus tests: a single node acting as leader, plus a
//! leader → replica proposal/vote/QC handshake, all driven in-process with the
//! [`CaptureTransport`](hotrusty2::testing::CaptureTransport).
//!
//! These exercise the state machine, QC formation, persistence and the
//! RPC fan-out wiring without needing live peers.

use std::sync::Arc;

use hotrusty2::consensus::HotrustyConsensusLayer;
use hotrusty2::crypto::BlsKeyPair;
use hotrusty2::data::QuorumCertificate;
use hotrusty2::environment::{FixedValidatorSet, NodeEnvironment};
use hotrusty2::rpc_client::BlockChainRpc;
use hotrusty2::testing::{entries_from_keys, CaptureTransport, TestEnvironment};

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        let unique = format!(
            "hotstuff2-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        path.push(unique);
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }

    fn consensus(&self) -> std::path::PathBuf {
        self.0.join("consensus")
    }

    fn conf(&self) -> std::path::PathBuf {
        self.0.join("conf")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Build a 4-validator environment where node 0 is the local node.
/// f = 1, r = 1 ⇒ quorum = 2f + r = 3, validator count = 3f + r = 4.
fn build_single_validator(
    tag: &str,
) -> (
    TempDir,
    Arc<HotrustyConsensusLayer>,
    Arc<CaptureTransport>,
    Vec<BlsKeyPair>,
) {
    let keys: Vec<BlsKeyPair> = (1u8..=4).map(|i| BlsKeyPair::from_seed([i; 32])).collect();
    let entries = entries_from_keys(&keys);
    let dir = TempDir::new(tag);
    std::fs::create_dir_all(dir.conf()).unwrap();

    let env = Arc::new(TestEnvironment::new(
        BlsKeyPair::from_seed([1u8; 32]),
        1,
        1,
        dir.consensus(),
        dir.conf(),
        entries,
    )
    .without_view_migration());
    let validator_set = Arc::new(FixedValidatorSet::from_entries(entries_from_keys(&keys)));

    // All four validators (including node 0) eligible to lead.
    // Batch size 10 in the layer ⇒ views 0..9 map to the first validator
    // (node 0), so node 0 is the initial leader.
    let transport = Arc::new(CaptureTransport::new());
    let rpc = BlockChainRpc::with_transport(transport.clone(), env.node_id());
    let layer = HotrustyConsensusLayer::new(env, validator_set, rpc).unwrap();
    (dir, layer, transport, keys)
}

#[tokio::test]
async fn genesis_bootstraps_and_persists_state() {
    let (dir, layer, _transport, _keys) = build_single_validator("genesis");
    layer.bind_self().await;
    let result = layer.start().await.unwrap();
    assert!(result.is_some(), "layer should report an init result");
    let high_qc = layer.get_high_qc().await.expect("genesis high QC");
    assert_eq!(high_qc.block_id, "hotrusty-genesis-block");
    // State must have been written.
    let state_file = dir.conf().join("consensus_layer.json");
    assert!(state_file.exists(), "consensus_layer.json should exist");
    assert!(layer.am_i_validator().await);
}

#[tokio::test]
async fn leader_proposes_and_commits_with_own_vote_over_majority() {
    // Configure quorum = 1 so a lone validator's self-vote forms the QC:
    // f = 0, r = 1 ⇒ min_loyalists = 1.
    let keys: Vec<BlsKeyPair> = vec![BlsKeyPair::from_seed([7u8; 32])];
    let entries = entries_from_keys(&keys);
    let dir = TempDir::new("propose");
    std::fs::create_dir_all(dir.conf()).unwrap();
    let env = Arc::new(TestEnvironment::new(
        BlsKeyPair::from_seed([7u8; 32]),
        0,
        1,
        dir.consensus(),
        dir.conf(),
        entries,
    )
    .without_view_migration());
    let validator_set = Arc::new(FixedValidatorSet::from_entries(entries_from_keys(&keys)));
    let transport = Arc::new(CaptureTransport::new());
    let rpc = BlockChainRpc::with_transport(transport, env.node_id());
    let layer = HotrustyConsensusLayer::new(env, validator_set, rpc).unwrap();
    layer.bind_self().await;
    layer.start().await.unwrap();
    assert!(layer.am_i_leader().await, "single validator must be leader");

    // Propose; the node votes for its own proposal and, with quorum 1, should
    // form the confirm QC and commit immediately.
    let receiver = layer
        .propose_new_block("business-payload")
        .await
        .expect("leader should propose");
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), receiver)
        .await
        .expect("commit within timeout")
        .expect("result channel")
        .expect("committed result");
    let header = result.block_header.expect("block header");
    assert_eq!(header.payload_digest, "business-payload");
    assert!(result.confirm_qc.is_some(), "confirm QC must be present");
    // The committed block was persisted under the consensus directory.
    let block_file = dir.consensus().join(&header.block_id);
    assert!(block_file.exists(), "committed block file should exist");
    // The per-view index entry should exist for business blocks.
    let index_file = dir
        .consensus()
        .join("index")
        .join(hotrusty2::crypto::format_view_number(header.view_number));
    assert!(index_file.exists(), "view index file should exist");
}

#[tokio::test]
async fn block_id_is_stable_and_deterministic() {
    let keys: Vec<BlsKeyPair> = (1u8..=4).map(|i| BlsKeyPair::from_seed([i; 32])).collect();
    let entries = entries_from_keys(&keys);
    let leader_id = keys[0].node_id();
    let mut genesis = hotrusty2::data::BlockHeader::create_genesis_block();
    let genesis_qc = QuorumCertificate::from_header(&genesis);
    genesis.justify_qc = genesis_qc.clone();

    let mut a = hotrusty2::data::BlockHeader::new();
    a.payload_digest = "payload".into();
    a.populate_justification(&genesis_qc, 5, &leader_id).unwrap();

    let mut b = hotrusty2::data::BlockHeader::new();
    b.payload_digest = "payload".into();
    b.populate_justification(&genesis_qc, 5, &leader_id).unwrap();

    assert_eq!(a.block_id, b.block_id, "block id must be deterministic");
    assert_eq!(a.block_id.len(), 64, "a block id is 64 hex chars");
    assert!(a.block_id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    let _ = entries;
}
