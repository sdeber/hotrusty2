//! Three-node handshake test: a leader and two replicas wired through a shared
//! in-memory transport.  With f = 1 the QC needs `2f+1 = 3` votes, so a block is
//! confirmed only after all three validators vote — exercising the real RPC
//! fan-out (proposal, vote, QC gossip) end to end.
//!
//! The leader is whichever validator the round-robin selector picks (the first
//! node id in sorted order); the test discovers it rather than assuming.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use hotrusty2::consensus::HotrustyConsensusLayer;
use hotrusty2::crypto::BlsKeyPair;
use hotrusty2::environment::{FixedValidatorSet, NodeEnvironment};
use hotrusty2::rpc_client::{BlockChainRpc, NodeResult, Transport};
use hotrusty2::testing::{entries_from_keys, TestEnvironment};

#[derive(Default)]
struct SharedBus {
    mailbox: Mutex<BTreeMap<String, Vec<String>>>,
}

impl SharedBus {
    fn deliver(&self, url: &str, payload: String) {
        self.mailbox
            .lock()
            .unwrap()
            .entry(normalise_base(url))
            .or_default()
            .push(payload);
    }

    fn drain(&self, url: &str) -> Vec<String> {
        self.mailbox
            .lock()
            .unwrap()
            .remove(&normalise_base(url))
            .unwrap_or_default()
    }
}

fn normalise_base(url: &str) -> String {
    url.split("/hotrusty2/")
        .next()
        .unwrap_or(url)
        .trim_end_matches('/')
        .to_string()
}

struct BusTransport {
    bus: Arc<SharedBus>,
}

#[async_trait::async_trait]
impl Transport for BusTransport {
    async fn post_many(&self, urls: Vec<String>, payload: String) -> Vec<NodeResult> {
        for url in &urls {
            self.bus.deliver(url, payload.clone());
        }
        urls.into_iter()
            .map(|url| NodeResult::http_response(url, 202, String::new(), 1))
            .collect()
    }

    async fn get_many(&self, urls: Vec<String>) -> Vec<NodeResult> {
        urls.into_iter()
            .map(|url| NodeResult::http_response(url, 200, "0", 1))
            .collect()
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "hotstuff2-mn-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
    fn consensus(&self) -> PathBuf {
        self.0.join("consensus")
    }
    fn conf(&self) -> PathBuf {
        self.0.join("conf")
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Peer {
    dir: TempDir,
    layer: Arc<HotrustyConsensusLayer>,
    url: String,
}

/// Build one validator node.  `keys` is the full validator set.
fn build_peer(keys: &[BlsKeyPair], index: usize, bus: Arc<SharedBus>) -> Peer {
    let url = format!("http://node{index}:8080/");
    let entries = entries_from_keys(keys);
    let dir = TempDir::new(&format!("n{index}"));
    std::fs::create_dir_all(dir.conf()).unwrap();
    let key = keys[index].clone();
    let env = Arc::new(
        TestEnvironment::new(
            key,
            1, // f = 1  ⇒ QC needs 2f+1 = 3 votes; validatorNum = 3f+r = 3
            0, // r = 0
            dir.consensus(),
            dir.conf(),
            entries.clone(),
        )
        .without_view_migration(),
    );
    let validator_set = Arc::new(FixedValidatorSet::from_entries(entries_from_keys(keys)));
    let rpc = BlockChainRpc::with_transport(
        Arc::new(BusTransport { bus }),
        env.node_id().to_string(),
    );
    let layer = HotrustyConsensusLayer::new(env, validator_set, rpc).unwrap();
    Peer { dir, layer, url }
}

#[tokio::test]
async fn three_validator_block_commits_after_all_vote() {
    let keys: Vec<BlsKeyPair> = (1u8..=3).map(|i| BlsKeyPair::from_seed([i; 32])).collect();
    let bus = Arc::new(SharedBus::default());

    let peers = vec![
        build_peer(&keys, 0, bus.clone()),
        build_peer(&keys, 1, bus.clone()),
        build_peer(&keys, 2, bus.clone()),
    ];

    for peer in &peers {
        peer.layer.bind_self().await;
        peer.layer.start().await.unwrap();
        assert!(peer.layer.am_i_validator().await);
    }

    // Exactly one leader.
    let mut leader_positions: Vec<usize> = Vec::new();
    for (i, peer) in peers.iter().enumerate() {
        if peer.layer.am_i_leader().await {
            leader_positions.push(i);
        }
    }
    assert_eq!(
        leader_positions.len(),
        1,
        "exactly one validator must be the leader, got {leader_positions:?}"
    );
    let leader_index = leader_positions[0];
    let replica_indices: Vec<usize> = (0..peers.len()).filter(|i| *i != leader_index).collect();

    // The leader proposes a control block.
    let leader = &peers[leader_index];
    let _receiver = leader
        .layer
        .propose_new_block("three-node-payload")
        .await
        .expect("leader proposes");

    // Deliver the proposal to the replicas.
    for &ri in &replica_indices {
        let replica = &peers[ri];
        let inbox = bus.drain(&replica.url);
        let mut saw_proposal = false;
        for payload in inbox {
            let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
            if value.get("type").and_then(|v| v.as_str()) == Some("BlockProposal") {
                let proposal = hotrusty2::data::BlockProposal::from_value(&value).unwrap();
                replica.layer.on_new_proposal(proposal).await.unwrap();
                saw_proposal = true;
            }
        }
        assert!(saw_proposal, "{} should receive the proposal", replica.url);
    }

    // Deliver the replicas' votes to the leader.
    let mut delivered_votes = 0;
    for &ri in &replica_indices {
        let _ = ri;
        let inbox = bus.drain(&leader.url);
        for payload in inbox {
            let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
            if value.get("type").and_then(|v| v.as_str()) == Some("Vote") {
                let vote = hotrusty2::data::Vote::from_value(&value).unwrap();
                leader.layer.on_vote(vote).await.unwrap();
                delivered_votes += 1;
            }
        }
    }
    assert_eq!(delivered_votes, 2, "leader should receive two replica votes");

    // The QC (leader's own vote + two replica votes) forms; the leader gossips
    // it to the replicas.
    let mut saw_qc = false;
    for &ri in &replica_indices {
        for payload in bus.drain(&peers[ri].url) {
            let value: serde_json::Value = serde_json::from_str(&payload).unwrap();
            if value.get("type").and_then(|v| v.as_str()) == Some("QuorumCertificate") {
                let qc = hotrusty2::data::QuorumCertificate::from_value(&value).unwrap();
                assert!(qc.aggregated_signature.is_some());
                saw_qc = true;
            }
        }
    }
    assert!(saw_qc, "leader should gossip the confirm QC to replicas");

    // The leader persisted consensus state.
    let committed = std::fs::read_dir(leader.dir.consensus())
        .unwrap()
        .flatten()
        .count();
    assert!(committed >= 1, "leader should persist consensus state");
}
