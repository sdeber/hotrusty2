//! Byte-for-byte compatibility tests against the pinned digest and signature
//! fixtures in `golden_vectors.json`.
//!
//! `golden_vectors.json` lives at the crate root and captures the expected bytes
//! for every digest and signature the consensus layer produces.  Every assertion
//! here therefore pins the exact output of this crate.

use std::collections::BTreeMap;

use hotrusty2::crypto::{
    b64_encode, b64_mime_decode, b64_mime_encode, bls_verify, from_hex, machine_id_from_public_bytes,
    BlsAggregator, BlsKeyPair,
};
use hotrusty2::data::{BlockHeader, QuorumCertificate, ViewTimeout, Vote};

fn vectors() -> serde_json::Value {
    let raw = include_str!("../golden_vectors.json");
    serde_json::from_str(raw).expect("golden_vectors.json must be valid JSON")
}

fn arr_of_bytes(hex_str: &str) -> [u8; 32] {
    from_hex(hex_str).unwrap().try_into().unwrap()
}

fn seed(hex_str: &str) -> [u8; 32] {
    arr_of_bytes(hex_str)
}

#[test]
fn machine_id_and_node_id_vectors() {
    let v = vectors();
    for key in v["keys"].as_array().unwrap() {
        let seed_hex = key["seed"].as_str().unwrap();
        let kp = BlsKeyPair::from_seed(seed(seed_hex));
        assert_eq!(
            kp.machine_id(),
            key["machineId"].as_str().unwrap(),
            "machineId mismatch for seed {seed_hex}"
        );
        assert_eq!(
            hex_encode(&kp.public_key_bytes()),
            key["publicKeyRaw"].as_str().unwrap(),
            "public key mismatch for seed {seed_hex}"
        );
        assert_eq!(
            kp.node_id(),
            key["nodeId"].as_str().unwrap(),
            "nodeId mismatch for seed {seed_hex}"
        );
    }
}

#[test]
fn bls_signatures_vectors() {
    let v = vectors();
    for sample in v["cryptoSamples"].as_array().unwrap() {
        let msg = sample["msg"].as_str().unwrap();
        let expected = sample["signature"].as_str().unwrap();
        let signer = sample["signer"].as_str().unwrap();
        // Find the key whose machine id is the signer.
        let key = v["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["machineId"].as_str() == Some(signer))
            .expect("signer key present");
        let kp = BlsKeyPair::from_seed(seed(key["seed"].as_str().unwrap()));
        let signature = kp.sign(msg);
        assert_eq!(
            b64_encode(&signature),
            expected,
            "signature mismatch for signer {signer}"
        );
        // And it verifies.
        assert!(bls_verify(&kp.public_key_bytes(), msg, &signature));
    }
}

#[test]
fn bls_aggregate_vectors() {
    let v = vectors();
    let agg = &v["cryptoAggregate"];
    let msg = agg["msg"].as_str().unwrap();
    let expected = b64_mime_decode(agg["aggSignature"].as_str().unwrap()).unwrap();

    let mut accumulator = BlsAggregator::new();
    accumulator.init(msg.as_bytes());
    for key in v["keys"].as_array().unwrap() {
        let kp = BlsKeyPair::from_seed(seed(key["seed"].as_str().unwrap()));
        let sig = kp.sign(msg);
        accumulator.add(&kp.public_key_bytes(), &sig).unwrap();
    }
    assert_eq!(
        b64_mime_encode(&accumulator.signature()),
        agg["aggSignature"].as_str().unwrap(),
        "aggregate signature mismatch"
    );
    assert!(accumulator.verify());
    let _ = expected;
}

#[test]
fn genesis_view_json_vector() {
    let v = vectors();
    let genesis = BlockHeader::create_genesis_block();
    assert_eq!(
        genesis.block_id_json(),
        v["genesis"]["viewJson"].as_str().unwrap()
    );
}

#[test]
fn block_id_vector() {
    let v = vectors();
    let header = build_golden_header(&v);
    assert_eq!(
        header.block_id_json(),
        v["blockHeader"]["viewJson"].as_str().unwrap()
    );
    assert_eq!(
        header.block_id,
        v["blockHeader"]["blockId"].as_str().unwrap()
    );
    // And the full JSON layout.
    assert_eq!(
        header.to_json_string(),
        v["blockHeader"]["fullJson"].as_str().unwrap()
    );
}

#[test]
fn vote_digest_and_signature_vector() {
    let v = vectors();
    let header = build_golden_header(&v);
    let key = &v["keys"][0];
    let kp = BlsKeyPair::from_seed(seed(key["seed"].as_str().unwrap()));

    let mut vote = Vote::new(header.block_id.clone(), kp.node_id(), 42);
    assert_eq!(
        vote.digest_json(),
        v["vote"]["digestJson"].as_str().unwrap()
    );
    assert_eq!(vote.to_digest(), v["vote"]["digest"].as_str().unwrap());
    vote.sign(&kp).unwrap();
    assert_eq!(vote.signature, v["vote"]["signature"].as_str().unwrap());
    assert_eq!(
        vote.to_json_string(),
        v["vote"]["fullJson"].as_str().unwrap()
    );
}

#[test]
fn proposal_signature_vector() {
    let v = vectors();
    let header = build_golden_header(&v);
    let key = &v["keys"][0];
    let kp = BlsKeyPair::from_seed(seed(key["seed"].as_str().unwrap()));
    let mut proposal = hotrusty2::data::BlockProposal::new(header, Default::default());
    assert_eq!(
        proposal.to_signature_string(),
        v["proposal"]["signatureString"].as_str().unwrap()
    );
    proposal.sign(&kp).unwrap();
    assert_eq!(
        proposal.leader_signature,
        v["proposal"]["leaderSignature"].as_str().unwrap()
    );
}

#[test]
fn view_timeout_signature_vector() {
    let v = vectors();
    let header = build_golden_header(&v);
    let mut high_qc = QuorumCertificate::default();
    high_qc.block_id = "qcv0".into();
    high_qc.view_number = 7;
    high_qc.parent_block_id = "none".into();
    high_qc.leader_id = "dummy".into();
    high_qc.creation_time = hotrusty2::json::Timestamp::parse("2024-01-01T00:00:00Z").unwrap();

    let key = &v["keys"][0];
    let kp = BlsKeyPair::from_seed(seed(key["seed"].as_str().unwrap()));
    let mut vt = ViewTimeout::new(42, high_qc, kp.node_id());
    assert_eq!(
        vt.digest_json(),
        v["viewTimeout"]["digestJson"].as_str().unwrap()
    );
    assert_eq!(
        vt.to_signature_string(),
        v["viewTimeout"]["signatureString"].as_str().unwrap()
    );
    vt.sign(&kp);
    assert_eq!(
        vt.signature,
        v["viewTimeout"]["signature"].as_str().unwrap()
    );
    let _ = header;
}

#[test]
fn quorum_certificate_aggregate_vector() {
    let v = vectors();
    let header = build_golden_header(&v);
    let keys: Vec<&serde_json::Value> = v["keys"].as_array().unwrap().iter().collect();

    let mut public_keys: BTreeMap<String, [u8; 48]> = BTreeMap::new();
    let mut votes: BTreeMap<String, Vote> = BTreeMap::new();
    for key in &keys {
        let kp = BlsKeyPair::from_seed(seed(key["seed"].as_str().unwrap()));
        let mut vote = Vote::new(header.block_id.clone(), kp.node_id(), 42);
        vote.sign(&kp).unwrap();
        public_keys.insert(kp.node_id(), kp.public_key_bytes());
        votes.insert(kp.node_id(), vote);
    }
    let qc = QuorumCertificate::from_votes(&header, votes, |id| public_keys.get(id).copied())
        .expect("build QC");
    assert_eq!(
        qc.aggregated_signature.as_deref(),
        Some(v["qc"]["aggregatedSignature"].as_str().unwrap()),
        "aggregated QC signature mismatch"
    );
    // Round-trips against the fixture's full JSON too (after fixing creationTime).
    let mut expected_qc: serde_json::Value =
        serde_json::from_str(v["qc"]["fullJson"].as_str().unwrap()).unwrap();
    // The fixture pins creationTime to a fixed instant; our from_votes stamps now().
    let ours: serde_json::Value = serde_json::from_str(&qc.to_json_string()).unwrap();
    expected_qc["creationTime"] = ours["creationTime"].clone();
    assert_eq!(ours, expected_qc, "QC JSON mismatch (modulo creationTime)");
}

#[test]
fn sha256_and_machine_id_vectors() {
    // SHA-256 digest of "abc" and machine-id derivation.
    assert_eq!(
        hotrusty2::crypto::sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let kp = BlsKeyPair::from_seed([1u8; 32]);
    assert_eq!(
        machine_id_from_public_bytes(&kp.public_key_bytes()),
        kp.machine_id()
    );
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn build_golden_header(v: &serde_json::Value) -> BlockHeader {
    let keys = v["keys"].as_array().unwrap();
    let leader_node_id = keys[0]["nodeId"].as_str().unwrap();

    let mut justify_qc = QuorumCertificate::default();
    justify_qc.block_id = "qcv0".into();
    justify_qc.view_number = 7;
    justify_qc.parent_block_id = "none".into();
    justify_qc.leader_id = "dummy".into();
    justify_qc.creation_time = hotrusty2::json::Timestamp::parse("2024-01-01T00:00:00Z").unwrap();

    let mut header = BlockHeader::new();
    header.payload_digest = "payload-alpha".into();
    header.parent_id = "parent-beta".into();
    header.view_number = 42;
    header.justify_qc = justify_qc;
    header.is_business = true;
    header.leader_id = leader_node_id.to_string();
    header.block_id = header.compute_block_id().unwrap();
    header
}

fn hex_encode(bytes: &[u8]) -> String {
    hotrusty2::crypto::to_hex(bytes)
}
