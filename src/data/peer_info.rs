//! A peer info entry.
//!
//! Stores the `nodeId` (Base64 X.509 public key) and the peer `url`.

use crate::crypto::{parse_public_key_base64, to_hex};
use crate::error::{BlockChainError, Result};
use serde::{Deserialize, Serialize};

/// Peer information for one validator / peer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "PeerInfoWire", into = "PeerInfoWire")]
pub struct PeerInfo {
    /// Base64 X.509 public key (`nodeId` in the JSON).
    sz_pubkey: String,
    /// Raw 48-byte BLS12-381 G1 public key.
    public_key: [u8; 48],
    /// Peer base URL.
    url: String,
    /// Whether the entry parsed correctly.
    initialised_ok: bool,
}

impl PeerInfo {
    /// Build an entry from a Base64 node id and its URL.
    ///
    /// Returns an error when the node id is not a valid Base64 X.509 BLS key,
    /// as an invalid-key error.
    pub fn new(node_id: impl Into<String>, url: impl Into<String>) -> Result<Self> {
        let node_id = node_id.into();
        let url = url.into();
        let public_key = parse_public_key_base64(&node_id).map_err(|e| {
            BlockChainError::io_msg(format!("invalid node id public key: {}", e))
        })?;
        Ok(PeerInfo {
            sz_pubkey: node_id,
            public_key,
            url,
            initialised_ok: true,
        })
    }

    /// Build an entry directly from a raw public key and URL.
    pub fn from_public_key(public_key: [u8; 48], url: impl Into<String>) -> Self {
        let sz_pubkey = crate::crypto::b64_mime_encode(&x509_from_raw(&public_key));
        PeerInfo {
            sz_pubkey,
            public_key,
            url: url.into(),
            initialised_ok: true,
        }
    }

    /// Build an entry from the JSON produced by `to_json_string`.
    pub fn from_json(json: &str) -> Result<Self> {
        serde_json::from_str(json).map_err(BlockChainError::json)
    }

    /// The Base64 X.509 node id.
    pub fn node_id(&self) -> &str {
        &self.sz_pubkey
    }

    /// The raw 48-byte BLS12-381 public key.
    pub fn public_key(&self) -> &[u8; 48] {
        &self.public_key
    }

    /// The peer base URL.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Whether the entry parsed correctly.
    pub fn initialised_ok(&self) -> bool {
        self.initialised_ok
    }

    /// Render as a JSON string used for logging.
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(self).expect("peer info serializes")
    }

    /// Render as a [`serde_json::Value`] (used when embedding the entry in a message).
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("peer info serializes")
    }
}

/// Wire layout of the peer-info JSON: `nodeId`, `url`.
#[derive(Serialize, Deserialize)]
struct PeerInfoWire {
    #[serde(rename = "nodeId")]
    node_id: String,
    #[serde(rename = "url")]
    url: String,
}

impl TryFrom<PeerInfoWire> for PeerInfo {
    type Error = BlockChainError;

    fn try_from(wire: PeerInfoWire) -> Result<Self> {
        PeerInfo::new(wire.node_id, wire.url)
    }
}

impl From<PeerInfo> for PeerInfoWire {
    fn from(peer: PeerInfo) -> Self {
        PeerInfoWire {
            node_id: peer.node_id().to_string(),
            url: peer.url().to_string(),
        }
    }
}

/// Build an X.509 SubjectPublicKeyInfo DER wrapper around a raw BLS public key.
pub fn x509_from_raw(raw: &[u8; 48]) -> Vec<u8> {
    let mut der = Vec::with_capacity(12 + 48);
    der.extend_from_slice(&[
        0x30, 0x3a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x31, 0x00,
    ]);
    der.extend_from_slice(raw);
    der
}

/// Hex-encode a byte slice (convenience for diagnostics).
pub fn hex_of(bytes: &[u8]) -> String {
    to_hex(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::BlsKeyPair;

    #[test]
    fn entry_round_trips_through_json() {
        let kp = BlsKeyPair::from_seed([1u8; 32]);
        let raw = kp.public_key_bytes();
        let entry = PeerInfo::from_public_key(raw, "http://node0:8080/");
        assert_eq!(entry.public_key(), &raw);
        let round = PeerInfo::from_json(&entry.to_json_string()).unwrap();
        assert_eq!(round.node_id(), entry.node_id());
    }
}
