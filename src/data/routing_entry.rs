//! A routing-table entry.
//!
//! Stores the `nodeId` (Base64 X.509 public key) and the peer `url`.

use crate::crypto::{parse_public_key_base64, to_hex};
use crate::error::{BlockChainError, Result};
use crate::json::{JsonObject, JsonValue};

/// One validator / peer in the routing table.
#[derive(Debug, Clone)]
pub struct RoutingTableEntry {
    /// Base64 X.509 public key (`nodeId` in the JSON).
    node_id: String,
    /// Raw 48-byte BLS12-381 G1 public key.
    public_key: [u8; 48],
    /// Peer base URL.
    url: String,
    /// Whether the entry parsed correctly.
    initialised_ok: bool,
}

impl RoutingTableEntry {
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
        Ok(RoutingTableEntry {
            node_id,
            public_key,
            url,
            initialised_ok: true,
        })
    }

    /// Build an entry directly from a raw public key and URL.
    pub fn from_public_key(public_key: [u8; 48], url: impl Into<String>) -> Self {
        let node_id = crate::crypto::b64_mime_encode(&x509_from_raw(&public_key));
        RoutingTableEntry {
            node_id,
            public_key,
            url: url.into(),
            initialised_ok: true,
        }
    }

    /// Build an entry from the JSON produced by `to_json_string`.
    pub fn from_json(json: &str) -> Result<Self> {
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(BlockChainError::json)?;
        let node_id = value
            .get("nodeId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| BlockChainError::io_msg("routing entry missing nodeId"))?;
        let url = value
            .get("url")
            .and_then(|v| v.as_str())
            .ok_or_else(|| BlockChainError::io_msg("routing entry missing url"))?;
        RoutingTableEntry::new(node_id, url)
    }

    /// The Base64 X.509 node id.
    pub fn node_id(&self) -> &str {
        &self.node_id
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
        let mut obj = JsonObject::new();
        obj.set("nodeId", self.node_id.clone());
        obj.set("url", self.url.clone());
        obj.render()
    }

    /// Render as a [`JsonValue`] (used when embedding the entry in a message).
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonObject::new();
        obj.set("nodeId", self.node_id.clone());
        obj.set("url", self.url.clone());
        JsonValue::Object(obj)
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
        let entry = RoutingTableEntry::from_public_key(raw, "http://node0:8080/");
        assert_eq!(entry.public_key(), &raw);
        let round = RoutingTableEntry::from_json(&entry.to_json_string()).unwrap();
        assert_eq!(round.node_id(), entry.node_id());
    }
}
