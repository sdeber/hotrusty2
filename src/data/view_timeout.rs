//! View-timeout (new-view) messages.
//!
//! A replica broadcasts a view timeout when its view timer expires.  The signing
//! string is `sha256(domain ‖ viewJson)` over `expiredViewNumner` and the
//! `highQC` stub; verification also checks the embedded high QC.

use crate::constants::VIEW_TIMEOUT_DOMAIN;
use crate::crypto::{b64_encode, b64_mime_decode, bls_verify, sha256_hex, BlsKeyPair};
use crate::error::{BlockChainError, Result};
use crate::json::{JsonObject, JsonValue};

use super::QuorumCertificate;

/// A view-timeout (new-view) message.
#[derive(Debug, Clone, PartialEq)]
pub struct ViewTimeout {
    /// The expired view number.
    pub expired_view_number: i64,
    /// The high QC known to the sender.
    pub high_qc: QuorumCertificate,
    /// Node id of the sender.
    pub sender_id: String,
    /// Base64 BLS signature over the signing string.
    pub signature: String,
}

impl Default for ViewTimeout {
    fn default() -> Self {
        ViewTimeout {
            expired_view_number: 0,
            high_qc: QuorumCertificate::default(),
            sender_id: String::new(),
            signature: String::new(),
        }
    }
}

impl ViewTimeout {
    /// Create a view timeout message.
    pub fn new(expired_view_number: i64, high_qc: QuorumCertificate, sender_id: impl Into<String>) -> Self {
        ViewTimeout {
            expired_view_number,
            high_qc,
            sender_id: sender_id.into(),
            signature: String::new(),
        }
    }

    /// The view rendering of the signing inputs.
    pub fn digest_json(&self) -> String {
        let mut obj = JsonObject::typed("ViewTimeout");
        obj.set("expiredViewNumner", JsonValue::view_number(self.expired_view_number));
        obj.set("highQC", self.high_qc.view_stub_json_value());
        obj.render()
    }

    /// The signing string: `sha256(domain ‖ digestJson)`.
    pub fn to_signature_string(&self) -> String {
        sha256_hex(&format!("{}{}", VIEW_TIMEOUT_DOMAIN, self.digest_json()))
    }

    /// Sign the message.
    pub fn sign(&mut self, key: &BlsKeyPair) {
        let digest = self.to_signature_string();
        self.signature = b64_encode(&key.sign(&digest));
    }

    /// Verify the signature and the embedded high QC.
    ///
    /// The high-QC check requires a key resolver; pass `None` to skip it (the
    /// check only runs when the QC is present and a resolver is available).
    pub fn verify<F>(&self, public_key: &[u8; 48], resolve_voter_key: Option<F>) -> Result<()>
    where
        F: Fn(&str) -> Option<[u8; 48]>,
    {
        let sig = b64_mime_decode(&self.signature)
            .or_else(|_| crate::crypto::b64_decode(&self.signature))
            .map_err(|_| BlockChainError::io_msg("Failed to verify the signature"))?;
        if sig.len() != 96 {
            return Err(BlockChainError::io_msg("Failed to verify the signature"));
        }
        let sig_arr: [u8; 96] = sig.try_into().unwrap();
        if !bls_verify(public_key, &self.to_signature_string(), &sig_arr) {
            return Err(BlockChainError::io_msg("Failed to verify the signature"));
        }
        if let Some(resolver) = resolve_voter_key {
            let valid = self.high_qc.verify_signature(resolver)?;
            if !valid {
                return Err(BlockChainError::io_msg(
                    "Failed to verify the view timeout. Reason: invalid QC",
                ));
            }
        }
        Ok(())
    }

    /// The full JSON rendering.
    pub fn to_json_string(&self) -> String {
        self.to_json_value().render()
    }

    /// The full rendering as a [`JsonValue`].
    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = JsonObject::typed("ViewTimeout");
        obj.set(
            "expiredViewNumner",
            JsonValue::view_number(self.expired_view_number),
        );
        obj.set("highQC", self.high_qc.to_json_value());
        obj.set("senderId", self.sender_id.clone());
        obj.set("signature", self.signature.clone());
        JsonValue::Object(obj)
    }

    /// Rebuild a view timeout from its JSON representation.
    pub fn from_value(value: &serde_json::Value) -> Result<ViewTimeout> {
        let obj = value
            .as_object()
            .ok_or_else(|| BlockChainError::io_msg("view timeout is not a JSON object"))?;
        let expired = match obj.get("expiredViewNumner") {
            Some(serde_json::Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
            Some(serde_json::Value::Number(n)) => n.as_i64().unwrap_or(0),
            _ => 0,
        };
        let high_qc = match obj.get("highQC") {
            Some(v) if !v.is_null() => QuorumCertificate::from_value(v)?,
            _ => QuorumCertificate::default(),
        };
        Ok(ViewTimeout {
            expired_view_number: expired,
            high_qc,
            sender_id: obj
                .get("senderId")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            signature: obj
                .get("signature")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        })
    }
}
