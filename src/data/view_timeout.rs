//! View-timeout (new-view) messages.
//!
//! A replica broadcasts a view timeout when its view timer expires.  The signing
//! string is `sha256(domain ‖ viewJson)` over `expiredViewNumner` and the
//! `highQC` stub; verification also checks the embedded high QC.

use crate::constants::VIEW_TIMEOUT_DOMAIN;
use crate::crypto::{b64_encode, b64_mime_decode, bls_verify, sha256_hex, BlsKeyPair};
use crate::error::{BlockChainError, Result};
use serde::{Deserialize, Serialize};

use crate::json::{deserialize_view_number, serialize_view_number};

use super::QuorumCertificate;

/// A view-timeout (new-view) message.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(from = "ViewTimeoutWire", into = "ViewTimeoutWire")]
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
        let view = ViewTimeoutViewWire {
            type_name: "ViewTimeout",
            high_qc: super::quorum_certificate::QuorumCertificateViewStub {
                type_name: "QuorumCertificate",
            },
            expired_view_number: self.expired_view_number,
        };
        serde_json::to_string(&view).expect("view timeout view serializes")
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
        serde_json::to_string(self).expect("view timeout serializes")
    }

    /// The full rendering as a [`serde_json::Value`].
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("view timeout serializes")
    }

    /// Rebuild a view timeout from its JSON representation.
    pub fn from_value(value: &serde_json::Value) -> Result<ViewTimeout> {
        serde_json::from_value(value.clone()).map_err(BlockChainError::json)
    }
}

/// The view rendering used for the signing digest: the `expiredViewNumner`
/// view number and the `highQC` stub.
#[derive(Serialize)]
struct ViewTimeoutViewWire {
    #[serde(rename = "type")]
    type_name: &'static str,
    #[serde(rename = "expiredViewNumner", serialize_with = "serialize_view_number")]
    expired_view_number: i64,
    #[serde(rename = "highQC")]
    high_qc: super::quorum_certificate::QuorumCertificateViewStub,
}

/// Wire layout of the full view-timeout JSON: `"type"` first, then the
/// remaining members alphabetically.
#[derive(Serialize, Deserialize)]
struct ViewTimeoutWire {
    #[serde(rename = "type", default = "view_timeout_type")]
    type_name: String,
    #[serde(
        rename = "expiredViewNumner",
        default,
        serialize_with = "serialize_view_number",
        deserialize_with = "deserialize_view_number"
    )]
    expired_view_number: i64,
    #[serde(
        rename = "highQC",
        default,
        deserialize_with = "crate::json::null_as_default"
    )]
    high_qc: QuorumCertificate,
    #[serde(rename = "senderId", default)]
    sender_id: String,
    #[serde(rename = "signature", default)]
    signature: String,
}

fn view_timeout_type() -> String {
    "ViewTimeout".to_string()
}

impl From<ViewTimeoutWire> for ViewTimeout {
    fn from(wire: ViewTimeoutWire) -> Self {
        ViewTimeout {
            expired_view_number: wire.expired_view_number,
            high_qc: wire.high_qc,
            sender_id: wire.sender_id,
            signature: wire.signature,
        }
    }
}

impl From<ViewTimeout> for ViewTimeoutWire {
    fn from(view_timeout: ViewTimeout) -> Self {
        ViewTimeoutWire {
            type_name: view_timeout_type(),
            expired_view_number: view_timeout.expired_view_number,
            high_qc: view_timeout.high_qc,
            sender_id: view_timeout.sender_id,
            signature: view_timeout.signature,
        }
    }
}
