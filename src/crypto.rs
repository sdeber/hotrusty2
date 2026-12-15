//! Cryptography and addressing.
//!
//! This module provides the crypto and hashing utilities the consensus layer uses:
//!
//! * SHA-256 hashing and hex encoding ([`sha256_hex`], [`sha256_bytes`], [`to_hex`]);
//! * BLS12-381 signatures and signature aggregation ([`BlsKeyPair`],
//!   [`BlsAggregator`]);
//! * Base64 helpers (standard and MIME);
//! * key parsing (PKCS#8 / X.509) and machine-id derivation.
//!
//! # BLS signatures
//!
//! All validators sign the same message (a block/vote digest string) with a
//! BLS12-381 secret key.  Signatures live in G2 (96 bytes compressed, `min_pk`
//! variant) and public keys in G1 (48 bytes compressed), using the standard
//! `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_` domain separation tag.  Because
//! every vote signs the same digest, individual signatures can be aggregated by
//! adding the G2 points; the resulting 96-byte aggregate verifies against the
//! aggregate public key (the sum of the voters' G1 keys).

use blst::min_pk::{AggregatePublicKey, AggregateSignature, PublicKey, SecretKey, Signature};
use blst::BLST_ERROR;
use sha2::{Digest, Sha256};

use crate::constants::MAXIMUM_ROUTING_DISTANCE_BYTES;
use crate::error::{BlockChainError, Result};

/// Domain separation tag for BLS12-381 signatures (G2, `min_pk`).
const BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_";

// ---------------------------------------------------------------------------
// SHA helpers (hashing / utilities)
// ---------------------------------------------------------------------------

/// Render bytes as lower-case hex.
pub fn to_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Decode lower/upper-case hex into bytes.
pub fn from_hex(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|e| BlockChainError::io_msg(format!("invalid hex: {e}")))
}

/// SHA-256 of a string, rendered as 64 lower-case hex characters.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// SHA-256 of arbitrary bytes.
pub fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hasher.finalize().into()
}

// ---------------------------------------------------------------------------
// View-number rendering
// ---------------------------------------------------------------------------

/// Render a view number as a plain decimal string (no zero padding).
pub fn format_view_number(view: i64) -> String {
    view.to_string()
}

// ---------------------------------------------------------------------------
// Base64 helpers (standard + MIME)
// ---------------------------------------------------------------------------

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine as _;

/// Encode with standard Base64, no line wrap.
pub fn b64_encode(bytes: &[u8]) -> String {
    B64_STANDARD.encode(bytes)
}

/// Decode standard Base64.
pub fn b64_decode(s: &str) -> Result<Vec<u8>> {
    B64_STANDARD
        .decode(s)
        .map_err(|e| BlockChainError::io_msg(format!("invalid base64: {e}")))
}

/// Encode with MIME Base64 (76-character line wrapping).
///
/// Lines are wrapped every 76 characters and separated by `\r\n`; no trailing
/// line separator is emitted.
pub fn b64_mime_encode(bytes: &[u8]) -> String {
    let raw = B64_STANDARD.encode(bytes);
    if raw.len() <= 76 {
        return raw;
    }
    let mut out = String::with_capacity(raw.len() + (raw.len() / 76) * 2);
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i > 0 {
            out.push_str("\r\n");
        }
        let end = (i + 76).min(bytes.len());
        // Safe: base64 alphabet is ASCII.
        out.push_str(std::str::from_utf8(&bytes[i..end]).unwrap_or(""));
        i = end;
    }
    out
}

/// Decode MIME Base64.
///
/// The MIME decoder ignores `\r`, `\n` and other non-alphabet characters; for
/// robustness this strips all ASCII whitespace before decoding.
pub fn b64_mime_decode(s: &str) -> Result<Vec<u8>> {
    let cleaned: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    b64_decode(&cleaned)
}

// ---------------------------------------------------------------------------
// BLS12-381 signatures
// ---------------------------------------------------------------------------

/// A BLS12-381 key pair.
#[derive(Clone)]
pub struct BlsKeyPair {
    seed: [u8; 32],
    secret: SecretKey,
    public: PublicKey,
}

impl BlsKeyPair {
    /// Build a key pair from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let secret = SecretKey::key_gen(&seed, &[])
            .expect("32-byte seed is a valid BLS key generation input");
        let public = secret.sk_to_pk();
        BlsKeyPair {
            seed,
            secret,
            public,
        }
    }

    /// Generate a fresh random key pair.
    pub fn generate() -> Self {
        use rand::RngCore;
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        Self::from_seed(seed)
    }

    /// The 32-byte seed (the private key).
    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }

    /// The compressed 48-byte BLS12-381 G1 public key.
    pub fn public_key_bytes(&self) -> [u8; 48] {
        self.public.to_bytes()
    }

    /// PKCS#8-style DER encoding of the private key seed.
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        let mut der = Vec::with_capacity(39);
        der.extend_from_slice(&[0x30, 0x26, 0x02, 0x01, 0x00, 0x04, 0x20]);
        der.extend_from_slice(&self.seed);
        der
    }

    /// SubjectPublicKeyInfo-like DER wrapper around the 48-byte public key.
    pub fn to_x509_der(&self) -> Vec<u8> {
        let mut der = Vec::with_capacity(12 + 48);
        der.extend_from_slice(&[
            0x30, 0x3a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x31, 0x00,
        ]);
        der.extend_from_slice(&self.public_key_bytes());
        der
    }

    /// The routing-table `nodeId`: MIME-Base64 of the public key DER.
    pub fn node_id(&self) -> String {
        b64_mime_encode(&self.to_x509_der())
    }

    /// The `machineId` derived from this key (32 hex characters).
    pub fn machine_id(&self) -> String {
        machine_id_from_public_bytes(&self.public_key_bytes())
    }

    /// Sign a message string with BLS.  Returns the raw 96-byte signature.
    pub fn sign(&self, message: &str) -> [u8; 96] {
        self.sign_bytes(message.as_bytes())
    }

    /// Sign raw message bytes with BLS.
    pub fn sign_bytes(&self, message: &[u8]) -> [u8; 96] {
        self.secret.sign(message, BLS_DST, &[]).to_bytes()
    }
}

/// Verify a BLS signature over a message string with a raw 48-byte public key.
pub fn bls_verify(public_key: &[u8; 48], message: &str, signature: &[u8; 96]) -> bool {
    bls_verify_bytes(public_key, message.as_bytes(), signature)
}

/// Verify a BLS signature over raw message bytes.
pub fn bls_verify_bytes(public_key: &[u8; 48], message: &[u8], signature: &[u8; 96]) -> bool {
    let pk = match PublicKey::from_bytes(public_key) {
        Ok(pk) => pk,
        Err(_) => return false,
    };
    let sig = match Signature::from_bytes(signature) {
        Ok(sig) => sig,
        Err(_) => return false,
    };
    sig.verify(true, message, BLS_DST, &[], &pk, true) == BLST_ERROR::BLST_SUCCESS
}

/// Verify an aggregated BLS signature over a shared message against a set of
/// signer public keys.
///
/// All signers must have signed the same `message`; verification uses the sum
/// of their G1 public keys and the aggregate signature in G2.
pub fn bls_aggregate_verify(
    public_keys: &[[u8; 48]],
    message: &[u8],
    signature: &[u8; 96],
) -> bool {
    if public_keys.is_empty() {
        return false;
    }
    let mut pks = Vec::with_capacity(public_keys.len());
    for raw in public_keys {
        match PublicKey::from_bytes(raw) {
            Ok(pk) => pks.push(pk),
            Err(_) => return false,
        }
    }
    let sig = match Signature::from_bytes(signature) {
        Ok(sig) => sig,
        Err(_) => return false,
    };
    let refs: Vec<&PublicKey> = pks.iter().collect();
    sig.fast_aggregate_verify(true, message, BLS_DST, &refs) == BLST_ERROR::BLST_SUCCESS
}

/// A running BLS multi-signature accumulator.
///
/// The message being signed is fixed by [`BlsAggregator::init`]; each
/// [`BlsAggregator::add`] verifies one voter's signature and adds its G2 point
/// to the aggregate.
#[derive(Clone)]
pub struct BlsAggregator {
    message: Vec<u8>,
    aggregate: Option<AggregateSignature>,
    public_keys: Vec<PublicKey>,
    initialised: bool,
}

impl Default for BlsAggregator {
    fn default() -> Self {
        Self::new()
    }
}

impl BlsAggregator {
    /// Create an empty accumulator.
    pub fn new() -> Self {
        BlsAggregator {
            message: Vec::new(),
            aggregate: None,
            public_keys: Vec::new(),
            initialised: false,
        }
    }

    /// Initialise with the shared message that every signature covers.
    pub fn init(&mut self, message: &[u8]) {
        self.message = message.to_vec();
        self.aggregate = None;
        self.public_keys.clear();
        self.initialised = true;
    }

    /// Whether [`init`](Self::init) has been called.
    pub fn is_initialised(&self) -> bool {
        self.initialised
    }

    /// Add one signer's public key and raw 96-byte BLS signature.
    ///
    /// The signature is verified against the shared message before being
    /// aggregated.
    pub fn add(&mut self, public_key: &[u8; 48], signature: &[u8; 96]) -> Result<()> {
        if !self.initialised {
            return Err(BlockChainError::io_msg("BLS aggregator not initialised"));
        }
        if !bls_verify_bytes(public_key, &self.message, signature) {
            return Err(BlockChainError::io_msg(
                "BLS aggregator: signature does not verify",
            ));
        }
        let pk = PublicKey::from_bytes(public_key)
            .map_err(|_| BlockChainError::io_msg("BLS aggregator: invalid public key"))?;
        let sig = Signature::from_bytes(signature)
            .map_err(|_| BlockChainError::io_msg("BLS aggregator: invalid signature"))?;
        match self.aggregate.as_mut() {
            Some(aggregate) => aggregate
                .add_signature(&sig, false)
                .map_err(|_| BlockChainError::io_msg("BLS aggregator: cannot add signature"))?,
            None => self.aggregate = Some(AggregateSignature::from_signature(&sig)),
        }
        self.public_keys.push(pk);
        Ok(())
    }

    /// The aggregated 96-byte BLS signature.
    pub fn signature(&self) -> [u8; 96] {
        self.aggregate
            .map(|aggregate| aggregate.to_signature().to_bytes())
            .unwrap_or([0u8; 96])
    }

    /// The aggregated compressed 48-byte public key.
    pub fn aggregate_public_key(&self) -> [u8; 48] {
        if self.public_keys.is_empty() {
            return [0u8; 48];
        }
        let refs: Vec<&PublicKey> = self.public_keys.iter().collect();
        AggregatePublicKey::aggregate(&refs, false)
            .map(|aggregate| aggregate.to_public_key().to_bytes())
            .unwrap_or([0u8; 48])
    }

    /// Verify the aggregated signature against the aggregate public key and the
    /// shared message.
    pub fn verify(&self) -> bool {
        self.aggregate.is_some()
            && bls_verify_bytes(
                &self.aggregate_public_key(),
                &self.message,
                &self.signature(),
            )
    }
}

// ---------------------------------------------------------------------------
// Key parsing and machine-id derivation
// ---------------------------------------------------------------------------

/// Parse a PKCS#8 DER private key into its 32-byte seed.
pub fn parse_pkcs8_private_key(der: &[u8]) -> Result<[u8; 32]> {
    // Walk the DER looking for the innermost OCTET STRING of length 32.
    if let Some(seed) = find_octet_string_32(der) {
        return Ok(seed);
    }
    Err(BlockChainError::io_msg("not a PKCS#8 private key"))
}

/// Parse a Base64 PKCS#8 private key string (MIME or standard base64).
pub fn parse_private_key_base64(encoded: &str) -> Result<[u8; 32]> {
    let der = b64_mime_decode(encoded).or_else(|_| b64_decode(encoded))?;
    parse_pkcs8_private_key(&der)
}

/// Extract the raw 48-byte BLS public key from an X.509 DER SubjectPublicKeyInfo.
pub fn parse_x509_public_key(der: &[u8]) -> Result<[u8; 48]> {
    // BIT STRING, 49 bytes, unused-bits 0x00, then 48 key bytes (0x03 0x31 0x00).
    for i in 0..der.len().saturating_sub(50) {
        if der[i] == 0x03 && der[i + 1] == 0x31 && der[i + 2] == 0x00 {
            let mut out = [0u8; 48];
            out.copy_from_slice(&der[i + 3..i + 51]);
            return Ok(out);
        }
    }
    // Fall back to the trailing 48 bytes.
    if der.len() >= 48 {
        let mut out = [0u8; 48];
        out.copy_from_slice(&der[der.len() - 48..]);
        return Ok(out);
    }
    Err(BlockChainError::io_msg("not an X.509 BLS public key"))
}

/// Parse a Base64 X.509 public key string into raw 48 bytes.
pub fn parse_public_key_base64(encoded: &str) -> Result<[u8; 48]> {
    let der = b64_mime_decode(encoded).or_else(|_| b64_decode(encoded))?;
    parse_x509_public_key(&der)
}

fn find_octet_string_32(der: &[u8]) -> Option<[u8; 32]> {
    // Scan for the *last* `04 20` marker so the innermost seed is returned.
    let mut found = None;
    let mut i = 0;
    while i + 2 <= der.len() {
        if der[i] == 0x04 && der[i + 1] == 0x20 && i + 2 + 32 <= der.len() {
            let mut out = [0u8; 32];
            out.copy_from_slice(&der[i + 2..i + 34]);
            found = Some(out);
            i += 34;
        } else {
            i += 1;
        }
    }
    found
}

/// Derive the `machineId` from a compressed public key.
///
/// The machine id is the first 16 bytes of SHA-256(public key), hex encoded
/// (32 lower-case hex characters).
pub fn machine_id_from_public_bytes(public: &[u8]) -> String {
    let hash = Sha256::digest(public);
    hex::encode(&hash[..16])
}

/// The address string for an arbitrary 16-byte value (hex encoded).
pub fn address_from_bytes(bytes: &[u8]) -> String {
    hex::encode(&bytes[..bytes.len().min(MAXIMUM_ROUTING_DISTANCE_BYTES)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_number_padding() {
        assert_eq!(format_view_number(5), "5");
        assert_eq!(format_view_number(0), "0");
    }

    #[test]
    fn mime_wraps_at_76_with_crlf() {
        let bytes: Vec<u8> = (0..64).collect();
        let encoded = b64_mime_encode(&bytes);
        assert_eq!(encoded.len(), 90);
        assert!(encoded.contains("\r\n"));
        assert_eq!(b64_mime_decode(&encoded).unwrap(), bytes);
    }

    #[test]
    fn bls_sign_verify_and_aggregate() {
        let keys: Vec<BlsKeyPair> = (1u8..=3)
            .map(|i| BlsKeyPair::from_seed([i; 32]))
            .collect();
        let msg = b"bls-test-message".as_slice();
        let mut aggregator = BlsAggregator::new();
        aggregator.init(msg);
        for kp in &keys {
            let pk = kp.public_key_bytes();
            assert_eq!(pk.len(), 48);
            let sig = kp.sign_bytes(msg);
            assert_eq!(sig.len(), 96);
            assert!(bls_verify_bytes(&pk, msg, &sig));
            aggregator.add(&pk, &sig).unwrap();
        }
        assert!(aggregator.verify());
    }

    #[test]
    fn machine_id_vector() {
        let kp = BlsKeyPair::from_seed([1u8; 32]);
        let id = kp.machine_id();
        assert_eq!(id.len(), 32);
        assert_eq!(id, machine_id_from_public_bytes(&kp.public_key_bytes()));
    }
}
