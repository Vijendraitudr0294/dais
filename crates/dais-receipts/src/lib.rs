//! Hash-chained Ed25519 receipt signing and verification (`F-16`, `ARCHITECTURE` §4.3).

pub mod hybrid;
pub mod shipper;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use dais_core::Receipt;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// `prev` value for the first receipt in a new chain.
pub const GENESIS_PREV: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Errors produced by canonicalisation, signing, and chain verification.
#[derive(Debug, Error)]
pub enum ReceiptError {
    /// JSON serialisation or deserialisation failed.
    #[error("receipt JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Receipt is not a JSON object.
    #[error("receipt must serialize to a JSON object")]
    NotAnObject,

    /// Unsupported signature algorithm.
    #[error(
        "unsupported receipt signature algorithm '{alg}' at index {index} ({id}); expected Ed25519"
    )]
    UnsupportedAlgorithm {
        /// Index in the chain.
        index: usize,
        /// Receipt ID.
        id: String,
        /// Observed algorithm string.
        alg: String,
    },

    /// Signature encoding or length is invalid.
    #[error("invalid signature encoding at index {index} ({id}): {reason}")]
    InvalidSignatureEncoding {
        /// Index in the chain.
        index: usize,
        /// Receipt ID.
        id: String,
        /// Failure detail.
        reason: String,
    },

    /// Ed25519 signature verification failed.
    #[error("signature verification failed at index {index} ({id}): receipt content or signature was tampered with")]
    SignatureMismatch {
        /// Index in the chain.
        index: usize,
        /// Receipt ID.
        id: String,
    },

    /// Hash chain linkage (`prev`) did not match the preceding receipt.
    #[error(
        "hash chain broken at index {index} ({id}): expected prev '{expected}', got '{actual}'"
    )]
    BrokenChain {
        /// Index in the chain.
        index: usize,
        /// Receipt ID.
        id: String,
        /// Expected `prev` hash.
        expected: String,
        /// Observed `prev` hash.
        actual: String,
    },

    /// No verifying key was available for `key_id`.
    #[error("no verifying key found for key_id '{key_id}' at index {index}")]
    UnknownKey {
        /// Index in the chain.
        index: usize,
        /// Key ID referenced by the receipt.
        key_id: String,
    },

    /// Public or private key string could not be parsed.
    #[error("invalid Ed25519 key: {0}")]
    InvalidKey(String),

    /// Vault storage operation failed while shipping or reading receipts.
    #[error("receipt vault error: {0}")]
    Vault(String),
}

/// Summary of a verified receipt chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainVerificationReport {
    /// Number of receipts verified.
    pub verified_count: usize,
    /// Hash of the last receipt in the chain (or initial anchor if empty).
    pub head_hash: String,
}

/// Recursively canonicalises a JSON value by sorting all object keys lexicographically.
#[must_use]
pub fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_value(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

/// Serialises any JSON value into compact canonical JSON bytes (sorted object keys, no extra whitespace).
///
/// # Errors
/// Returns [`ReceiptError::Json`] if `serde_json` fails to serialise the canonical value.
pub fn canonical_json_bytes(value: &Value) -> Result<Vec<u8>, ReceiptError> {
    let canonical = canonicalize_value(value);
    Ok(serde_json::to_vec(&canonical)?)
}

/// Computes the canonical signing payload for a [`Receipt`] (all fields except `sig`).
///
/// # Errors
/// Returns [`ReceiptError::Json`] or [`ReceiptError::NotAnObject`] if serialisation fails.
pub fn canonical_signing_payload(receipt: &Receipt) -> Result<Vec<u8>, ReceiptError> {
    let mut val = serde_json::to_value(receipt)?;
    let obj = val.as_object_mut().ok_or(ReceiptError::NotAnObject)?;
    obj.remove("sig");
    canonical_json_bytes(&val)
}

/// Computes the SHA-256 hash (`sha256:<hex>`) of the full canonical receipt (including `sig`).
///
/// # Errors
/// Returns [`ReceiptError::Json`] if serialisation fails.
pub fn receipt_hash(receipt: &Receipt) -> Result<String, ReceiptError> {
    let val = serde_json::to_value(receipt)?;
    let bytes = canonical_json_bytes(&val)?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity("sha256:".len() + digest.len() * 2);
    hex.push_str("sha256:");
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Signs a [`Receipt`] in place using Ed25519 (`ed25519-dalek`), setting `alg`, `key_id`, and `sig`.
///
/// # Errors
/// Returns [`ReceiptError`] if the signing payload cannot be canonicalised.
pub fn sign_receipt(
    receipt: &mut Receipt,
    signing_key: &SigningKey,
    key_id: &str,
) -> Result<(), ReceiptError> {
    receipt.alg = "Ed25519".to_string();
    receipt.key_id = key_id.to_string();
    let payload = canonical_signing_payload(receipt)?;
    let signature = signing_key.sign(&payload);
    receipt.sig = BASE64_STANDARD.encode(signature.to_bytes());
    Ok(())
}

/// Verifies a single [`Receipt`]'s Ed25519 signature using strict verification.
///
/// # Errors
/// Returns [`ReceiptError`] if `alg` is not `Ed25519`, `sig` is malformed, or verification fails.
pub fn verify_receipt_signature(
    receipt: &Receipt,
    verifying_key: &VerifyingKey,
    index: usize,
) -> Result<(), ReceiptError> {
    if receipt.alg != "Ed25519" {
        return Err(ReceiptError::UnsupportedAlgorithm {
            index,
            id: receipt.id.clone(),
            alg: receipt.alg.clone(),
        });
    }

    let sig_bytes = BASE64_STANDARD.decode(&receipt.sig).map_err(|e| {
        ReceiptError::InvalidSignatureEncoding {
            index,
            id: receipt.id.clone(),
            reason: e.to_string(),
        }
    })?;

    let signature =
        Signature::from_slice(&sig_bytes).map_err(|e| ReceiptError::InvalidSignatureEncoding {
            index,
            id: receipt.id.clone(),
            reason: e.to_string(),
        })?;

    let payload = canonical_signing_payload(receipt)?;
    verifying_key
        .verify_strict(&payload, &signature)
        .map_err(|_| ReceiptError::SignatureMismatch {
            index,
            id: receipt.id.clone(),
        })
}

/// Stateful builder that appends receipts to a hash-chained, Ed25519-signed sequence.
#[derive(Clone)]
pub struct ReceiptChainBuilder {
    prev_hash: String,
    signing_key: SigningKey,
    key_id: String,
}

impl ReceiptChainBuilder {
    /// Creates a new builder starting from [`GENESIS_PREV`] (or a custom anchor hash).
    #[must_use]
    pub fn new(
        signing_key: SigningKey,
        key_id: impl Into<String>,
        initial_prev: Option<String>,
    ) -> Self {
        Self {
            prev_hash: initial_prev.unwrap_or_else(|| GENESIS_PREV.to_string()),
            signing_key,
            key_id: key_id.into(),
        }
    }

    /// Returns the hash that the next appended receipt will record in `prev`.
    #[must_use]
    pub fn head_hash(&self) -> &str {
        &self.prev_hash
    }

    /// Links `receipt.prev` to the current head, signs it, updates the head hash, and returns it.
    ///
    /// # Errors
    /// Returns [`ReceiptError`] if canonicalisation or signing fails.
    pub fn append(&mut self, mut receipt: Receipt) -> Result<Receipt, ReceiptError> {
        receipt.prev = self.prev_hash.clone();
        sign_receipt(&mut receipt, &self.signing_key, &self.key_id)?;
        self.prev_hash = receipt_hash(&receipt)?;
        Ok(receipt)
    }
}

/// Verifies an ordered slice of receipts for both hash-chain continuity and Ed25519 signatures.
///
/// # Errors
/// Returns [`ReceiptError`] on the first broken `prev` link, missing key, or invalid signature.
pub fn verify_chain<F>(
    receipts: &[Receipt],
    key_resolver: F,
    expected_initial_prev: Option<&str>,
) -> Result<ChainVerificationReport, ReceiptError>
where
    F: Fn(&str) -> Option<VerifyingKey>,
{
    let mut expected_prev = expected_initial_prev.unwrap_or(GENESIS_PREV).to_string();

    for (index, receipt) in receipts.iter().enumerate() {
        if receipt.prev != expected_prev {
            return Err(ReceiptError::BrokenChain {
                index,
                id: receipt.id.clone(),
                expected: expected_prev,
                actual: receipt.prev.clone(),
            });
        }

        let verifying_key =
            key_resolver(&receipt.key_id).ok_or_else(|| ReceiptError::UnknownKey {
                index,
                key_id: receipt.key_id.clone(),
            })?;

        verify_receipt_signature(receipt, &verifying_key, index)?;
        expected_prev = receipt_hash(receipt)?;
    }

    Ok(ChainVerificationReport {
        verified_count: receipts.len(),
        head_hash: expected_prev,
    })
}

/// Parses newline-delimited JSON (`JSONL`) into a sequence of [`Receipt`]s.
///
/// # Errors
/// Returns [`ReceiptError::Json`] if any non-empty line fails to parse.
pub fn parse_receipts_jsonl(contents: &str) -> Result<Vec<Receipt>, ReceiptError> {
    let mut receipts = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        receipts.push(serde_json::from_str::<Receipt>(trimmed)?);
    }
    Ok(receipts)
}

/// Parses an Ed25519 verifying (public) key from 64-char hex or base64.
///
/// # Errors
/// Returns [`ReceiptError::InvalidKey`] if the input is not a valid 32-byte Ed25519 public key.
pub fn parse_verifying_key(input: &str) -> Result<VerifyingKey, ReceiptError> {
    let bytes = decode_32_bytes(input)?;
    VerifyingKey::from_bytes(&bytes).map_err(|e| ReceiptError::InvalidKey(e.to_string()))
}

/// Parses an Ed25519 signing (secret seed) key from 64-char hex or base64.
///
/// # Errors
/// Returns [`ReceiptError::InvalidKey`] if the input is not a valid 32-byte Ed25519 seed.
pub fn parse_signing_key(input: &str) -> Result<SigningKey, ReceiptError> {
    let bytes = decode_32_bytes(input)?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn decode_32_bytes(input: &str) -> Result<[u8; 32], ReceiptError> {
    let trimmed = input.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_nibble(chunk[0])?;
            let lo = hex_nibble(chunk[1])?;
            out[idx] = (hi << 4) | lo;
        }
        return Ok(out);
    }

    let decoded = BASE64_STANDARD.decode(trimmed).map_err(|e| {
        ReceiptError::InvalidKey(format!(
            "expected 64-char hex or base64 32-byte Ed25519 key: {e}"
        ))
    })?;
    decoded.try_into().map_err(|v: Vec<u8>| {
        ReceiptError::InvalidKey(format!("expected 32 bytes, got {} bytes", v.len()))
    })
}

fn hex_nibble(b: u8) -> Result<u8, ReceiptError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ReceiptError::InvalidKey("invalid hex digit".to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dais_core::{Mode, ReceiptAction, ReceiptActor, ReceiptDecision, ReceiptRecovery};

    fn test_signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn sample_receipt(id: &str, rows: u64) -> Receipt {
        Receipt {
            v: 1,
            id: id.to_string(),
            ts: "2026-12-06T00:00:00Z".to_string(),
            project: "dais-test".to_string(),
            env: "dev".to_string(),
            actor: ReceiptActor {
                agent: "claude-code".to_string(),
                human: Some("alice@example.com".to_string()),
                session: "sess_01".to_string(),
            },
            action: ReceiptAction {
                kind: "DELETE".to_string(),
                tables: vec!["public.orders".to_string()],
                rows,
                sql_hash: "sha256:abcd".to_string(),
            },
            decision: ReceiptDecision {
                result: "approved".to_string(),
                rule: "hold-bulk-delete".to_string(),
                approver: Some("alice@example.com".to_string()),
                mode: Mode::Enforce,
            },
            recovery: ReceiptRecovery {
                batch_ids: vec!["batch_01".to_string()],
                undo_handle: "sess_01".to_string(),
            },
            prev: String::new(),
            alg: String::new(),
            key_id: String::new(),
            sig: String::new(),
        }
    }

    #[test]
    fn canonical_json_sorts_nested_keys() {
        let a: Value = serde_json::json!({"b": 1, "a": {"z": 2, "m": 3}});
        let b: Value = serde_json::json!({"a": {"m": 3, "z": 2}, "b": 1});
        assert_eq!(
            canonical_json_bytes(&a).unwrap(),
            canonical_json_bytes(&b).unwrap()
        );
    }

    #[test]
    fn good_chain_verifies() {
        let sk = test_signing_key(7);
        let vk = sk.verifying_key();
        let mut builder = ReceiptChainBuilder::new(sk, "rk_test_01", None);

        let r1 = builder.append(sample_receipt("rcpt_01", 10)).unwrap();
        let r2 = builder.append(sample_receipt("rcpt_02", 20)).unwrap();
        let r3 = builder.append(sample_receipt("rcpt_03", 30)).unwrap();

        let report = verify_chain(
            &[r1, r2, r3],
            |kid| (kid == "rk_test_01").then_some(vk),
            None,
        )
        .expect("valid chain should verify");
        assert_eq!(report.verified_count, 3);
        assert!(report.head_hash.starts_with("sha256:"));
    }

    #[test]
    fn detects_edited_receipt_field() {
        let sk = test_signing_key(9);
        let vk = sk.verifying_key();
        let mut builder = ReceiptChainBuilder::new(sk, "rk_test_01", None);

        let r1 = builder.append(sample_receipt("rcpt_01", 10)).unwrap();
        let mut r2 = builder.append(sample_receipt("rcpt_02", 20)).unwrap();
        let r3 = builder.append(sample_receipt("rcpt_03", 30)).unwrap();

        r2.action.rows = 999;

        let err = verify_chain(&[r1, r2, r3], |_| Some(vk), None).unwrap_err();
        assert!(matches!(
            err,
            ReceiptError::SignatureMismatch { index: 1, .. }
        ));
    }

    #[test]
    fn detects_removed_middle_receipt() {
        let sk = test_signing_key(11);
        let vk = sk.verifying_key();
        let mut builder = ReceiptChainBuilder::new(sk, "rk_test_01", None);

        let r1 = builder.append(sample_receipt("rcpt_01", 10)).unwrap();
        let _r2 = builder.append(sample_receipt("rcpt_02", 20)).unwrap();
        let r3 = builder.append(sample_receipt("rcpt_03", 30)).unwrap();

        let err = verify_chain(&[r1, r3], |_| Some(vk), None).unwrap_err();
        assert!(matches!(err, ReceiptError::BrokenChain { index: 1, .. }));
    }

    #[test]
    fn detects_wrong_signing_key() {
        let sk = test_signing_key(13);
        let wrong_vk = test_signing_key(14).verifying_key();
        let mut builder = ReceiptChainBuilder::new(sk, "rk_test_01", None);

        let r1 = builder.append(sample_receipt("rcpt_01", 10)).unwrap();
        let err = verify_chain(&[r1], |_| Some(wrong_vk), None).unwrap_err();
        assert!(matches!(
            err,
            ReceiptError::SignatureMismatch { index: 0, .. }
        ));
    }

    #[test]
    fn parses_hex_and_base64_verifying_keys() {
        let vk = test_signing_key(5).verifying_key();
        let bytes = vk.to_bytes();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let b64 = BASE64_STANDARD.encode(bytes);

        assert_eq!(parse_verifying_key(&hex).unwrap(), vk);
        assert_eq!(parse_verifying_key(&b64).unwrap(), vk);
    }
}
