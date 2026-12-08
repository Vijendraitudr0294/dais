//! Schema v2 hybrid post-quantum receipts (`Ed25519 + ML-DSA-65`) and historical v0.1
//! checkpointing (`V2-006`).

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use dais_crypto::signatures::{sign, verify, SignatureAlgorithm};
use dais_crypto::CryptoSuiteId;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::ReceiptError;

const DOMAIN_RECEIPT_V2: &[u8] = b"DAIS-HYBRID-RECEIPT-V2:";
const DOMAIN_CHECKPOINT_V2: &[u8] = b"DAIS-HYBRID-CHECKPOINT-V2:";

/// Single signature entry inside a [`HybridReceipt`] or [`HybridCheckpoint`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptSignature {
    pub algorithm: String,
    pub key_id: String,
    pub signature: String,
}

/// Schema v2 decision receipt protected by dual `Ed25519 + ML-DSA-65` signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridReceipt {
    pub schema_version: u32,
    pub receipt_id: String,
    pub sequence_number: u64,
    pub timestamp: String,
    pub agent_id: String,
    pub database_id: String,
    pub operation_digest: String,
    pub policy_digest: String,
    pub decision: String,
    pub execution_status: String,
    pub approval_reference: Option<String>,
    pub before_image_digest: Option<String>,
    pub previous_receipt_hash: String,
    pub crypto_suite: String,
    pub signatures: Vec<ReceiptSignature>,
}

/// Hybrid-signed checkpoint anchoring a historical v0.1 receipt chain without mutating it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridCheckpoint {
    pub schema_version: u32,
    pub checkpoint_id: String,
    pub v01_head_hash: String,
    pub v01_receipt_count: u64,
    pub timestamp: String,
    pub crypto_suite: String,
    pub signatures: Vec<ReceiptSignature>,
}

fn canonicalize_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_value(v)))
                .collect();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

/// Canonical domain-separated signing payload for a [`HybridReceipt`] (excludes `signatures`).
pub fn canonical_hybrid_payload(receipt: &HybridReceipt) -> Result<Vec<u8>, ReceiptError> {
    let mut val = serde_json::to_value(receipt)?;
    let obj = val.as_object_mut().ok_or(ReceiptError::NotAnObject)?;
    obj.remove("signatures");
    let canonical = serde_json::to_vec(&canonicalize_value(&val))?;
    let mut out = Vec::with_capacity(DOMAIN_RECEIPT_V2.len() + canonical.len());
    out.extend_from_slice(DOMAIN_RECEIPT_V2);
    out.extend_from_slice(&canonical);
    Ok(out)
}

/// Compute `sha256:<hex>` digest of the complete [`HybridReceipt`] (including `signatures`).
pub fn hybrid_receipt_hash(receipt: &HybridReceipt) -> Result<String, ReceiptError> {
    let val = serde_json::to_value(receipt)?;
    let bytes = serde_json::to_vec(&canonicalize_value(&val))?;
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity("sha256:".len() + digest.len() * 2);
    hex.push_str("sha256:");
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

/// Separate classical (`Ed25519`) and post-quantum (`ML-DSA-65`) signing key inputs.
#[derive(Debug, Clone, Copy)]
pub struct HybridSigningKeys<'a> {
    pub ed25519_key_id: &'a str,
    pub ed25519_sk_seed: &'a [u8],
    pub mldsa_key_id: &'a str,
    pub mldsa_sk_seed: &'a [u8],
}

/// Sign `receipt` in place using separate `Ed25519` and `ML-DSA-65` keys.
pub fn sign_hybrid_receipt(
    receipt: &mut HybridReceipt,
    keys: HybridSigningKeys<'_>,
) -> Result<(), ReceiptError> {
    receipt.schema_version = 2;
    receipt.crypto_suite = CryptoSuiteId::DaisHybrid01.as_str().to_string();
    let payload = canonical_hybrid_payload(receipt)?;

    let ed_sig = sign(SignatureAlgorithm::Ed25519, keys.ed25519_sk_seed, &payload)
        .map_err(|e| ReceiptError::InvalidKey(e.to_string()))?;
    let pq_sig = sign(SignatureAlgorithm::MlDsa65, keys.mldsa_sk_seed, &payload)
        .map_err(|e| ReceiptError::InvalidKey(e.to_string()))?;

    receipt.signatures = vec![
        ReceiptSignature {
            algorithm: SignatureAlgorithm::Ed25519.as_str().to_string(),
            key_id: keys.ed25519_key_id.to_string(),
            signature: BASE64_STANDARD.encode(ed_sig),
        },
        ReceiptSignature {
            algorithm: SignatureAlgorithm::MlDsa65.as_str().to_string(),
            key_id: keys.mldsa_key_id.to_string(),
            signature: BASE64_STANDARD.encode(pq_sig),
        },
    ];
    Ok(())
}

/// Strictly verify that `receipt` has valid, non-duplicate `Ed25519` and `ML-DSA-65` signatures.
pub fn verify_hybrid_receipt<F>(
    receipt: &HybridReceipt,
    key_resolver: F,
) -> Result<(), ReceiptError>
where
    F: Fn(&str, SignatureAlgorithm) -> Option<Vec<u8>>,
{
    if receipt.schema_version != 2 {
        return Err(ReceiptError::InvalidSignatureEncoding {
            index: 0,
            id: receipt.receipt_id.clone(),
            reason: format!("expected schema_version 2, got {}", receipt.schema_version),
        });
    }
    if receipt.crypto_suite != CryptoSuiteId::DaisHybrid01.as_str() {
        return Err(ReceiptError::UnsupportedAlgorithm {
            index: 0,
            id: receipt.receipt_id.clone(),
            alg: receipt.crypto_suite.clone(),
        });
    }
    let payload = canonical_hybrid_payload(receipt)?;
    verify_signature_set(
        &receipt.receipt_id,
        &payload,
        &receipt.signatures,
        &key_resolver,
    )
}

fn verify_signature_set<F>(
    id: &str,
    payload: &[u8],
    signatures: &[ReceiptSignature],
    key_resolver: &F,
) -> Result<(), ReceiptError>
where
    F: Fn(&str, SignatureAlgorithm) -> Option<Vec<u8>>,
{
    let mut seen = HashSet::new();
    for entry in signatures {
        let alg = match entry.algorithm.as_str() {
            "Ed25519" => SignatureAlgorithm::Ed25519,
            "ML-DSA-65" => SignatureAlgorithm::MlDsa65,
            other => {
                return Err(ReceiptError::UnsupportedAlgorithm {
                    index: 0,
                    id: id.to_string(),
                    alg: other.to_string(),
                });
            }
        };
        if !seen.insert(alg) {
            return Err(ReceiptError::InvalidSignatureEncoding {
                index: 0,
                id: id.to_string(),
                reason: format!("duplicate signature algorithm: {}", entry.algorithm),
            });
        }
        let vk = key_resolver(&entry.key_id, alg).ok_or_else(|| ReceiptError::UnknownKey {
            index: 0,
            key_id: entry.key_id.clone(),
        })?;
        let sig_bytes = BASE64_STANDARD.decode(&entry.signature).map_err(|e| {
            ReceiptError::InvalidSignatureEncoding {
                index: 0,
                id: id.to_string(),
                reason: e.to_string(),
            }
        })?;
        verify(alg, &vk, payload, &sig_bytes).map_err(|_| ReceiptError::SignatureMismatch {
            index: 0,
            id: id.to_string(),
        })?;
    }

    if !seen.contains(&SignatureAlgorithm::Ed25519) || !seen.contains(&SignatureAlgorithm::MlDsa65)
    {
        return Err(ReceiptError::InvalidSignatureEncoding {
            index: 0,
            id: id.to_string(),
            reason: "hybrid verification requires both Ed25519 and ML-DSA-65 signatures"
                .to_string(),
        });
    }
    Ok(())
}

fn canonical_checkpoint_payload(cp: &HybridCheckpoint) -> Result<Vec<u8>, ReceiptError> {
    let mut val = serde_json::to_value(cp)?;
    let obj = val.as_object_mut().ok_or(ReceiptError::NotAnObject)?;
    obj.remove("signatures");
    let canonical = serde_json::to_vec(&canonicalize_value(&val))?;
    let mut out = Vec::with_capacity(DOMAIN_CHECKPOINT_V2.len() + canonical.len());
    out.extend_from_slice(DOMAIN_CHECKPOINT_V2);
    out.extend_from_slice(&canonical);
    Ok(out)
}

/// Create a hybrid-signed checkpoint anchoring a historical v0.1 receipt chain head.
pub fn create_v01_checkpoint(
    checkpoint_id: impl Into<String>,
    v01_head_hash: impl Into<String>,
    v01_receipt_count: u64,
    timestamp: impl Into<String>,
    keys: HybridSigningKeys<'_>,
) -> Result<HybridCheckpoint, ReceiptError> {
    let mut cp = HybridCheckpoint {
        schema_version: 2,
        checkpoint_id: checkpoint_id.into(),
        v01_head_hash: v01_head_hash.into(),
        v01_receipt_count,
        timestamp: timestamp.into(),
        crypto_suite: CryptoSuiteId::DaisHybrid01.as_str().to_string(),
        signatures: Vec::new(),
    };
    let payload = canonical_checkpoint_payload(&cp)?;
    let ed_sig = sign(SignatureAlgorithm::Ed25519, keys.ed25519_sk_seed, &payload)
        .map_err(|e| ReceiptError::InvalidKey(e.to_string()))?;
    let pq_sig = sign(SignatureAlgorithm::MlDsa65, keys.mldsa_sk_seed, &payload)
        .map_err(|e| ReceiptError::InvalidKey(e.to_string()))?;
    cp.signatures = vec![
        ReceiptSignature {
            algorithm: SignatureAlgorithm::Ed25519.as_str().to_string(),
            key_id: keys.ed25519_key_id.to_string(),
            signature: BASE64_STANDARD.encode(ed_sig),
        },
        ReceiptSignature {
            algorithm: SignatureAlgorithm::MlDsa65.as_str().to_string(),
            key_id: keys.mldsa_key_id.to_string(),
            signature: BASE64_STANDARD.encode(pq_sig),
        },
    ];
    Ok(cp)
}

/// Verify a [`HybridCheckpoint`] anchoring historical v0.1 receipts.
pub fn verify_v01_checkpoint<F>(cp: &HybridCheckpoint, key_resolver: F) -> Result<(), ReceiptError>
where
    F: Fn(&str, SignatureAlgorithm) -> Option<Vec<u8>>,
{
    let payload = canonical_checkpoint_payload(cp)?;
    verify_signature_set(&cp.checkpoint_id, &payload, &cp.signatures, &key_resolver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use dais_crypto::signatures::SigningKeyPair;

    #[test]
    fn hybrid_receipt_signs_verifies_and_rejects_missing_or_tampered_sig() {
        let ed = SigningKeyPair::generate(SignatureAlgorithm::Ed25519);
        let pq = SigningKeyPair::generate(SignatureAlgorithm::MlDsa65);

        let mut receipt = HybridReceipt {
            schema_version: 2,
            receipt_id: "rcpt-v2-001".to_string(),
            sequence_number: 1,
            timestamp: "2026-12-09T00:00:00Z".to_string(),
            agent_id: "claude-code".to_string(),
            database_id: "prod-pg".to_string(),
            operation_digest: "sha256:op".to_string(),
            policy_digest: "sha256:pol".to_string(),
            decision: "approved".to_string(),
            execution_status: "committed".to_string(),
            approval_reference: Some("apr-1".to_string()),
            before_image_digest: Some("sha256:img".to_string()),
            previous_receipt_hash: crate::GENESIS_PREV.to_string(),
            crypto_suite: CryptoSuiteId::DaisHybrid01.as_str().to_string(),
            signatures: Vec::new(),
        };

        let keys = HybridSigningKeys {
            ed25519_key_id: "ed-01",
            ed25519_sk_seed: ed.signing_key_bytes(),
            mldsa_key_id: "pq-01",
            mldsa_sk_seed: pq.signing_key_bytes(),
        };
        sign_hybrid_receipt(&mut receipt, keys).unwrap();

        let resolver = |kid: &str, alg: SignatureAlgorithm| match (kid, alg) {
            ("ed-01", SignatureAlgorithm::Ed25519) => Some(ed.verifying_key.clone()),
            ("pq-01", SignatureAlgorithm::MlDsa65) => Some(pq.verifying_key.clone()),
            _ => None,
        };

        assert!(verify_hybrid_receipt(&receipt, resolver).is_ok());

        // Missing ML-DSA signature must fail in hybrid mode.
        let mut missing_pq = receipt.clone();
        missing_pq.signatures.pop();
        assert!(verify_hybrid_receipt(&missing_pq, resolver).is_err());

        // Tampering with decision must fail.
        let mut tampered = receipt.clone();
        tampered.decision = "blocked".to_string();
        assert!(verify_hybrid_receipt(&tampered, resolver).is_err());

        // Historical v0.1 checkpointing works without altering v0.1 records.
        let cp = create_v01_checkpoint(
            "cp-01",
            "sha256:historical_head",
            42,
            "2026-12-09T00:01:00Z",
            keys,
        )
        .unwrap();
        assert!(verify_v01_checkpoint(&cp, resolver).is_ok());
    }
}
