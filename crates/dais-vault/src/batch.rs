//! `.dais` encrypted batch format and envelope encryption/decryption (ARCHITECTURE §4.2, F-13).

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};
use dais_core::ChangeRecord;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::VaultError;
use crate::kms::KeyProvider;

/// Magic header prefix for `.dais` batch files.
pub const BATCH_MAGIC: &[u8; 4] = b"DAIS";
/// Current `.dais` batch format version.
pub const BATCH_FORMAT_VERSION: u32 = 1;
/// Algorithm identifier recorded in `.dais` headers.
pub const BATCH_ALGORITHM: &str = "AES-256-GCM";

/// Metadata header stored at the front of each `.dais` batch object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchHeader {
    /// Format version (`1`).
    pub v: u32,
    /// AEAD algorithm (`AES-256-GCM`).
    pub alg: String,
    /// Key identifier used to wrap the batch DEK.
    pub key_id: String,
    /// 96-bit AES-GCM nonce.
    pub nonce: [u8; 12],
    /// Number of [`ChangeRecord`] entries in the encrypted payload.
    pub record_count: u64,
    /// SHA-256 hash of the previous batch (`sha256:...`).
    pub prev_batch_hash: String,
}

/// Result of encrypting a batch of [`ChangeRecord`]s.
#[derive(Debug, Clone)]
pub struct EncryptedBatch {
    /// Parsed header metadata.
    pub header: BatchHeader,
    /// Serialized `.dais` object bytes (`DAIS || header_len || header_json || ciphertext`).
    pub blob: Vec<u8>,
    /// Wrapped 256-bit DEK (stored at `keys/<key_id>.wrapped`).
    pub wrapped_dek: Vec<u8>,
    /// SHA-256 hash of `blob` (`sha256:...`) for chaining.
    pub batch_hash: String,
}

/// Compute `sha256:<lowercase-hex>` of `bytes`.
pub fn sha256_prefixed(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256:");
    for b in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

fn build_aad(header_bytes: &[u8], project: &str, env: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header_bytes.len() + 2 + project.len() + env.len());
    aad.extend_from_slice(header_bytes);
    aad.push(0);
    aad.extend_from_slice(project.as_bytes());
    aad.push(0);
    aad.extend_from_slice(env.as_bytes());
    aad
}

/// Encrypt `records` into the `.dais` batch format using a fresh random 256-bit DEK
/// wrapped by `kms`.
pub fn encrypt_batch(
    records: &[ChangeRecord],
    project: &str,
    env: &str,
    key_id: &str,
    prev_batch_hash: &str,
    kms: &dyn KeyProvider,
) -> Result<EncryptedBatch, VaultError> {
    let dek_key = Aes256Gcm::generate_key(OsRng);
    let mut dek = [0u8; 32];
    dek.copy_from_slice(dek_key.as_slice());

    let wrapped_dek = kms.wrap_dek(key_id, &dek)?;

    let nonce_ga = Aes256Gcm::generate_nonce(&mut OsRng);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(nonce_ga.as_slice());

    let header = BatchHeader {
        v: BATCH_FORMAT_VERSION,
        alg: BATCH_ALGORITHM.to_string(),
        key_id: key_id.to_string(),
        nonce,
        record_count: records.len() as u64,
        prev_batch_hash: prev_batch_hash.to_string(),
    };
    let header_bytes = serde_json::to_vec(&header)?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| VaultError::InvalidFormat("header exceeds u32::MAX".into()))?;

    let plaintext = serde_json::to_vec(records)?;
    let aad = build_aad(&header_bytes, project, env);

    let cipher = Aes256Gcm::new(&dek_key);
    let ciphertext = cipher
        .encrypt(
            &nonce_ga,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|e| VaultError::Crypto(format!("batch encryption failed: {e}")))?;

    let mut blob = Vec::with_capacity(4 + 4 + header_bytes.len() + ciphertext.len());
    blob.extend_from_slice(BATCH_MAGIC);
    blob.extend_from_slice(&header_len.to_be_bytes());
    blob.extend_from_slice(&header_bytes);
    blob.extend_from_slice(&ciphertext);

    let batch_hash = sha256_prefixed(&blob);
    Ok(EncryptedBatch {
        header,
        blob,
        wrapped_dek,
        batch_hash,
    })
}

/// Decrypt a `.dais` batch blob, verifying header integrity and `(project, env)` AAD binding.
pub fn decrypt_batch(
    blob: &[u8],
    expected_project: &str,
    expected_env: &str,
    wrapped_dek: &[u8],
    kms: &dyn KeyProvider,
) -> Result<(BatchHeader, Vec<ChangeRecord>), VaultError> {
    if blob.len() < 8 || &blob[0..4] != BATCH_MAGIC {
        return Err(VaultError::InvalidFormat(
            "missing DAIS batch magic header".into(),
        ));
    }
    let header_len = u32::from_be_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    if blob.len() < 8 + header_len {
        return Err(VaultError::InvalidFormat(
            "truncated .dais batch header".into(),
        ));
    }

    let header_bytes = &blob[8..8 + header_len];
    let ciphertext = &blob[8 + header_len..];
    let header: BatchHeader = serde_json::from_slice(header_bytes)?;

    if header.v != BATCH_FORMAT_VERSION {
        return Err(VaultError::InvalidFormat(format!(
            "unsupported batch version {}",
            header.v
        )));
    }
    if header.alg != BATCH_ALGORITHM {
        return Err(VaultError::InvalidFormat(format!(
            "unsupported batch algorithm '{}'",
            header.alg
        )));
    }

    let dek = kms.unwrap_dek(&header.key_id, wrapped_dek)?;
    let key = Key::<Aes256Gcm>::from_slice(&dek);
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&header.nonce);
    let aad = build_aad(header_bytes, expected_project, expected_env);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|e| VaultError::Crypto(format!("batch decryption/auth failed: {e}")))?;

    let records: Vec<ChangeRecord> = serde_json::from_slice(&plaintext)?;
    if records.len() as u64 != header.record_count {
        return Err(VaultError::InvalidFormat(format!(
            "record_count mismatch: header={}, actual={}",
            header.record_count,
            records.len()
        )));
    }

    Ok((header, records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kms::LocalKeyProvider;
    use dais_core::ChangeOp;
    use serde_json::json;

    fn sample_records() -> Vec<ChangeRecord> {
        vec![ChangeRecord {
            id: 1,
            txid: 42,
            ts: "2026-12-05T10:00:00Z".into(),
            table_name: "public.customers".into(),
            op: ChangeOp::Delete,
            pk: json!({"id": 7}),
            before: Some(json!({"id": 7, "email": "test@example.com"})),
            after: None,
            session_id: Some("S1".into()),
            agent_id: Some("cursor-42".into()),
            decision_id: Some("dec_1".into()),
        }]
    }

    #[test]
    fn roundtrips_encrypted_batch() {
        let kms = LocalKeyProvider::from_bytes([0x11u8; 32]);
        let records = sample_records();
        let enc = encrypt_batch(
            &records,
            "my-app",
            "production",
            "dk_1",
            "sha256:0000",
            &kms,
        )
        .unwrap();

        let (hdr, dec) =
            decrypt_batch(&enc.blob, "my-app", "production", &enc.wrapped_dek, &kms).unwrap();
        assert_eq!(hdr.record_count, 1);
        assert_eq!(hdr.alg, "AES-256-GCM");
        assert_eq!(dec, records);
    }

    #[test]
    fn tampered_ciphertext_fails_to_decrypt() {
        let kms = LocalKeyProvider::from_bytes([0x22u8; 32]);
        let mut enc = encrypt_batch(
            &sample_records(),
            "my-app",
            "production",
            "dk_1",
            "sha256:0000",
            &kms,
        )
        .unwrap();

        let last = enc.blob.len() - 1;
        enc.blob[last] ^= 0xFF;

        assert!(decrypt_batch(&enc.blob, "my-app", "production", &enc.wrapped_dek, &kms).is_err());
    }

    #[test]
    fn aad_binding_rejects_wrong_project_or_env() {
        let kms = LocalKeyProvider::from_bytes([0x33u8; 32]);
        let enc = encrypt_batch(
            &sample_records(),
            "my-app",
            "production",
            "dk_1",
            "sha256:0000",
            &kms,
        )
        .unwrap();

        assert!(
            decrypt_batch(&enc.blob, "other-app", "production", &enc.wrapped_dek, &kms).is_err()
        );
        assert!(decrypt_batch(&enc.blob, "my-app", "staging", &enc.wrapped_dek, &kms).is_err());
    }
}
