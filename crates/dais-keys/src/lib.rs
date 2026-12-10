//! Isolated key lifecycle management, rotation, revocation, and purpose separation (`V2-003`).
//!
//! Enforces strict separation between signing keys, KEM keys, and symmetric
//! encryption keys, keeps all secret material in `zeroize` wrappers, and logs
//! key lifecycle events without ever recording raw key bytes.

pub mod broker;

pub use broker::{
    redact_credentials, redact_secret, BrokerAuditEvent, BrokerConfig, BrokerError,
    CredentialBroker, CredentialMetadata, CredentialScope, Environment, InMemoryCredentialBroker,
    IssuedCredential, DEFAULT_MAX_TTL, DEFAULT_MIN_TTL, REDACTED_PLACEHOLDER,
};

use std::collections::HashMap;

use dais_crypto::aead;
use dais_crypto::kem::{KemAlgorithm, KemKeyPair};
use dais_crypto::signatures::{SignatureAlgorithm, SigningKeyPair};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// Strict key purpose enforced on every key operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyPurpose {
    Signing,
    Encryption,
    KeyEncapsulation,
}

/// Lifecycle state of a managed key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    /// Active key used for new signing/encryption/encapsulation operations.
    Active,
    /// Rotated out for new operations, but still valid for verification/decryption.
    Rotated,
    /// Revoked key; rejected for all new operations and untrusted unless explicitly audited.
    Revoked,
}

/// Public metadata for a managed key (never contains secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub key_id: String,
    pub algorithm: String,
    pub purpose: KeyPurpose,
    pub status: KeyStatus,
    pub created_at_unix: u64,
    pub rotated_at_unix: Option<u64>,
    pub revoked_at_unix: Option<u64>,
    pub public_bytes: Vec<u8>,
}

/// Audit event emitted for every key lifecycle transition (no secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyAuditEvent {
    pub key_id: String,
    pub purpose: KeyPurpose,
    pub action: String,
    pub at_unix: u64,
}

/// Errors returned by `dais-keys`.
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("key '{0}' not found")]
    NotFound(String),
    #[error("key '{0}' already exists")]
    AlreadyExists(String),
    #[error("key '{key_id}' has purpose {actual:?}, expected {expected:?}")]
    PurposeMismatch {
        key_id: String,
        expected: KeyPurpose,
        actual: KeyPurpose,
    },
    #[error("key '{0}' is not active for new operations (status: {1:?})")]
    NotActive(String, KeyStatus),
    #[error("key '{0}' is revoked")]
    Revoked(String),
    #[error("cryptographic failure: {0}")]
    Crypto(#[from] dais_crypto::CryptoError),
}

enum SecretSlot {
    Signing {
        alg: SignatureAlgorithm,
        secret: Zeroizing<Vec<u8>>,
    },
    Encryption {
        secret: Zeroizing<[u8; 32]>,
    },
    Kem {
        alg: KemAlgorithm,
        secret: Zeroizing<Vec<u8>>,
    },
}

struct ManagedEntry {
    meta: KeyMetadata,
    slot: SecretSlot,
}

/// Isolated in-memory keystore enforcing purpose separation, rotation, and revocation.
#[derive(Default)]
pub struct KeyStore {
    entries: HashMap<String, ManagedEntry>,
    audit_log: Vec<KeyAuditEvent>,
}

impl KeyStore {
    /// Create an empty keystore.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Generate and store a new signing key (`Ed25519`, `ML-DSA-65`, or `ML-DSA-87`).
    pub fn generate_signing_key(
        &mut self,
        key_id: impl Into<String>,
        alg: SignatureAlgorithm,
        now_unix: u64,
    ) -> Result<KeyMetadata, KeyError> {
        let key_id = key_id.into();
        if self.entries.contains_key(&key_id) {
            return Err(KeyError::AlreadyExists(key_id));
        }
        let kp = SigningKeyPair::generate(alg);
        let meta = KeyMetadata {
            key_id: key_id.clone(),
            algorithm: alg.as_str().to_string(),
            purpose: KeyPurpose::Signing,
            status: KeyStatus::Active,
            created_at_unix: now_unix,
            rotated_at_unix: None,
            revoked_at_unix: None,
            public_bytes: kp.verifying_key.clone(),
        };
        self.entries.insert(
            key_id.clone(),
            ManagedEntry {
                meta: meta.clone(),
                slot: SecretSlot::Signing {
                    alg,
                    secret: Zeroizing::new(kp.signing_key_bytes().to_vec()),
                },
            },
        );
        self.record(&key_id, KeyPurpose::Signing, "generated", now_unix);
        Ok(meta)
    }

    /// Generate and store a new symmetric 256-bit AES-GCM encryption key.
    pub fn generate_encryption_key(
        &mut self,
        key_id: impl Into<String>,
        now_unix: u64,
    ) -> Result<KeyMetadata, KeyError> {
        let key_id = key_id.into();
        if self.entries.contains_key(&key_id) {
            return Err(KeyError::AlreadyExists(key_id));
        }
        let key = aead::generate_key();
        let meta = KeyMetadata {
            key_id: key_id.clone(),
            algorithm: aead::AeadAlgorithm::Aes256Gcm.as_str().to_string(),
            purpose: KeyPurpose::Encryption,
            status: KeyStatus::Active,
            created_at_unix: now_unix,
            rotated_at_unix: None,
            revoked_at_unix: None,
            public_bytes: Vec::new(),
        };
        self.entries.insert(
            key_id.clone(),
            ManagedEntry {
                meta: meta.clone(),
                slot: SecretSlot::Encryption { secret: key },
            },
        );
        self.record(&key_id, KeyPurpose::Encryption, "generated", now_unix);
        Ok(meta)
    }

    /// Generate and store a new post-quantum KEM key (`ML-KEM-768` or `ML-KEM-1024`).
    pub fn generate_kem_key(
        &mut self,
        key_id: impl Into<String>,
        alg: KemAlgorithm,
        now_unix: u64,
    ) -> Result<KeyMetadata, KeyError> {
        let key_id = key_id.into();
        if self.entries.contains_key(&key_id) {
            return Err(KeyError::AlreadyExists(key_id));
        }
        let kp = KemKeyPair::generate(alg);
        let meta = KeyMetadata {
            key_id: key_id.clone(),
            algorithm: alg.as_str().to_string(),
            purpose: KeyPurpose::KeyEncapsulation,
            status: KeyStatus::Active,
            created_at_unix: now_unix,
            rotated_at_unix: None,
            revoked_at_unix: None,
            public_bytes: kp.encapsulation_key.clone(),
        };
        self.entries.insert(
            key_id.clone(),
            ManagedEntry {
                meta: meta.clone(),
                slot: SecretSlot::Kem {
                    alg,
                    secret: Zeroizing::new(kp.decapsulation_key_bytes().to_vec()),
                },
            },
        );
        self.record(&key_id, KeyPurpose::KeyEncapsulation, "generated", now_unix);
        Ok(meta)
    }

    /// Sign `message` using an active signing key.
    pub fn sign(&self, key_id: &str, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        let entry = self
            .entries
            .get(key_id)
            .ok_or_else(|| KeyError::NotFound(key_id.to_string()))?;
        if entry.meta.purpose != KeyPurpose::Signing {
            return Err(KeyError::PurposeMismatch {
                key_id: key_id.to_string(),
                expected: KeyPurpose::Signing,
                actual: entry.meta.purpose,
            });
        }
        if entry.meta.status != KeyStatus::Active {
            return Err(KeyError::NotActive(key_id.to_string(), entry.meta.status));
        }
        match &entry.slot {
            SecretSlot::Signing { alg, secret } => {
                Ok(dais_crypto::signatures::sign(*alg, secret, message)?)
            }
            _ => Err(KeyError::PurposeMismatch {
                key_id: key_id.to_string(),
                expected: KeyPurpose::Signing,
                actual: entry.meta.purpose,
            }),
        }
    }

    /// Verify `signature` using a non-revoked signing key (allows `Active` and `Rotated`).
    pub fn verify(&self, key_id: &str, message: &[u8], signature: &[u8]) -> Result<(), KeyError> {
        let entry = self
            .entries
            .get(key_id)
            .ok_or_else(|| KeyError::NotFound(key_id.to_string()))?;
        if entry.meta.purpose != KeyPurpose::Signing {
            return Err(KeyError::PurposeMismatch {
                key_id: key_id.to_string(),
                expected: KeyPurpose::Signing,
                actual: entry.meta.purpose,
            });
        }
        if entry.meta.status == KeyStatus::Revoked {
            return Err(KeyError::Revoked(key_id.to_string()));
        }
        let alg = match &entry.slot {
            SecretSlot::Signing { alg, .. } => *alg,
            _ => unreachable!("purpose checked above"),
        };
        Ok(dais_crypto::signatures::verify(
            alg,
            &entry.meta.public_bytes,
            message,
            signature,
        )?)
    }

    /// Encrypt `plaintext` with `aad` using an active encryption key.
    pub fn encrypt(
        &self,
        key_id: &str,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<([u8; 12], Vec<u8>), KeyError> {
        let entry = self
            .entries
            .get(key_id)
            .ok_or_else(|| KeyError::NotFound(key_id.to_string()))?;
        if entry.meta.purpose != KeyPurpose::Encryption {
            return Err(KeyError::PurposeMismatch {
                key_id: key_id.to_string(),
                expected: KeyPurpose::Encryption,
                actual: entry.meta.purpose,
            });
        }
        if entry.meta.status != KeyStatus::Active {
            return Err(KeyError::NotActive(key_id.to_string(), entry.meta.status));
        }
        match &entry.slot {
            SecretSlot::Encryption { secret } => {
                Ok(aead::encrypt_aes256_gcm(secret, aad, plaintext)?)
            }
            _ => unreachable!("purpose checked above"),
        }
    }

    /// Decrypt `ciphertext` using a non-revoked encryption key (`Active` or `Rotated`).
    pub fn decrypt(
        &self,
        key_id: &str,
        nonce: &[u8; 12],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let entry = self
            .entries
            .get(key_id)
            .ok_or_else(|| KeyError::NotFound(key_id.to_string()))?;
        if entry.meta.purpose != KeyPurpose::Encryption {
            return Err(KeyError::PurposeMismatch {
                key_id: key_id.to_string(),
                expected: KeyPurpose::Encryption,
                actual: entry.meta.purpose,
            });
        }
        if entry.meta.status == KeyStatus::Revoked {
            return Err(KeyError::Revoked(key_id.to_string()));
        }
        match &entry.slot {
            SecretSlot::Encryption { secret } => {
                Ok(aead::decrypt_aes256_gcm(secret, nonce, aad, ciphertext)?)
            }
            _ => unreachable!("purpose checked above"),
        }
    }

    /// Decapsulate ciphertext using a non-revoked KEM key.
    pub fn decapsulate(
        &self,
        key_id: &str,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, KeyError> {
        let entry = self
            .entries
            .get(key_id)
            .ok_or_else(|| KeyError::NotFound(key_id.to_string()))?;
        if entry.meta.purpose != KeyPurpose::KeyEncapsulation {
            return Err(KeyError::PurposeMismatch {
                key_id: key_id.to_string(),
                expected: KeyPurpose::KeyEncapsulation,
                actual: entry.meta.purpose,
            });
        }
        if entry.meta.status == KeyStatus::Revoked {
            return Err(KeyError::Revoked(key_id.to_string()));
        }
        match &entry.slot {
            SecretSlot::Kem { alg, secret } => {
                Ok(dais_crypto::kem::decapsulate(*alg, secret, ciphertext)?)
            }
            _ => unreachable!("purpose checked above"),
        }
    }

    /// Mark an active key as `Rotated` (blocks new signing/encryption; keeps verification/decryption).
    pub fn rotate_out(&mut self, key_id: &str, now_unix: u64) -> Result<(), KeyError> {
        let entry = self
            .entries
            .get_mut(key_id)
            .ok_or_else(|| KeyError::NotFound(key_id.to_string()))?;
        if entry.meta.status == KeyStatus::Revoked {
            return Err(KeyError::Revoked(key_id.to_string()));
        }
        entry.meta.status = KeyStatus::Rotated;
        entry.meta.rotated_at_unix = Some(now_unix);
        let purpose = entry.meta.purpose;
        self.record(key_id, purpose, "rotated", now_unix);
        Ok(())
    }

    /// Immediately revoke a key (blocks all signing, encryption, verification, and decryption).
    pub fn revoke(&mut self, key_id: &str, now_unix: u64) -> Result<(), KeyError> {
        let entry = self
            .entries
            .get_mut(key_id)
            .ok_or_else(|| KeyError::NotFound(key_id.to_string()))?;
        entry.meta.status = KeyStatus::Revoked;
        entry.meta.revoked_at_unix = Some(now_unix);
        let purpose = entry.meta.purpose;
        self.record(key_id, purpose, "revoked", now_unix);
        Ok(())
    }

    /// Return metadata inventory (without any secret key bytes).
    #[must_use]
    pub fn inventory(&self) -> Vec<KeyMetadata> {
        let mut out: Vec<KeyMetadata> = self.entries.values().map(|e| e.meta.clone()).collect();
        out.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        out
    }

    /// Return the immutable key lifecycle audit log.
    #[must_use]
    pub fn audit_log(&self) -> &[KeyAuditEvent] {
        &self.audit_log
    }

    fn record(&mut self, key_id: &str, purpose: KeyPurpose, action: &str, at_unix: u64) {
        self.audit_log.push(KeyAuditEvent {
            key_id: key_id.to_string(),
            purpose,
            action: action.to_string(),
            at_unix,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_purpose_separation_rotation_and_revocation() {
        let mut ks = KeyStore::new();
        ks.generate_signing_key("sig-pqc-1", SignatureAlgorithm::MlDsa65, 100)
            .unwrap();
        ks.generate_encryption_key("enc-1", 100).unwrap();

        // Cross-purpose use must be rejected.
        assert!(matches!(
            ks.encrypt("sig-pqc-1", b"aad", b"data"),
            Err(KeyError::PurposeMismatch { .. })
        ));
        assert!(matches!(
            ks.sign("enc-1", b"msg"),
            Err(KeyError::PurposeMismatch { .. })
        ));

        let sig = ks.sign("sig-pqc-1", b"receipt-1").unwrap();
        assert!(ks.verify("sig-pqc-1", b"receipt-1", &sig).is_ok());

        // Rotate out: cannot sign new messages, CAN verify old messages.
        ks.rotate_out("sig-pqc-1", 200).unwrap();
        assert!(matches!(
            ks.sign("sig-pqc-1", b"receipt-2"),
            Err(KeyError::NotActive(_, KeyStatus::Rotated))
        ));
        assert!(ks.verify("sig-pqc-1", b"receipt-1", &sig).is_ok());

        // Revoke: rejected for verification too.
        ks.revoke("sig-pqc-1", 300).unwrap();
        assert!(matches!(
            ks.verify("sig-pqc-1", b"receipt-1", &sig),
            Err(KeyError::Revoked(_))
        ));
        assert_eq!(ks.audit_log().len(), 4);
    }
}
