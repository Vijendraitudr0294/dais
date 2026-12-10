//! Key management interface (KMS) and development local key provider (F-13).

use std::fs;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};

use crate::error::VaultError;

/// Envelope-encryption key provider interface (cloud KMS in prod, local file in dev).
pub trait KeyProvider: Send + Sync {
    /// Wrap a 256-bit data encryption key (DEK) under `key_id`.
    fn wrap_dek(&self, key_id: &str, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError>;

    /// Unwrap a 256-bit data encryption key (DEK) using `key_id`.
    fn unwrap_dek(&self, key_id: &str, wrapped: &[u8]) -> Result<[u8; 32], VaultError>;
}

/// Local 256-bit AES-GCM key-wrapping provider for development/testing only.
#[derive(Debug, Clone)]
pub struct LocalKeyProvider {
    kek: [u8; 32],
}

impl LocalKeyProvider {
    /// Create a provider from an in-memory 256-bit key-encryption key.
    pub fn from_bytes(kek: [u8; 32]) -> Self {
        Self { kek }
    }

    /// Load a 32-byte key from `path`, or generate and persist one if missing.
    pub fn from_file_or_create(path: impl AsRef<Path>) -> Result<Self, VaultError> {
        let p = path.as_ref();
        if p.exists() {
            let bytes = fs::read(p)?;
            if bytes.len() != 32 {
                return Err(VaultError::KeyManagement(format!(
                    "local key file '{}' must be exactly 32 bytes (got {})",
                    p.display(),
                    bytes.len()
                )));
            }
            let mut kek = [0u8; 32];
            kek.copy_from_slice(&bytes);
            return Ok(Self { kek });
        }

        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let generated = Aes256Gcm::generate_key(OsRng);
        let mut kek = [0u8; 32];
        kek.copy_from_slice(generated.as_slice());
        fs::write(p, kek)?;
        Ok(Self { kek })
    }
}

impl KeyProvider for LocalKeyProvider {
    fn wrap_dek(&self, key_id: &str, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        let key = Key::<Aes256Gcm>::from_slice(&self.kek);
        let cipher = Aes256Gcm::new(key);
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: dek.as_slice(),
                    aad: key_id.as_bytes(),
                },
            )
            .map_err(|e| VaultError::KeyManagement(format!("DEK wrap failed: {e}")))?;

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(nonce.as_slice());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unwrap_dek(&self, key_id: &str, wrapped: &[u8]) -> Result<[u8; 32], VaultError> {
        if wrapped.len() < 12 + 16 {
            return Err(VaultError::KeyManagement("wrapped DEK is too short".into()));
        }
        let (nonce_bytes, ct) = wrapped.split_at(12);
        let key = Key::<Aes256Gcm>::from_slice(&self.kek);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(nonce_bytes);
        let pt = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: key_id.as_bytes(),
                },
            )
            .map_err(|e| VaultError::KeyManagement(format!("DEK unwrap failed: {e}")))?;

        if pt.len() != 32 {
            return Err(VaultError::KeyManagement(format!(
                "unwrapped DEK has invalid length {}",
                pt.len()
            )));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&pt);
        Ok(dek)
    }
}

/// Pluggable external KMS/HSM backend for wrapping and unwrapping DEKs (`v0.2.3`).
pub trait CloudKmsBackend: Send + Sync {
    /// Encrypt a plaintext 256-bit DEK under `kms_key_arn` with `aad` context.
    fn kms_encrypt(
        &self,
        kms_key_arn: &str,
        aad: &[u8],
        dek: &[u8; 32],
    ) -> Result<Vec<u8>, VaultError>;

    /// Decrypt a wrapped DEK ciphertext under `kms_key_arn` with `aad` context.
    fn kms_decrypt(
        &self,
        kms_key_arn: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<[u8; 32], VaultError>;
}

/// Configuration for cloud KMS key-wrapping (`AWS KMS` / `GCP KMS` / `Azure Key Vault`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudKmsConfig {
    pub provider: String,
    pub key_arn: String,
    pub require_pqc_transport: bool,
}

/// Envelope [`KeyProvider`] delegating DEK wrap/unwrap to a [`CloudKmsBackend`].
pub struct EnvelopeKmsKeyProvider<B: CloudKmsBackend> {
    config: CloudKmsConfig,
    backend: B,
}

impl<B: CloudKmsBackend> EnvelopeKmsKeyProvider<B> {
    /// Create a new cloud-KMS-backed key provider, failing closed if `key_arn` is empty.
    pub fn new(config: CloudKmsConfig, backend: B) -> Result<Self, VaultError> {
        if config.key_arn.trim().is_empty() {
            return Err(VaultError::KeyManagement(
                "cloud KMS key_arn must not be empty".to_string(),
            ));
        }
        Ok(Self { config, backend })
    }

    /// Return the configured KMS metadata without exposing secrets.
    #[must_use]
    pub fn config(&self) -> &CloudKmsConfig {
        &self.config
    }
}

impl<B: CloudKmsBackend> KeyProvider for EnvelopeKmsKeyProvider<B> {
    fn wrap_dek(&self, key_id: &str, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        self.backend
            .kms_encrypt(&self.config.key_arn, key_id.as_bytes(), dek)
    }

    fn unwrap_dek(&self, key_id: &str, wrapped: &[u8]) -> Result<[u8; 32], VaultError> {
        self.backend
            .kms_decrypt(&self.config.key_arn, key_id.as_bytes(), wrapped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn local_key_provider_roundtrips_and_binds_key_id() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        drop(tmp);
        let _ = fs::remove_file(&path);

        let p1 = LocalKeyProvider::from_file_or_create(&path).unwrap();
        let p2 = LocalKeyProvider::from_file_or_create(&path).unwrap();

        let dek = [0x5Au8; 32];
        let wrapped = p1.wrap_dek("dk_test_1", &dek).unwrap();
        let unwrapped = p2.unwrap_dek("dk_test_1", &wrapped).unwrap();
        assert_eq!(unwrapped, dek);

        // Wrong key_id AAD must fail unwrap.
        assert!(p2.unwrap_dek("dk_other", &wrapped).is_err());
        let _ = fs::remove_file(&path);
    }

    struct MockCloudKms(LocalKeyProvider);
    impl CloudKmsBackend for MockCloudKms {
        fn kms_encrypt(
            &self,
            kms_key_arn: &str,
            aad: &[u8],
            dek: &[u8; 32],
        ) -> Result<Vec<u8>, VaultError> {
            let scoped = format!("{kms_key_arn}:{}", String::from_utf8_lossy(aad));
            self.0.wrap_dek(&scoped, dek)
        }

        fn kms_decrypt(
            &self,
            kms_key_arn: &str,
            aad: &[u8],
            ciphertext: &[u8],
        ) -> Result<[u8; 32], VaultError> {
            let scoped = format!("{kms_key_arn}:{}", String::from_utf8_lossy(aad));
            self.0.unwrap_dek(&scoped, ciphertext)
        }
    }

    #[test]
    fn cloud_kms_provider_rejects_empty_arn_and_roundtrips_dek() {
        assert!(EnvelopeKmsKeyProvider::new(
            CloudKmsConfig {
                provider: "aws-kms".into(),
                key_arn: "   ".into(),
                require_pqc_transport: true,
            },
            MockCloudKms(LocalKeyProvider::from_bytes([0x11u8; 32])),
        )
        .is_err());

        let kms = EnvelopeKmsKeyProvider::new(
            CloudKmsConfig {
                provider: "aws-kms".into(),
                key_arn: "arn:aws:kms:us-east-1:000000000000:key/test".into(),
                require_pqc_transport: true,
            },
            MockCloudKms(LocalKeyProvider::from_bytes([0x22u8; 32])),
        )
        .unwrap();

        let dek = [0x99u8; 32];
        let wrapped = kms.wrap_dek("batch-1", &dek).unwrap();
        assert_eq!(kms.unwrap_dek("batch-1", &wrapped).unwrap(), dek);
        assert!(kms.unwrap_dek("batch-other", &wrapped).is_err());
    }
}
