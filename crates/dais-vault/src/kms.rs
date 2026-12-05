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
}
