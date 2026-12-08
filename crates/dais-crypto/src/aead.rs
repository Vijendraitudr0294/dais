//! Authenticated Encryption with Associated Data (AES-256-GCM) with zeroized keys.

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::CryptoError;

/// Supported AEAD algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AeadAlgorithm {
    Aes256Gcm,
}

impl AeadAlgorithm {
    /// Canonical algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AES-256-GCM",
        }
    }
}

/// Generate a fresh 256-bit zeroized AEAD key using OS CSPRNG.
#[must_use]
pub fn generate_key() -> Zeroizing<[u8; 32]> {
    let key = Aes256Gcm::generate_key(OsRng);
    let mut out = [0u8; 32];
    out.copy_from_slice(&key);
    Zeroizing::new(out)
}

/// Encrypt `plaintext` with `aad` using a random 96-bit nonce, returning `(nonce, ciphertext)`.
pub fn encrypt_aes256_gcm(
    key_bytes: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 12], Vec<u8>), CryptoError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));
    let nonce_ga = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(
            &nonce_ga,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&nonce_ga);
    Ok((nonce, ciphertext))
}

/// Decrypt `ciphertext` with `nonce` and `aad`, returning zeroized plaintext bytes.
pub fn decrypt_aes256_gcm(
    key_bytes: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes));
    let pt = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::AeadFailed)?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_gcm_roundtrip_and_aad_binding() {
        let key = generate_key();
        let (nonce, ct) = encrypt_aes256_gcm(&key, b"vault-batch-1", b"secret-row").unwrap();
        let pt = decrypt_aes256_gcm(&key, &nonce, b"vault-batch-1", &ct).unwrap();
        assert_eq!(pt.as_slice(), b"secret-row");
        assert!(decrypt_aes256_gcm(&key, &nonce, b"wrong-aad", &ct).is_err());
    }
}
