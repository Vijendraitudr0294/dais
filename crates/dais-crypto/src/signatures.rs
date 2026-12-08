//! Digital signatures: Ed25519 (classical compatibility) and ML-DSA-65 / ML-DSA-87 (FIPS 204).

use ed25519_dalek::{
    Signature as Ed25519Sig, Signer as _, SigningKey as Ed25519Sk, Verifier as _,
    VerifyingKey as Ed25519Vk,
};
use ml_dsa::{
    Generate, Keypair, MlDsa65, MlDsa87, Signature as MlDsaSig, Signer as _, SigningKey as MlDsaSk,
    Verifier as _, VerifyingKey as MlDsaVk,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::CryptoError;

/// Supported signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    Ed25519,
    MlDsa65,
    MlDsa87,
}

impl SignatureAlgorithm {
    /// Canonical algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Whether this signature algorithm is post-quantum.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::MlDsa87)
    }
}

/// Serialized signing keypair with zeroized secret key bytes.
pub struct SigningKeyPair {
    pub algorithm: SignatureAlgorithm,
    pub verifying_key: Vec<u8>,
    signing_key: Zeroizing<Vec<u8>>,
}

impl SigningKeyPair {
    /// Generate a fresh signing keypair using OS CSPRNG.
    #[must_use]
    pub fn generate(algorithm: SignatureAlgorithm) -> Self {
        match algorithm {
            SignatureAlgorithm::Ed25519 => {
                let mut seed = [0u8; 32];
                // Use ml_dsa's OS CSPRNG or aes_gcm::aead::OsRng via ed25519_dalek::SigningKey::generate
                let sk = Ed25519Sk::generate(&mut aes_gcm::aead::OsRng);
                seed.copy_from_slice(&sk.to_bytes());
                let vk = sk.verifying_key().to_bytes().to_vec();
                Self {
                    algorithm,
                    verifying_key: vk,
                    signing_key: Zeroizing::new(seed.to_vec()),
                }
            }
            SignatureAlgorithm::MlDsa65 => {
                let sk = MlDsaSk::<MlDsa65>::generate();
                let vk = sk.verifying_key().encode().as_slice().to_vec();
                let sk_bytes = sk.to_seed().as_slice().to_vec();
                Self {
                    algorithm,
                    verifying_key: vk,
                    signing_key: Zeroizing::new(sk_bytes),
                }
            }
            SignatureAlgorithm::MlDsa87 => {
                let sk = MlDsaSk::<MlDsa87>::generate();
                let vk = sk.verifying_key().encode().as_slice().to_vec();
                let sk_bytes = sk.to_seed().as_slice().to_vec();
                Self {
                    algorithm,
                    verifying_key: vk,
                    signing_key: Zeroizing::new(sk_bytes),
                }
            }
        }
    }

    /// Borrow serialized secret key/seed bytes (zeroized on drop).
    #[must_use]
    pub fn signing_key_bytes(&self) -> &[u8] {
        &self.signing_key
    }

    /// Sign a message using this keypair.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CryptoError> {
        sign(self.algorithm, &self.signing_key, message)
    }
}

/// Sign `message` with `signing_key_bytes` under `algorithm`.
pub fn sign(
    algorithm: SignatureAlgorithm,
    signing_key_bytes: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match algorithm {
        SignatureAlgorithm::Ed25519 => {
            let arr: [u8; 32] =
                signing_key_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey {
                        algorithm: algorithm.as_str(),
                        reason: "expected 32-byte Ed25519 seed".to_string(),
                    })?;
            let sk = Ed25519Sk::from_bytes(&arr);
            Ok(sk.sign(message).to_bytes().to_vec())
        }
        SignatureAlgorithm::MlDsa65 => {
            let seed: [u8; 32] =
                signing_key_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey {
                        algorithm: algorithm.as_str(),
                        reason: "expected 32-byte ML-DSA-65 seed".to_string(),
                    })?;
            let sk = MlDsaSk::<MlDsa65>::from_seed(&seed.into());
            let sig = sk.sign(message);
            Ok(sig.encode().as_slice().to_vec())
        }
        SignatureAlgorithm::MlDsa87 => {
            let seed: [u8; 32] =
                signing_key_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey {
                        algorithm: algorithm.as_str(),
                        reason: "expected 32-byte ML-DSA-87 seed".to_string(),
                    })?;
            let sk = MlDsaSk::<MlDsa87>::from_seed(&seed.into());
            let sig = sk.sign(message);
            Ok(sig.encode().as_slice().to_vec())
        }
    }
}

/// Verify `signature_bytes` over `message` with `verifying_key_bytes` under `algorithm`.
pub fn verify(
    algorithm: SignatureAlgorithm,
    verifying_key_bytes: &[u8],
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<(), CryptoError> {
    match algorithm {
        SignatureAlgorithm::Ed25519 => {
            let vk_arr: [u8; 32] =
                verifying_key_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey {
                        algorithm: algorithm.as_str(),
                        reason: "expected 32-byte Ed25519 verifying key".to_string(),
                    })?;
            let vk = Ed25519Vk::from_bytes(&vk_arr).map_err(|e| CryptoError::InvalidKey {
                algorithm: algorithm.as_str(),
                reason: e.to_string(),
            })?;
            let sig_arr: [u8; 64] =
                signature_bytes
                    .try_into()
                    .map_err(|_| CryptoError::VerificationFailed {
                        algorithm: algorithm.as_str(),
                    })?;
            let sig = Ed25519Sig::from_bytes(&sig_arr);
            vk.verify(message, &sig)
                .map_err(|_| CryptoError::VerificationFailed {
                    algorithm: algorithm.as_str(),
                })
        }
        SignatureAlgorithm::MlDsa65 => {
            let vk_enc = verifying_key_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKey {
                    algorithm: algorithm.as_str(),
                    reason: format!(
                        "unexpected ML-DSA-65 verifying key length: {}",
                        verifying_key_bytes.len()
                    ),
                })?;
            let vk = MlDsaVk::<MlDsa65>::decode(&vk_enc);
            let sig_enc =
                signature_bytes
                    .try_into()
                    .map_err(|_| CryptoError::VerificationFailed {
                        algorithm: algorithm.as_str(),
                    })?;
            let sig =
                MlDsaSig::<MlDsa65>::decode(&sig_enc).ok_or(CryptoError::VerificationFailed {
                    algorithm: algorithm.as_str(),
                })?;
            vk.verify(message, &sig)
                .map_err(|_| CryptoError::VerificationFailed {
                    algorithm: algorithm.as_str(),
                })
        }
        SignatureAlgorithm::MlDsa87 => {
            let vk_enc = verifying_key_bytes
                .try_into()
                .map_err(|_| CryptoError::InvalidKey {
                    algorithm: algorithm.as_str(),
                    reason: format!(
                        "unexpected ML-DSA-87 verifying key length: {}",
                        verifying_key_bytes.len()
                    ),
                })?;
            let vk = MlDsaVk::<MlDsa87>::decode(&vk_enc);
            let sig_enc =
                signature_bytes
                    .try_into()
                    .map_err(|_| CryptoError::VerificationFailed {
                        algorithm: algorithm.as_str(),
                    })?;
            let sig =
                MlDsaSig::<MlDsa87>::decode(&sig_enc).ok_or(CryptoError::VerificationFailed {
                    algorithm: algorithm.as_str(),
                })?;
            vk.verify(message, &sig)
                .map_err(|_| CryptoError::VerificationFailed {
                    algorithm: algorithm.as_str(),
                })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ed25519_and_ml_dsa_roundtrip_and_tamper_rejection() {
        for alg in [
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
        ] {
            let kp = SigningKeyPair::generate(alg);
            let msg = b"DAIS-HYBRID-01:receipt-payload";
            let sig = kp.sign(msg).unwrap();
            assert!(verify(alg, &kp.verifying_key, msg, &sig).is_ok());

            // Tampered message must fail.
            assert!(verify(alg, &kp.verifying_key, b"tampered", &sig).is_err());

            // Tampered signature must fail.
            let mut bad_sig = sig.clone();
            bad_sig[0] ^= 0x01;
            assert!(verify(alg, &kp.verifying_key, msg, &bad_sig).is_err());
        }
    }
}
