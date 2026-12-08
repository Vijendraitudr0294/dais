//! Post-quantum Key Encapsulation Mechanisms (NIST FIPS 203: ML-KEM-768 / ML-KEM-1024).

use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::{DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024, MlKem768};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::CryptoError;

/// Supported post-quantum KEM algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KemAlgorithm {
    MlKem768,
    MlKem1024,
}

impl KemAlgorithm {
    /// Canonical algorithm name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }
}

/// Serialized KEM keypair with zeroized decapsulation key material.
pub struct KemKeyPair {
    pub algorithm: KemAlgorithm,
    pub encapsulation_key: Vec<u8>,
    decapsulation_key: Zeroizing<Vec<u8>>,
}

impl KemKeyPair {
    /// Generate a fresh ML-KEM keypair using OS CSPRNG.
    #[must_use]
    pub fn generate(algorithm: KemAlgorithm) -> Self {
        match algorithm {
            KemAlgorithm::MlKem768 => {
                let (dk, ek) = MlKem768::generate_keypair();
                let seed = dk.to_seed().expect("generated key always has seed");
                Self {
                    algorithm,
                    encapsulation_key: ek.to_bytes().as_slice().to_vec(),
                    decapsulation_key: Zeroizing::new(seed.as_slice().to_vec()),
                }
            }
            KemAlgorithm::MlKem1024 => {
                let (dk, ek) = MlKem1024::generate_keypair();
                let seed = dk.to_seed().expect("generated key always has seed");
                Self {
                    algorithm,
                    encapsulation_key: ek.to_bytes().as_slice().to_vec(),
                    decapsulation_key: Zeroizing::new(seed.as_slice().to_vec()),
                }
            }
        }
    }

    /// Borrow the serialized decapsulation key bytes (zeroized on drop).
    #[must_use]
    pub fn decapsulation_key_bytes(&self) -> &[u8] {
        &self.decapsulation_key
    }

    /// Decapsulate a ciphertext into a zeroized 32-byte shared secret.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        decapsulate(self.algorithm, &self.decapsulation_key, ciphertext)
    }
}

impl Drop for KemKeyPair {
    fn drop(&mut self) {
        self.encapsulation_key.zeroize();
    }
}

/// Encapsulate a fresh 32-byte shared secret to a recipient's encapsulation key.
pub fn encapsulate(
    algorithm: KemAlgorithm,
    encapsulation_key_bytes: &[u8],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CryptoError> {
    match algorithm {
        KemAlgorithm::MlKem768 => {
            let ek_arr =
                encapsulation_key_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey {
                        algorithm: algorithm.as_str(),
                        reason: format!(
                            "unexpected encapsulation key length: {}",
                            encapsulation_key_bytes.len()
                        ),
                    })?;
            let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).map_err(|_| {
                CryptoError::InvalidKey {
                    algorithm: algorithm.as_str(),
                    reason: "invalid ML-KEM-768 encapsulation key".to_string(),
                }
            })?;
            let (ct, ss) = ek.encapsulate();
            let mut secret = [0u8; 32];
            secret.copy_from_slice(ss.as_slice());
            Ok((ct.as_slice().to_vec(), Zeroizing::new(secret)))
        }
        KemAlgorithm::MlKem1024 => {
            let ek_arr =
                encapsulation_key_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey {
                        algorithm: algorithm.as_str(),
                        reason: format!(
                            "unexpected encapsulation key length: {}",
                            encapsulation_key_bytes.len()
                        ),
                    })?;
            let ek = EncapsulationKey::<MlKem1024>::new(&ek_arr).map_err(|_| {
                CryptoError::InvalidKey {
                    algorithm: algorithm.as_str(),
                    reason: "invalid ML-KEM-1024 encapsulation key".to_string(),
                }
            })?;
            let (ct, ss) = ek.encapsulate();
            let mut secret = [0u8; 32];
            secret.copy_from_slice(ss.as_slice());
            Ok((ct.as_slice().to_vec(), Zeroizing::new(secret)))
        }
    }
}

/// Decapsulate a ciphertext using a serialized decapsulation key.
pub fn decapsulate(
    algorithm: KemAlgorithm,
    decapsulation_key_bytes: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    match algorithm {
        KemAlgorithm::MlKem768 => {
            let seed: [u8; 64] =
                decapsulation_key_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey {
                        algorithm: algorithm.as_str(),
                        reason: format!(
                            "expected 64-byte ML-KEM-768 seed, got {}",
                            decapsulation_key_bytes.len()
                        ),
                    })?;
            let dk = DecapsulationKey::<MlKem768>::from_seed(seed.into());
            let ct_arr = ciphertext
                .try_into()
                .map_err(|_| CryptoError::InvalidCiphertext {
                    algorithm: algorithm.as_str(),
                    reason: format!("unexpected ciphertext length: {}", ciphertext.len()),
                })?;
            let ss = dk.decapsulate(&ct_arr);
            let mut secret = [0u8; 32];
            secret.copy_from_slice(ss.as_slice());
            Ok(Zeroizing::new(secret))
        }
        KemAlgorithm::MlKem1024 => {
            let seed: [u8; 64] =
                decapsulation_key_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKey {
                        algorithm: algorithm.as_str(),
                        reason: format!(
                            "expected 64-byte ML-KEM-1024 seed, got {}",
                            decapsulation_key_bytes.len()
                        ),
                    })?;
            let dk = DecapsulationKey::<MlKem1024>::from_seed(seed.into());
            let ct_arr = ciphertext
                .try_into()
                .map_err(|_| CryptoError::InvalidCiphertext {
                    algorithm: algorithm.as_str(),
                    reason: format!("unexpected ciphertext length: {}", ciphertext.len()),
                })?;
            let ss = dk.decapsulate(&ct_arr);
            let mut secret = [0u8; 32];
            secret.copy_from_slice(ss.as_slice());
            Ok(Zeroizing::new(secret))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_768_and_1024_roundtrip() {
        for alg in [KemAlgorithm::MlKem768, KemAlgorithm::MlKem1024] {
            let kp = KemKeyPair::generate(alg);
            let (ct, ss_sender) = encapsulate(alg, &kp.encapsulation_key).unwrap();
            let ss_receiver = kp.decapsulate(&ct).unwrap();
            assert_eq!(ss_sender.as_ref(), ss_receiver.as_ref());

            // Corrupting ciphertext produces a different shared secret (implicit rejection).
            let mut bad_ct = ct.clone();
            bad_ct[0] ^= 0xFF;
            let ss_bad = kp.decapsulate(&bad_ct).unwrap();
            assert_ne!(ss_sender.as_ref(), ss_bad.as_ref());
        }
    }
}
