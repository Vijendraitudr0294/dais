//! Central cryptographic abstraction and agility layer for DAIS v0.2 (`V2-002`).
//!
//! All cryptographic operations in DAIS v0.2+ route through this crate so
//! algorithms can be versioned, audited, deprecated, and rotated without
//! rewriting application logic.

pub mod aead;
pub mod kdf;
pub mod kem;
pub mod pki;
pub mod signatures;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Versioned cryptographic suite identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING-KEBAB-CASE")]
pub enum CryptoSuiteId {
    /// v0.1 classical suite (Ed25519 + AES-256-GCM + SHA-256).
    DaisClassical01,
    /// v0.2 hybrid post-quantum suite (Ed25519 + ML-DSA-65 + ML-KEM-768 + AES-256-GCM + SHA-256).
    DaisHybrid01,
    /// v0.2 strict post-quantum suite (ML-DSA-87 + ML-KEM-1024 + AES-256-GCM + SHA-384).
    DaisStrictPqc01,
}

impl CryptoSuiteId {
    /// Stable string identifier recorded in receipts and encrypted envelopes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DaisClassical01 => "DAIS-CLASSICAL-01",
            Self::DaisHybrid01 => "DAIS-HYBRID-01",
            Self::DaisStrictPqc01 => "DAIS-STRICT-PQC-01",
        }
    }

    /// Whether this suite includes post-quantum asymmetric primitives.
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::DaisHybrid01 | Self::DaisStrictPqc01)
    }
}

/// Errors produced by `dais-crypto` operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key material for {algorithm}: {reason}")]
    InvalidKey {
        algorithm: &'static str,
        reason: String,
    },
    #[error("invalid ciphertext or encapsulation for {algorithm}: {reason}")]
    InvalidCiphertext {
        algorithm: &'static str,
        reason: String,
    },
    #[error("signature verification failed for {algorithm}")]
    VerificationFailed { algorithm: &'static str },
    #[error("algorithm or suite '{0}' is deprecated/retired for new operations")]
    AlgorithmRetired(String),
    #[error("AEAD encryption/decryption failed")]
    AeadFailed,
    #[error("HKDF key derivation failed: {0}")]
    KdfFailed(String),
}

/// Policy registry governing which cryptographic suites are allowed for new operations
/// versus legacy verification.
#[derive(Debug, Clone)]
pub struct CryptoRegistry {
    pub allow_classical_creation: bool,
    pub allow_legacy_verification: bool,
    pub default_suite: CryptoSuiteId,
}

impl Default for CryptoRegistry {
    fn default() -> Self {
        Self {
            allow_classical_creation: false,
            allow_legacy_verification: true,
            default_suite: CryptoSuiteId::DaisHybrid01,
        }
    }
}

impl CryptoRegistry {
    /// Ensure a suite is permitted for creating new signatures or ciphertexts.
    pub fn require_active_suite(&self, suite: CryptoSuiteId) -> Result<(), CryptoError> {
        if suite == CryptoSuiteId::DaisClassical01 && !self.allow_classical_creation {
            return Err(CryptoError::AlgorithmRetired(suite.as_str().to_string()));
        }
        Ok(())
    }

    /// Ensure a suite is permitted for verifying historical receipts or vault data.
    pub fn require_verifiable_suite(&self, suite: CryptoSuiteId) -> Result<(), CryptoError> {
        if suite == CryptoSuiteId::DaisClassical01 && !self.allow_legacy_verification {
            return Err(CryptoError::AlgorithmRetired(suite.as_str().to_string()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_blocks_classical_creation_but_allows_legacy_verification() {
        let reg = CryptoRegistry::default();
        assert!(reg
            .require_active_suite(CryptoSuiteId::DaisClassical01)
            .is_err());
        assert!(reg
            .require_active_suite(CryptoSuiteId::DaisHybrid01)
            .is_ok());
        assert!(reg
            .require_verifiable_suite(CryptoSuiteId::DaisClassical01)
            .is_ok());
    }
}
