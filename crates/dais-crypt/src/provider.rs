//! Key-wrapping providers for `dais-crypt` (`LocalKeyProvider` for dev, `KmsKeyProvider` for prod).
//!
//! Security invariant: `KmsKeyProvider` MUST NEVER silently fall back to a local key
//! when KMS is misconfigured, unreachable, or returns an error.

use std::fmt;
use std::path::Path;

use dais_vault::kms::{
    CloudKmsBackend, CloudKmsConfig, EnvelopeKmsKeyProvider, KeyProvider as VaultKeyProvider,
    LocalKeyProvider as VaultLocalKeyProvider,
};
use dais_vault::VaultError;
use thiserror::Error;
use zeroize::Zeroizing;

/// Provider kind reported in metadata and readiness endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    /// Local 256-bit AES-GCM key-wrapping provider (development/testing only).
    Local,
    /// External cloud KMS/HSM provider via `CloudKmsBackend`.
    Kms,
}

impl ProviderKind {
    /// Wire representation used in JSON metadata and `/readyz`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Kms => "kms",
        }
    }
}

impl fmt::Display for ProviderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Redacted errors returned by `dais-crypt` providers and the EaaS engine.
///
/// Error messages never include plaintext, ciphertexts, nonces, or key material.
#[derive(Debug, Error)]
pub enum CryptError {
    /// Invalid key name, malformed base64, or invalid nonce/parameter length.
    #[error("invalid request: {0}")]
    InvalidInput(String),

    /// Requested key or key version was not found.
    #[error("key not found: {0}")]
    KeyNotFound(String),

    /// Key version reached its configured `max_encryptions` limit and must be rotated.
    #[error("key usage limit exceeded for '{key_name}' version {version}; rotate key")]
    UsageLimitExceeded {
        /// Key name.
        key_name: String,
        /// Key version that hit the limit.
        version: u32,
    },

    /// AES-256-GCM encryption or decryption (tag verification) failed.
    #[error("cryptographic operation failed: {0}")]
    CryptoFailed(String),

    /// KMS backend is misconfigured, unreachable, or failed (never falls back to local).
    #[error("KMS provider error: {0}")]
    KmsUnavailable(String),

    /// Local key provider initialization or wrapping failed.
    #[error("local key provider error: {0}")]
    LocalProvider(String),

    /// Receipt signing or chain error.
    #[error("receipt generation error: {0}")]
    Receipt(String),
}

impl CryptError {
    /// Stable machine-readable error code for HTTP JSON error responses.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "invalid_input",
            Self::KeyNotFound(_) => "key_not_found",
            Self::UsageLimitExceeded { .. } => "usage_limit_exceeded",
            Self::CryptoFailed(_) => "crypto_failed",
            Self::KmsUnavailable(_) => "kms_unavailable",
            Self::LocalProvider(_) => "local_provider_error",
            Self::Receipt(_) => "receipt_error",
        }
    }

    /// HTTP status code corresponding to this error.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::InvalidInput(_) | Self::CryptoFailed(_) => 400,
            Self::KeyNotFound(_) => 404,
            Self::UsageLimitExceeded { .. } => 429,
            Self::KmsUnavailable(_) => 503,
            Self::LocalProvider(_) | Self::Receipt(_) => 500,
        }
    }
}

/// Key-wrapping provider interface used by [`crate::CryptEngine`].
pub trait CryptKeyProvider: Send + Sync {
    /// Provider kind (`local` or `kms`).
    fn kind(&self) -> ProviderKind;

    /// Whether the provider is ready to service wrap/unwrap requests.
    fn is_ready(&self) -> bool {
        true
    }

    /// Wrap a 256-bit DEK under `key_context`.
    fn wrap_dek(&self, key_context: &str, dek: &[u8; 32]) -> Result<Vec<u8>, CryptError>;

    /// Unwrap a 256-bit DEK under `key_context`.
    fn unwrap_dek(
        &self,
        key_context: &str,
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptError>;
}

/// Development-only local key-wrapping provider backed by `dais_vault::kms::LocalKeyProvider`.
pub struct LocalKeyProvider {
    inner: VaultLocalKeyProvider,
}

impl fmt::Debug for LocalKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalKeyProvider")
            .field("kind", &"local")
            .field("kek", &"[REDACTED]")
            .finish()
    }
}

impl LocalKeyProvider {
    /// Create a local provider from an in-memory 256-bit key-encryption key.
    #[must_use]
    pub fn from_bytes(kek: [u8; 32]) -> Self {
        Self {
            inner: VaultLocalKeyProvider::from_bytes(kek),
        }
    }

    /// Load a 32-byte key from `path`, or generate and persist one if missing.
    ///
    /// # Errors
    /// Returns [`CryptError::LocalProvider`] if the file cannot be read/created or has invalid length.
    pub fn from_file_or_create(path: impl AsRef<Path>) -> Result<Self, CryptError> {
        let inner = VaultLocalKeyProvider::from_file_or_create(path)
            .map_err(|e| CryptError::LocalProvider(redact_vault_error(&e)))?;
        Ok(Self { inner })
    }
}

impl CryptKeyProvider for LocalKeyProvider {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Local
    }

    fn wrap_dek(&self, key_context: &str, dek: &[u8; 32]) -> Result<Vec<u8>, CryptError> {
        self.inner
            .wrap_dek(key_context, dek)
            .map_err(|e| CryptError::LocalProvider(redact_vault_error(&e)))
    }

    fn unwrap_dek(
        &self,
        key_context: &str,
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptError> {
        let dek = self
            .inner
            .unwrap_dek(key_context, wrapped)
            .map_err(|e| CryptError::LocalProvider(redact_vault_error(&e)))?;
        Ok(Zeroizing::new(dek))
    }
}

/// Production KMS key-wrapping provider wrapping `dais_vault::kms::CloudKmsBackend`.
///
/// Fails closed if `key_arn` is empty or if the KMS backend returns an error.
/// Never falls back to a local key.
pub struct KmsKeyProvider<B: CloudKmsBackend> {
    inner: EnvelopeKmsKeyProvider<B>,
}

impl<B: CloudKmsBackend> fmt::Debug for KmsKeyProvider<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KmsKeyProvider")
            .field("provider", &self.inner.config().provider)
            .field("key_arn", &self.inner.config().key_arn)
            .finish()
    }
}

impl<B: CloudKmsBackend> KmsKeyProvider<B> {
    /// Construct a new [`KmsKeyProvider`] from [`CloudKmsConfig`] and a [`CloudKmsBackend`].
    ///
    /// # Errors
    /// Returns [`CryptError::KmsUnavailable`] if `config.key_arn` is empty.
    pub fn new(config: CloudKmsConfig, backend: B) -> Result<Self, CryptError> {
        let inner = EnvelopeKmsKeyProvider::new(config, backend)
            .map_err(|e| CryptError::KmsUnavailable(redact_vault_error(&e)))?;
        Ok(Self { inner })
    }

    /// Return the underlying [`CloudKmsConfig`] metadata.
    #[must_use]
    pub fn config(&self) -> &CloudKmsConfig {
        self.inner.config()
    }
}

impl<B: CloudKmsBackend> CryptKeyProvider for KmsKeyProvider<B> {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Kms
    }

    fn wrap_dek(&self, key_context: &str, dek: &[u8; 32]) -> Result<Vec<u8>, CryptError> {
        self.inner
            .wrap_dek(key_context, dek)
            .map_err(|e| CryptError::KmsUnavailable(redact_vault_error(&e)))
    }

    fn unwrap_dek(
        &self,
        key_context: &str,
        wrapped: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptError> {
        let dek = self
            .inner
            .unwrap_dek(key_context, wrapped)
            .map_err(|e| CryptError::KmsUnavailable(redact_vault_error(&e)))?;
        Ok(Zeroizing::new(dek))
    }
}

/// Redact any unexpected raw details from `VaultError` while keeping actionable diagnostics.
fn redact_vault_error(err: &VaultError) -> String {
    match err {
        VaultError::KeyManagement(msg) => msg.clone(),
        VaultError::Io(_) => "key storage I/O error".to_string(),
        _ => "key provider operation failed".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct MockKmsBackend {
        fail: Arc<AtomicBool>,
        kek: [u8; 32],
    }

    impl MockKmsBackend {
        fn new(fail: Arc<AtomicBool>) -> Self {
            Self {
                fail,
                kek: [0x5A; 32],
            }
        }
    }

    impl CloudKmsBackend for MockKmsBackend {
        fn kms_encrypt(
            &self,
            _kms_key_arn: &str,
            aad: &[u8],
            dek: &[u8; 32],
        ) -> Result<Vec<u8>, VaultError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(VaultError::KeyManagement("simulated KMS outage".into()));
            }
            VaultLocalKeyProvider::from_bytes(self.kek).wrap_dek(&String::from_utf8_lossy(aad), dek)
        }

        fn kms_decrypt(
            &self,
            _kms_key_arn: &str,
            aad: &[u8],
            ciphertext: &[u8],
        ) -> Result<[u8; 32], VaultError> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(VaultError::KeyManagement("simulated KMS outage".into()));
            }
            VaultLocalKeyProvider::from_bytes(self.kek)
                .unwrap_dek(&String::from_utf8_lossy(aad), ciphertext)
        }
    }

    #[test]
    fn t39_local_provider_roundtrip_and_redacted_debug() {
        let provider = LocalKeyProvider::from_bytes([0x11; 32]);
        assert_eq!(provider.kind(), ProviderKind::Local);
        assert!(format!("{provider:?}").contains("[REDACTED]"));

        let dek = [0x42; 32];
        let wrapped = provider
            .wrap_dek("dais-crypt:orders:v1", &dek)
            .expect("wrap");
        assert_ne!(wrapped, dek);

        let unwrapped = provider
            .unwrap_dek("dais-crypt:orders:v1", &wrapped)
            .expect("unwrap");
        assert_eq!(&*unwrapped, &dek);

        // Wrong context must fail AAD check.
        let wrong_ctx = provider.unwrap_dek("dais-crypt:users:v1", &wrapped);
        assert!(wrong_ctx.is_err());
    }

    #[test]
    fn t39_kms_provider_rejects_empty_arn() {
        let fail = Arc::new(AtomicBool::new(false));
        let cfg = CloudKmsConfig {
            provider: "aws-kms".into(),
            key_arn: "   ".into(),
            require_pqc_transport: false,
        };
        let err = KmsKeyProvider::new(cfg, MockKmsBackend::new(fail))
            .expect_err("empty key_arn must fail closed");
        assert!(matches!(err, CryptError::KmsUnavailable(_)));
    }

    #[test]
    fn t39_kms_provider_no_silent_fallback_on_outage() {
        let fail = Arc::new(AtomicBool::new(false));
        let cfg = CloudKmsConfig {
            provider: "aws-kms".into(),
            key_arn: "arn:aws:kms:us-east-1:111122223333:key/test".into(),
            require_pqc_transport: false,
        };
        let provider = KmsKeyProvider::new(cfg, MockKmsBackend::new(Arc::clone(&fail)))
            .expect("valid kms provider");
        assert_eq!(provider.kind(), ProviderKind::Kms);

        let dek = [0x77; 32];
        let wrapped = provider.wrap_dek("dais-crypt:k1:v1", &dek).expect("wrap");

        // Simulate KMS outage: MUST fail with KmsUnavailable, never fall back to local.
        fail.store(true, Ordering::SeqCst);
        let wrap_err = provider
            .wrap_dek("dais-crypt:k1:v1", &dek)
            .expect_err("must not fall back on wrap");
        assert!(matches!(wrap_err, CryptError::KmsUnavailable(_)));
        assert_eq!(wrap_err.http_status(), 503);

        let unwrap_err = provider
            .unwrap_dek("dais-crypt:k1:v1", &wrapped)
            .expect_err("must not fall back on unwrap");
        assert!(matches!(unwrap_err, CryptError::KmsUnavailable(_)));
        assert_eq!(unwrap_err.http_status(), 503);
    }
}
