//! Error types for `dais-vault`.

use thiserror::Error;

/// Errors produced by recovery vault encryption, decryption, and key management.
#[derive(Debug, Error)]
pub enum VaultError {
    /// Filesystem I/O error (e.g. reading or writing a local dev key file).
    #[error("vault I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization error.
    #[error("vault serialization error: {0}")]
    Serialize(#[from] serde_json::Error),

    /// AES-256-GCM encryption or authentication failure.
    #[error("vault cryptographic error: {0}")]
    Crypto(String),

    /// Malformed `.dais` batch header or magic bytes.
    #[error("invalid .dais batch format: {0}")]
    InvalidFormat(String),

    /// Key wrapping or unwrapping error.
    #[error("vault key management error: {0}")]
    KeyManagement(String),

    /// S3 / MinIO object storage error.
    #[error("vault storage error: {0}")]
    Storage(String),

    /// Attempted to delete or overwrite a write-once object before retention expiry.
    #[error("vault object is locked until retention expires: {0}")]
    RetentionLocked(String),
}
