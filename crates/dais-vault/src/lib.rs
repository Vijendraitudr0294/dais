//! Encrypted write-once S3/MinIO recovery vault for DAIS (F-12, F-13).

pub mod batch;
pub mod error;
pub mod kms;

pub use batch::{
    decrypt_batch, encrypt_batch, sha256_prefixed, BatchHeader, EncryptedBatch, BATCH_ALGORITHM,
    BATCH_FORMAT_VERSION, BATCH_MAGIC,
};
pub use error::VaultError;
pub use kms::{KeyProvider, LocalKeyProvider};
