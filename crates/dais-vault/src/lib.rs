//! Encrypted write-once S3/MinIO recovery vault for DAIS (F-12, F-13).

pub mod batch;
pub mod cloud_immunity;
pub mod error;
pub mod journal;
pub mod kms;
pub mod store;

pub use batch::{
    decrypt_batch, encrypt_batch, sha256_prefixed, BatchHeader, EncryptedBatch, BATCH_ALGORITHM,
    BATCH_FORMAT_VERSION, BATCH_MAGIC,
};
pub use cloud_immunity::{
    evaluate_cloud_action, AwsResourceInventory, BackupDrillReport, CloudActionDecision,
    CloudActionKind, CloudActionRequest, CloudActorRole, CloudDecisionOutcome, CloudImmunityError,
    CloudPreconditions, DeletionReconciler, HumanApprovalEvidence, ReconciledOutcome,
    DEFAULT_MIN_PROD_RETENTION_DAYS,
};
pub use error::VaultError;
pub use kms::{
    AwsKmsBackend, CloudKmsBackend, CloudKmsConfig, EnvelopeKmsKeyProvider, GeneratedDataKey,
    KeyProvider, LocalKeyProvider,
};
pub use store::{
    batch_object_key, receipt_object_key, wrapped_key_object_key, InMemoryVaultStore, S3VaultStore,
    VaultStore,
};
