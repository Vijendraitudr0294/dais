//! Selective conflict-aware undo engine for DAIS (F-14, F-15).

pub mod apply;
pub mod conflict;
pub mod error;
pub mod fs_immunity;
pub mod inverse;
pub mod scope;
pub mod universal;

pub use apply::{
    apply_undo_in_tx, order_ops_for_fk, query_fk_edges, row_checksum, ApplyConfig, ApplyResult,
};
pub use conflict::{plan_undo, ConflictChoice, RowResolution, UndoPlan};
pub use error::UndoError;
pub use fs_immunity::{
    capture_absent_before_image, capture_before_image, restore_file_safe, sha256_hex,
    validate_workspace_path, ConflictReason, FileBeforeImage, FileMetadata, FilePermissions,
    FsImmunityError, RestoreOutcome, ValidatedWorkspacePath, WorkspaceScope,
    DEFAULT_MAX_FILE_BYTES,
};
pub use inverse::{build_inverse_ops, InverseOp};
pub use scope::{filter_in_commit_order, UndoScope};
pub use universal::{
    CapabilityMatrix, InMemoryRecoveryBackend, RecoveryBackend, RecoveryBatchReport,
    RecoveryDecision, RecoveryRecord, RecoveryResourceKind, ReversibilityClass,
    UniversalRecoveryCoordinator, UniversalRecoveryError, VersionMarker,
};
