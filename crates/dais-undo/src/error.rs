//! Error types for `dais-undo`.

use thiserror::Error;

/// Errors produced while scoping, building, or rendering undo operations.
#[derive(Debug, Error)]
pub enum UndoError {
    /// A capture record is missing required `before`, `after`, or `pk` fields.
    #[error("invalid capture record {record_id}: {reason}")]
    InvalidRecord { record_id: i64, reason: String },

    /// A schema-qualified table name is invalid.
    #[error("invalid table name '{0}'")]
    InvalidTableName(String),

    /// PostgreSQL error while applying undo transaction.
    #[error("undo database error: {0}")]
    Postgres(#[from] tokio_postgres::Error),

    /// Post-apply checksum verification failed; transaction rolled back.
    #[error("undo verification failed (rolled back): {0}")]
    VerificationFailed(String),
}
