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
}
