//! Selective conflict-aware undo engine for DAIS (F-14, F-15).

pub mod error;
pub mod inverse;
pub mod scope;

pub use error::UndoError;
pub use inverse::{build_inverse_ops, InverseOp};
pub use scope::{filter_in_commit_order, UndoScope};
