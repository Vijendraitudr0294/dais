//! Selective conflict-aware undo engine for DAIS (F-14, F-15).

pub mod apply;
pub mod conflict;
pub mod error;
pub mod inverse;
pub mod scope;

pub use apply::{
    apply_undo_in_tx, order_ops_for_fk, query_fk_edges, row_checksum, ApplyConfig, ApplyResult,
};
pub use conflict::{plan_undo, ConflictChoice, RowResolution, UndoPlan};
pub use error::UndoError;
pub use inverse::{build_inverse_ops, InverseOp};
pub use scope::{filter_in_commit_order, UndoScope};
