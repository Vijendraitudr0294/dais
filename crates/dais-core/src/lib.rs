//! Shared types, configuration, and errors for DAIS.

pub mod config;
pub mod error;
pub mod types;

pub use config::{
    ApprovalsConfig, DaisConfig, EnvironmentConfig, ReceiptsConfig, RulesConfig, VaultConfig,
    VaultKind,
};
pub use error::DaisError;
pub use types::{
    ChangeOp, ChangeRecord, Decision, DecisionAction, Mode, Receipt, ReceiptAction, ReceiptActor,
    ReceiptDecision, ReceiptRecovery,
};
