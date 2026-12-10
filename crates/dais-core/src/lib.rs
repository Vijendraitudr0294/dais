//! Shared types, configuration, and errors for DAIS.

pub mod action;
pub mod config;
pub mod error;
pub mod identity;
pub mod types;

pub use action::{
    canonicalize_resource_id, ActionEnvelope, ActionEnvelopeParams, ActionError, ActionExecution,
    ActionImpact, ActionState, DataSensitivity, ResourceKind, ResourceTarget, RiskClass,
    StateTransition, ACTION_ENVELOPE_SCHEMA_VERSION,
};
pub use config::{
    ApprovalsConfig, DaisConfig, EnvironmentConfig, ReceiptsConfig, RulesConfig, VaultConfig,
    VaultKind,
};
pub use error::DaisError;
pub use identity::{
    BoundedSession, Environment, IdentityAuditEvent, IdentityAuditKind, IdentityError,
    IdentityVerifier, PresentedSession, SessionIssueRequest, SessionRegistry, VerificationRequest,
    VerifiedIdentity, WorkloadIdentity, DEFAULT_CLOCK_SKEW_SECS,
};
pub use types::{
    ChangeOp, ChangeRecord, Decision, DecisionAction, Mode, Receipt, ReceiptAction, ReceiptActor,
    ReceiptDecision, ReceiptRecovery,
};
