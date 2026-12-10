//! Unified action envelope (§5.1) and execution state machine (§5.3).

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::identity::{Environment, VerifiedIdentity};

/// Current supported schema version for [`ActionEnvelope`].
pub const ACTION_ENVELOPE_SCHEMA_VERSION: u32 = 1;

/// Supported resource categories across DAIS adapters (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    /// PostgreSQL database objects.
    Postgres,
    /// Cloud infrastructure resources (e.g. AWS RDS).
    Cloud,
    /// Backup / snapshot / retention resources.
    Backup,
    /// Model Context Protocol servers and tools.
    Mcp,
    /// Local or mounted filesystem paths.
    Filesystem,
    /// Git repositories and branches.
    Git,
    /// Infrastructure-as-Code stacks and state.
    Iac,
}

/// Canonical target resource descriptor inside an [`ActionEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceTarget {
    /// Resource adapter kind.
    pub kind: ResourceKind,
    /// Canonical resource identifier.
    pub id: String,
    /// Target deployment environment.
    pub environment: Environment,
}

/// Bounded risk classification for an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskClass {
    /// Read-only or negligible blast radius.
    Low,
    /// Bounded reversible mutation.
    Medium,
    /// Destructive or broad-scope mutation.
    High,
    /// Irreversible, cross-system, or production-critical mutation.
    Critical,
}

/// Data sensitivity classification for estimated impact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataSensitivity {
    /// Publicly shareable data.
    Public,
    /// Internal operational data.
    Internal,
    /// Confidential business or customer data.
    Confidential,
    /// Regulated PII, financial, or secret material.
    Restricted,
}

/// Estimated blast radius and sensitivity of an action (§5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionImpact {
    /// Estimated number of affected rows, files, or resources.
    pub estimated_resources: u64,
    /// Highest data sensitivity involved.
    pub sensitivity: DataSensitivity,
}

/// Canonical, secret-free action envelope shared across all DAIS adapters (§5.1).
///
/// Raw arguments are never stored here; only `arguments_digest` (SHA-256 hex)
/// is persisted. Identity fields (`tenant_id`, `agent_id`, `session_id`,
/// `delegated_by`, and `resource.environment`) should be populated from a
/// server-verified [`VerifiedIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionEnvelope {
    /// Envelope schema version (must be [`ACTION_ENVELOPE_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Unique action identifier.
    pub action_id: String,
    /// Caller/control-plane idempotency key to prevent duplicate execution.
    pub idempotency_key: String,
    /// Authenticated tenant identifier.
    pub tenant_id: String,
    /// Authenticated agent/workload identifier.
    pub agent_id: String,
    /// Authenticated short-lived session identifier.
    pub session_id: String,
    /// Authorized principal that delegated the session, if any.
    pub delegated_by: Option<String>,
    /// Target resource.
    pub resource: ResourceTarget,
    /// Canonical operation name (e.g. `delete_rows`, `drop_table`, `delete_db_instance`).
    pub operation: String,
    /// SHA-256 digest of canonicalized arguments (never plaintext arguments).
    pub arguments_digest: String,
    /// Provider resource version, ETag, or precondition token.
    pub resource_version: Option<String>,
    /// Digest of the policy bundle evaluated for this action.
    pub policy_digest: String,
    /// Bounded risk class.
    pub risk: RiskClass,
    /// Estimated impact.
    pub impact: ActionImpact,
    /// Optional bound approval identifier.
    pub approval_id: Option<String>,
    /// Expiration timestamp in Unix seconds.
    pub expires_at_unix_secs: u64,
}

/// Parameters for constructing an [`ActionEnvelope`] from a [`VerifiedIdentity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionEnvelopeParams {
    /// Unique action identifier.
    pub action_id: String,
    /// Idempotency key.
    pub idempotency_key: String,
    /// Target resource kind.
    pub resource_kind: ResourceKind,
    /// Target resource identifier (will be trimmed/canonicalized).
    pub resource_id: String,
    /// Canonical operation name.
    pub operation: String,
    /// SHA-256 digest of canonical arguments.
    pub arguments_digest: String,
    /// Optional provider resource version / precondition.
    pub resource_version: Option<String>,
    /// Digest of the approved policy.
    pub policy_digest: String,
    /// Bounded risk class.
    pub risk: RiskClass,
    /// Estimated impact.
    pub impact: ActionImpact,
    /// Expiration timestamp in Unix seconds.
    pub expires_at_unix_secs: u64,
}

impl ActionEnvelope {
    /// Constructs an [`ActionEnvelope`] bound to a server-verified [`VerifiedIdentity`].
    ///
    /// Tenant, agent, session, delegator, and environment are taken exclusively
    /// from `identity` rather than caller-supplied fields.
    pub fn from_verified_identity(
        identity: &VerifiedIdentity,
        params: ActionEnvelopeParams,
    ) -> Result<Self, ActionError> {
        let envelope = Self {
            schema_version: ACTION_ENVELOPE_SCHEMA_VERSION,
            action_id: params.action_id,
            idempotency_key: params.idempotency_key,
            tenant_id: identity.tenant_id.clone(),
            agent_id: identity.agent_id.clone(),
            session_id: identity.session_id.clone(),
            delegated_by: identity.delegated_by.clone(),
            resource: ResourceTarget {
                kind: params.resource_kind,
                id: canonicalize_resource_id(&params.resource_id),
                environment: identity.environment,
            },
            operation: params.operation.trim().to_string(),
            arguments_digest: params.arguments_digest.trim().to_string(),
            resource_version: params.resource_version,
            policy_digest: params.policy_digest.trim().to_string(),
            risk: params.risk,
            impact: params.impact,
            approval_id: None,
            expires_at_unix_secs: params.expires_at_unix_secs,
        };
        envelope.validate()?;
        Ok(envelope)
    }

    /// Validates required fields and schema version.
    pub fn validate(&self) -> Result<(), ActionError> {
        if self.schema_version != ACTION_ENVELOPE_SCHEMA_VERSION {
            return Err(ActionError::InvalidEnvelope(format!(
                "unsupported schema_version {} (expected {})",
                self.schema_version, ACTION_ENVELOPE_SCHEMA_VERSION
            )));
        }
        if self.action_id.trim().is_empty() {
            return Err(ActionError::InvalidEnvelope(
                "action_id must not be empty".to_string(),
            ));
        }
        if self.idempotency_key.trim().is_empty() {
            return Err(ActionError::InvalidEnvelope(
                "idempotency_key must not be empty".to_string(),
            ));
        }
        if self.tenant_id.trim().is_empty()
            || self.agent_id.trim().is_empty()
            || self.session_id.trim().is_empty()
        {
            return Err(ActionError::InvalidEnvelope(
                "tenant_id, agent_id, and session_id must not be empty".to_string(),
            ));
        }
        if self.resource.id.trim().is_empty() {
            return Err(ActionError::InvalidEnvelope(
                "resource.id must not be empty".to_string(),
            ));
        }
        if self.operation.trim().is_empty() {
            return Err(ActionError::InvalidEnvelope(
                "operation must not be empty".to_string(),
            ));
        }
        if self.arguments_digest.trim().is_empty() {
            return Err(ActionError::InvalidEnvelope(
                "arguments_digest must not be empty".to_string(),
            ));
        }
        if self.policy_digest.trim().is_empty() {
            return Err(ActionError::InvalidEnvelope(
                "policy_digest must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns `true` if `now_unix_secs` is past `expires_at_unix_secs`.
    #[must_use]
    pub fn is_expired(&self, now_unix_secs: u64) -> bool {
        now_unix_secs > self.expires_at_unix_secs
    }
}

/// Normalizes surrounding whitespace on a canonical resource ID.
#[must_use]
pub fn canonicalize_resource_id(raw: &str) -> String {
    raw.trim().to_string()
}

/// Execution lifecycle states for an action (§5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionState {
    /// Initial state when an action envelope is accepted for evaluation.
    Received,
    /// Action was rejected by policy, expired, or lacked required recovery evidence.
    Denied,
    /// Action is held pending bound human approval.
    AwaitingApproval,
    /// Policy allowed (or bound approval + recheck succeeded); ready for recovery prep & dispatch.
    Prepared,
    /// Provider execution is in flight.
    Executing,
    /// Provider confirmed commit.
    Committed,
    /// Provider confirmed no commit occurred.
    Aborted,
    /// Timeout or crash during execution; requires provider reconciliation (no blind retry).
    Uncertain,
    /// Authorized recovery preview requested for a committed action.
    RecoveryPreview,
    /// Conflict-safe undo completed.
    Recovered,
    /// Recovery blocked due to newer change or unsupported undo.
    Conflict,
}

/// Recorded state transition for auditability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateTransition {
    /// Previous state.
    pub from: ActionState,
    /// New state.
    pub to: ActionState,
    /// Unix timestamp in seconds.
    pub timestamp_unix_secs: u64,
    /// Secret-free reason for the transition.
    pub reason: String,
}

/// Errors returned by [`ActionEnvelope`] validation and [`ActionExecution`] transitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ActionError {
    /// Envelope failed structural validation.
    #[error("invalid action envelope: {0}")]
    InvalidEnvelope(String),

    /// State transition is not permitted by the §5.3 state machine.
    #[error("invalid state transition from {from:?} to {to:?}: {reason}")]
    InvalidTransition {
        from: ActionState,
        to: ActionState,
        reason: String,
    },

    /// Action expired before preparation or execution.
    #[error("action '{0}' has expired")]
    Expired(String),

    /// Bound approval and policy recheck are required before leaving `AwaitingApproval`.
    #[error("bound approval and policy recheck are required before execution")]
    MissingBoundApproval,

    /// Durable recovery evidence is required before execution can start.
    #[error("durable recovery evidence is required before executing action '{0}'")]
    RecoveryEvidenceRequired(String),
}

/// Stateful execution tracker enforcing the §5.3 execution state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionExecution {
    /// Immutable action envelope.
    pub envelope: ActionEnvelope,
    /// Current lifecycle state.
    pub state: ActionState,
    /// Durable recovery reference, if prepared.
    pub recovery_evidence_ref: Option<String>,
    /// Whether recovery evidence has been durably persisted.
    pub recovery_evidence_durable: bool,
    /// Denial reason, if the action reached [`ActionState::Denied`].
    pub denial_reason: Option<String>,
    /// Ordered transition history.
    pub history: Vec<StateTransition>,
}

impl ActionExecution {
    /// Creates a new execution tracker in [`ActionState::Received`].
    pub fn new(envelope: ActionEnvelope) -> Result<Self, ActionError> {
        envelope.validate()?;
        Ok(Self {
            envelope,
            state: ActionState::Received,
            recovery_evidence_ref: None,
            recovery_evidence_durable: false,
            denial_reason: None,
            history: Vec::new(),
        })
    }

    /// Returns `true` if a transition from `from` to `to` is structurally valid in §5.3.
    #[must_use]
    pub fn can_transition(from: ActionState, to: ActionState) -> bool {
        matches!(
            (from, to),
            (
                ActionState::Received,
                ActionState::Denied | ActionState::AwaitingApproval | ActionState::Prepared
            ) | (
                ActionState::AwaitingApproval,
                ActionState::Denied | ActionState::Prepared
            ) | (
                ActionState::Prepared,
                ActionState::Executing | ActionState::Denied
            ) | (
                ActionState::Executing,
                ActionState::Committed | ActionState::Aborted | ActionState::Uncertain
            ) | (
                ActionState::Uncertain,
                ActionState::Committed | ActionState::Aborted
            ) | (ActionState::Committed, ActionState::RecoveryPreview)
                | (
                    ActionState::RecoveryPreview,
                    ActionState::Recovered | ActionState::Conflict
                )
        )
    }

    /// Transitions `Received | AwaitingApproval | Prepared -> Denied`.
    pub fn deny(&mut self, reason: &str, now_unix_secs: u64) -> Result<(), ActionError> {
        if !Self::can_transition(self.state, ActionState::Denied) {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::Denied,
                reason: "cannot deny action in current state".to_string(),
            });
        }
        let reason_str = reason.to_string();
        self.denial_reason = Some(reason_str.clone());
        self.record_transition(ActionState::Denied, now_unix_secs, reason_str);
        Ok(())
    }

    /// Transitions `Received -> AwaitingApproval`.
    pub fn require_approval(
        &mut self,
        reason: &str,
        now_unix_secs: u64,
    ) -> Result<(), ActionError> {
        if self.state != ActionState::Received {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::AwaitingApproval,
                reason: "approval can only be requested from Received".to_string(),
            });
        }
        if self.envelope.is_expired(now_unix_secs) {
            return Err(ActionError::Expired(self.envelope.action_id.clone()));
        }
        self.record_transition(
            ActionState::AwaitingApproval,
            now_unix_secs,
            reason.to_string(),
        );
        Ok(())
    }

    /// Transitions `Received -> Prepared` (policy allows) or
    /// `AwaitingApproval -> Prepared` (bound approval + policy recheck).
    pub fn prepare(
        &mut self,
        approval_id: Option<String>,
        policy_rechecked: bool,
        now_unix_secs: u64,
    ) -> Result<(), ActionError> {
        if self.envelope.is_expired(now_unix_secs) {
            return Err(ActionError::Expired(self.envelope.action_id.clone()));
        }
        match self.state {
            ActionState::Received => {
                self.envelope.approval_id = approval_id;
                self.record_transition(
                    ActionState::Prepared,
                    now_unix_secs,
                    "policy allowed".to_string(),
                );
                Ok(())
            }
            ActionState::AwaitingApproval => {
                let bound_id = approval_id
                    .filter(|id| !id.trim().is_empty())
                    .ok_or(ActionError::MissingBoundApproval)?;
                if !policy_rechecked {
                    return Err(ActionError::MissingBoundApproval);
                }
                self.envelope.approval_id = Some(bound_id);
                self.record_transition(
                    ActionState::Prepared,
                    now_unix_secs,
                    "bound approval and policy recheck passed".to_string(),
                );
                Ok(())
            }
            other => Err(ActionError::InvalidTransition {
                from: other,
                to: ActionState::Prepared,
                reason: "can only prepare from Received or AwaitingApproval".to_string(),
            }),
        }
    }

    /// Records durable recovery evidence on a `Prepared` action.
    pub fn attach_recovery_evidence(
        &mut self,
        evidence_ref: String,
        durable: bool,
    ) -> Result<(), ActionError> {
        if self.state != ActionState::Prepared {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::Prepared,
                reason: "recovery evidence can only be attached in Prepared state".to_string(),
            });
        }
        if evidence_ref.trim().is_empty() {
            return Err(ActionError::InvalidEnvelope(
                "evidence_ref must not be empty".to_string(),
            ));
        }
        self.recovery_evidence_ref = Some(evidence_ref);
        self.recovery_evidence_durable = durable;
        Ok(())
    }

    /// Transitions `Prepared -> Executing`.
    ///
    /// Fails closed if `recovery_evidence_required` is `true` and durable recovery
    /// evidence has not been recorded, or if the action has expired.
    /// Explicitly forbids retrying from `Uncertain`.
    pub fn start_execution(
        &mut self,
        recovery_evidence_required: bool,
        now_unix_secs: u64,
    ) -> Result<(), ActionError> {
        if self.state != ActionState::Prepared {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::Executing,
                reason: if self.state == ActionState::Uncertain {
                    "no blind retry of uncertain operation; reconcile first".to_string()
                } else {
                    "action must be Prepared before execution".to_string()
                },
            });
        }
        if self.envelope.is_expired(now_unix_secs) {
            return Err(ActionError::Expired(self.envelope.action_id.clone()));
        }
        if recovery_evidence_required
            && (!self.recovery_evidence_durable || self.recovery_evidence_ref.is_none())
        {
            return Err(ActionError::RecoveryEvidenceRequired(
                self.envelope.action_id.clone(),
            ));
        }
        self.record_transition(
            ActionState::Executing,
            now_unix_secs,
            "execution started".to_string(),
        );
        Ok(())
    }

    /// Transitions `Executing | Uncertain -> Committed`.
    pub fn mark_committed(&mut self, reason: &str, now_unix_secs: u64) -> Result<(), ActionError> {
        if !Self::can_transition(self.state, ActionState::Committed) {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::Committed,
                reason: "can only commit from Executing or Uncertain".to_string(),
            });
        }
        self.record_transition(ActionState::Committed, now_unix_secs, reason.to_string());
        Ok(())
    }

    /// Transitions `Executing | Uncertain -> Aborted`.
    pub fn mark_aborted(&mut self, reason: &str, now_unix_secs: u64) -> Result<(), ActionError> {
        if !Self::can_transition(self.state, ActionState::Aborted) {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::Aborted,
                reason: "can only abort from Executing or Uncertain".to_string(),
            });
        }
        self.record_transition(ActionState::Aborted, now_unix_secs, reason.to_string());
        Ok(())
    }

    /// Transitions `Executing -> Uncertain` on timeout or crash.
    pub fn mark_uncertain(&mut self, reason: &str, now_unix_secs: u64) -> Result<(), ActionError> {
        if self.state != ActionState::Executing {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::Uncertain,
                reason: "can only enter Uncertain from Executing".to_string(),
            });
        }
        self.record_transition(ActionState::Uncertain, now_unix_secs, reason.to_string());
        Ok(())
    }

    /// Transitions `Committed -> RecoveryPreview`.
    pub fn request_recovery_preview(
        &mut self,
        reason: &str,
        now_unix_secs: u64,
    ) -> Result<(), ActionError> {
        if self.state != ActionState::Committed {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::RecoveryPreview,
                reason: "recovery preview requires Committed state".to_string(),
            });
        }
        self.record_transition(
            ActionState::RecoveryPreview,
            now_unix_secs,
            reason.to_string(),
        );
        Ok(())
    }

    /// Transitions `RecoveryPreview -> Recovered`.
    pub fn mark_recovered(&mut self, reason: &str, now_unix_secs: u64) -> Result<(), ActionError> {
        if self.state != ActionState::RecoveryPreview {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::Recovered,
                reason: "mark_recovered requires RecoveryPreview state".to_string(),
            });
        }
        self.record_transition(ActionState::Recovered, now_unix_secs, reason.to_string());
        Ok(())
    }

    /// Transitions `RecoveryPreview -> Conflict`.
    pub fn mark_conflict(&mut self, reason: &str, now_unix_secs: u64) -> Result<(), ActionError> {
        if self.state != ActionState::RecoveryPreview {
            return Err(ActionError::InvalidTransition {
                from: self.state,
                to: ActionState::Conflict,
                reason: "mark_conflict requires RecoveryPreview state".to_string(),
            });
        }
        self.record_transition(ActionState::Conflict, now_unix_secs, reason.to_string());
        Ok(())
    }

    fn record_transition(&mut self, to: ActionState, now_unix_secs: u64, reason: String) {
        let from = self.state;
        self.state = to;
        self.history.push(StateTransition {
            from,
            to,
            timestamp_unix_secs: now_unix_secs,
            reason,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified_identity() -> VerifiedIdentity {
        VerifiedIdentity {
            session_id: "sess-42".to_string(),
            agent_id: "agent-alpha".to_string(),
            tenant_id: "tenant-acme".to_string(),
            environment: Environment::Production,
            audience: "dais-proxy".to_string(),
            delegated_by: Some("alice@acme.example".to_string()),
            approved_purpose: "cleanup".to_string(),
        }
    }

    fn test_envelope() -> ActionEnvelope {
        ActionEnvelope::from_verified_identity(
            &verified_identity(),
            ActionEnvelopeParams {
                action_id: "act-1".to_string(),
                idempotency_key: "idem-1".to_string(),
                resource_kind: ResourceKind::Postgres,
                resource_id: "  postgres:public.orders  ".to_string(),
                operation: "delete_rows".to_string(),
                arguments_digest: "sha256:deadbeef".to_string(),
                resource_version: Some("v1".to_string()),
                policy_digest: "sha256:cafebabe".to_string(),
                risk: RiskClass::High,
                impact: ActionImpact {
                    estimated_resources: 25,
                    sensitivity: DataSensitivity::Confidential,
                },
                expires_at_unix_secs: 2_000,
            },
        )
        .expect("valid envelope")
    }

    #[test]
    fn binds_envelope_identity_from_verified_context_and_canonicalizes_resource() {
        let env = test_envelope();
        assert_eq!(env.schema_version, 1);
        assert_eq!(env.tenant_id, "tenant-acme");
        assert_eq!(env.agent_id, "agent-alpha");
        assert_eq!(env.session_id, "sess-42");
        assert_eq!(env.resource.environment, Environment::Production);
        assert_eq!(env.resource.id, "postgres:public.orders");
    }

    #[test]
    fn happy_path_with_approval_recovery_and_undo() {
        let mut exec = ActionExecution::new(test_envelope()).expect("new");
        assert_eq!(exec.state, ActionState::Received);

        exec.require_approval("high risk delete", 1_000)
            .expect("awaiting approval");
        assert_eq!(exec.state, ActionState::AwaitingApproval);

        // Missing bound approval or recheck fails.
        assert_eq!(
            exec.prepare(None, true, 1_010),
            Err(ActionError::MissingBoundApproval)
        );
        assert_eq!(
            exec.prepare(Some("appr-1".to_string()), false, 1_010),
            Err(ActionError::MissingBoundApproval)
        );

        exec.prepare(Some("appr-1".to_string()), true, 1_010)
            .expect("prepared");
        assert_eq!(exec.state, ActionState::Prepared);

        // Missing durable recovery evidence fails closed.
        assert_eq!(
            exec.start_execution(true, 1_020),
            Err(ActionError::RecoveryEvidenceRequired("act-1".to_string()))
        );

        exec.attach_recovery_evidence("vault:batch-99".to_string(), true)
            .expect("attach evidence");
        exec.start_execution(true, 1_020).expect("executing");
        assert_eq!(exec.state, ActionState::Executing);

        exec.mark_committed("provider ok", 1_030)
            .expect("committed");
        exec.request_recovery_preview("operator requested undo", 1_040)
            .expect("recovery preview");
        exec.mark_recovered("undo applied", 1_050)
            .expect("recovered");
        assert_eq!(exec.state, ActionState::Recovered);
        assert_eq!(exec.history.len(), 6);
    }

    #[test]
    fn uncertain_execution_forbids_blind_retry_and_allows_reconciliation() {
        let mut exec = ActionExecution::new(test_envelope()).expect("new");
        exec.prepare(None, true, 1_000).expect("prepare");
        exec.start_execution(false, 1_010).expect("execute");
        exec.mark_uncertain("provider timeout", 1_020)
            .expect("uncertain");

        // Blind retry from Uncertain is forbidden.
        assert!(matches!(
            exec.start_execution(false, 1_025),
            Err(ActionError::InvalidTransition {
                from: ActionState::Uncertain,
                to: ActionState::Executing,
                ..
            })
        ));

        // Reconciliation to Aborted succeeds.
        exec.mark_aborted("reconciled: no commit", 1_030)
            .expect("aborted");
        assert_eq!(exec.state, ActionState::Aborted);
    }

    #[test]
    fn recovery_preview_can_end_in_conflict() {
        let mut exec = ActionExecution::new(test_envelope()).expect("new");
        exec.prepare(None, true, 1_000).expect("prepare");
        exec.start_execution(false, 1_010).expect("execute");
        exec.mark_committed("ok", 1_020).expect("committed");
        exec.request_recovery_preview("check", 1_030)
            .expect("preview");
        exec.mark_conflict("newer write on pk=42", 1_040)
            .expect("conflict");
        assert_eq!(exec.state, ActionState::Conflict);
    }

    #[test]
    fn expired_action_cannot_prepare_or_execute() {
        let mut exec = ActionExecution::new(test_envelope()).expect("new");
        assert_eq!(
            exec.prepare(None, true, 2_001),
            Err(ActionError::Expired("act-1".to_string()))
        );
        exec.deny("expired before preparation", 2_001)
            .expect("deny");
        assert_eq!(exec.state, ActionState::Denied);
    }
}
