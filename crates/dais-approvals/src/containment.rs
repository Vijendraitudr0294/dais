//! Automated incident containment for compromised agent sessions (`WP19`).
//!
//! Isolates compromised `(tenant_id, session_id)` pairs by blocking new actions
//! while keeping unrelated tenants and sessions available, tracks in-flight
//! operations without falsely claiming cancellation, requires explicit
//! authorized operator approval to unlock, and emits non-secret hash-chained
//! containment audit records.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

const GENESIS_HASH: &str =
    "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// Severity level of a detected security or safety incident.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentSeverity {
    /// Minor anomaly; block new actions and preserve evidence.
    Low,
    /// Moderate risk; additionally suspend the compromised session.
    Medium,
    /// Serious incident; additionally revoke broker access.
    High,
    /// Critical incident; apply full containment including network restriction.
    Critical,
}

impl IncidentSeverity {
    /// Returns the default ordered set of [`ContainmentAction`]s for this severity.
    #[must_use]
    pub fn default_actions(self) -> Vec<ContainmentAction> {
        match self {
            Self::Low => vec![
                ContainmentAction::BlockNewActions,
                ContainmentAction::PreserveEvidence,
            ],
            Self::Medium => vec![
                ContainmentAction::BlockNewActions,
                ContainmentAction::SuspendSession,
                ContainmentAction::PreserveEvidence,
            ],
            Self::High => vec![
                ContainmentAction::BlockNewActions,
                ContainmentAction::SuspendSession,
                ContainmentAction::RevokeBrokerAccess,
                ContainmentAction::PreserveEvidence,
            ],
            Self::Critical => vec![
                ContainmentAction::BlockNewActions,
                ContainmentAction::SuspendSession,
                ContainmentAction::RevokeBrokerAccess,
                ContainmentAction::RestrictNetwork,
                ContainmentAction::PreserveEvidence,
            ],
        }
    }

    /// Returns a stable lowercase label for serialisation and hashing.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for IncidentSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Enforcement actions applied when containing a compromised session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentAction {
    /// Suspend the active agent session so no further turns execute.
    SuspendSession,
    /// Revoke short-lived credential/broker tokens bound to the session.
    RevokeBrokerAccess,
    /// Block all new database or tool actions for the session.
    BlockNewActions,
    /// Restrict outbound/database network paths for the session.
    RestrictNetwork,
    /// Preserve non-secret telemetry, hashes, and vault references for investigation.
    PreserveEvidence,
}

impl ContainmentAction {
    /// Returns a stable lowercase label for serialisation and hashing.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SuspendSession => "suspend_session",
            Self::RevokeBrokerAccess => "revoke_broker_access",
            Self::BlockNewActions => "block_new_actions",
            Self::RestrictNetwork => "restrict_network",
            Self::PreserveEvidence => "preserve_evidence",
        }
    }
}

impl fmt::Display for ContainmentAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Outcome of an operation that was already in flight when containment fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InFlightOutcome {
    /// The operation completed and committed before isolation took effect.
    Committed,
    /// The operation was confirmed aborted/rolled back without committing.
    Aborted,
    /// Cancellation could not be proven; operator reconciliation is required.
    UncertainReconcileRequired,
}

impl InFlightOutcome {
    /// Returns a stable lowercase label for serialisation and hashing.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::UncertainReconcileRequired => "uncertain_reconcile_required",
        }
    }
}

impl fmt::Display for InFlightOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Composite key isolating containment to a specific `(tenant_id, session_id)` pair.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionKey {
    /// Tenant identifier.
    pub tenant_id: String,
    /// Session identifier within the tenant.
    pub session_id: String,
}

impl SessionKey {
    /// Creates a new [`SessionKey`].
    #[must_use]
    pub fn new(tenant_id: impl Into<String>, session_id: impl Into<String>) -> Self {
        Self {
            tenant_id: tenant_id.into(),
            session_id: session_id.into(),
        }
    }
}

/// Tracked in-flight operation associated with a `(tenant_id, session_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InFlightOperation {
    /// Unique operation identifier.
    pub operation_id: String,
    /// Non-secret SHA-256 digest of the operation (`sha256:<hex>`).
    pub operation_digest: String,
    /// Unix timestamp (seconds) when the operation was dispatched.
    pub started_at_unix: u64,
    /// Observed outcome, or `None` while still executing.
    pub outcome: Option<InFlightOutcome>,
    /// Whether an uncertain outcome has been reconciled by an operator.
    pub reconciled: bool,
}

/// Active containment state for a compromised `(tenant_id, session_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentState {
    /// Contained tenant and session.
    pub session: SessionKey,
    /// Incident severity that triggered containment.
    pub severity: IncidentSeverity,
    /// Applied containment actions (deduplicated and deterministically ordered).
    pub actions: Vec<ContainmentAction>,
    /// Non-secret SHA-256 digest of the incident trigger reason (`sha256:<hex>`).
    pub reason_digest: String,
    /// Actor or detector that initiated containment.
    pub initiated_by: String,
    /// Unix timestamp (seconds) when containment began.
    pub contained_at_unix: u64,
}

/// Request parameters to contain a compromised `(tenant_id, session_id)` session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainRequest {
    /// Tenant identifier of the compromised session.
    pub tenant_id: String,
    /// Session identifier to isolate.
    pub session_id: String,
    /// Incident severity level.
    pub severity: IncidentSeverity,
    /// Optional explicit containment actions; defaults to `severity.default_actions()` if `None`.
    pub custom_actions: Option<Vec<ContainmentAction>>,
    /// Actor or detector initiating containment.
    pub initiated_by: String,
    /// Trigger reason (hashed into non-secret audit logs).
    pub reason: String,
    /// Unix timestamp (seconds) when containment is triggered.
    pub now_unix: u64,
}

/// Explicit operator approval required to lift containment on a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockRequest {
    /// Tenant identifier of the contained session.
    pub tenant_id: String,
    /// Session identifier to unlock.
    pub session_id: String,
    /// Authorized operator identifier.
    pub operator_id: String,
    /// Explicit approval record ID.
    pub approval_id: String,
    /// Justification for unlocking (hashed into audit logs, never stored raw if sensitive).
    pub reason: String,
    /// Must be `true` to unlock if any operations remain `UncertainReconcileRequired`.
    pub acknowledge_unreconciled: bool,
    /// Unix timestamp (seconds) of the unlock request.
    pub now_unix: u64,
}

/// Event category recorded in a [`ContainmentAuditRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentAuditEventKind {
    /// Session containment was activated.
    Contained,
    /// A new action was blocked because the session is contained.
    ActionBlocked,
    /// An in-flight operation was marked `UncertainReconcileRequired` on containment.
    InFlightMarkedUncertain,
    /// An in-flight operation reported a concrete or uncertain outcome.
    InFlightResolved,
    /// An uncertain in-flight operation was reconciled by an authorized operator.
    InFlightReconciled,
    /// An unlock attempt was rejected (e.g. unauthorized operator or unreconciled ops).
    UnlockRejected,
    /// Containment was lifted following explicit authorized operator approval.
    Unlocked,
}

impl ContainmentAuditEventKind {
    /// Returns a stable lowercase label for serialisation and hashing.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contained => "contained",
            Self::ActionBlocked => "action_blocked",
            Self::InFlightMarkedUncertain => "in_flight_marked_uncertain",
            Self::InFlightResolved => "in_flight_resolved",
            Self::InFlightReconciled => "in_flight_reconciled",
            Self::UnlockRejected => "unlock_rejected",
            Self::Unlocked => "unlocked",
        }
    }
}

/// Non-secret, hash-chained audit record emitted for every containment decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentAuditRecord {
    /// Monotonic 1-based sequence number in the audit log.
    pub seq: u64,
    /// Unique non-secret event identifier.
    pub event_id: String,
    /// Unix timestamp (seconds) when the event occurred.
    pub timestamp_unix: u64,
    /// Affected tenant identifier.
    pub tenant_id: String,
    /// Affected session identifier.
    pub session_id: String,
    /// Event type.
    pub kind: ContainmentAuditEventKind,
    /// Incident severity, when applicable.
    pub severity: Option<IncidentSeverity>,
    /// Containment actions in effect, when applicable.
    pub actions: Vec<ContainmentAction>,
    /// Actor, detector, or operator identifier (never a secret or credential).
    pub actor_id: String,
    /// Non-secret SHA-256 digest of event details/reason (`sha256:<hex>`).
    pub detail_digest: String,
    /// Hash of the preceding [`ContainmentAuditRecord`] (`sha256:<hex>`).
    pub prev_record_hash: String,
    /// Verifiable SHA-256 hash of this record's canonical fields and `prev_record_hash`.
    pub record_hash: String,
}

/// Errors returned by [`ContainmentController`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContainmentError {
    /// Tenant or session identifier was empty or whitespace-only.
    #[error("invalid identifier for {field}: must be non-empty")]
    InvalidIdentifier {
        /// Name of the invalid field.
        field: &'static str,
    },

    /// Action was blocked because the `(tenant_id, session_id)` is currently contained.
    #[error(
        "session '{session_id}' for tenant '{tenant_id}' is contained (severity: {severity}); explicit authorized operator unlock is required"
    )]
    SessionContained {
        /// Contained tenant ID.
        tenant_id: String,
        /// Contained session ID.
        session_id: String,
        /// Active incident severity.
        severity: IncidentSeverity,
        /// Active containment actions.
        actions: Vec<ContainmentAction>,
    },

    /// Attempted to unlock or inspect a session that is not currently contained.
    #[error("session '{session_id}' for tenant '{tenant_id}' is not currently contained")]
    NotContained {
        /// Tenant ID.
        tenant_id: String,
        /// Session ID.
        session_id: String,
    },

    /// Unlock or reconciliation attempted without valid operator authorization.
    #[error("unauthorized containment operation by '{operator_id}': {reason}")]
    UnauthorizedOperator {
        /// Operator ID that attempted the operation.
        operator_id: String,
        /// Explanation of why authorization failed.
        reason: String,
    },

    /// Unlock blocked because uncertain in-flight operations have not been reconciled.
    #[error(
        "cannot unlock session '{session_id}' for tenant '{tenant_id}': {count} in-flight operation(s) require reconciliation"
    )]
    UnreconciledOperations {
        /// Tenant ID.
        tenant_id: String,
        /// Session ID.
        session_id: String,
        /// Number of unreconciled `UncertainReconcileRequired` operations.
        count: usize,
    },

    /// Referenced in-flight operation was not found for the session.
    #[error("in-flight operation '{operation_id}' not found for ({tenant_id}, {session_id})")]
    OperationNotFound {
        /// Tenant ID.
        tenant_id: String,
        /// Session ID.
        session_id: String,
        /// Operation ID.
        operation_id: String,
    },

    /// Audit log verification detected tampering, missing records, or hash mismatch.
    #[error("containment audit chain verification failed at seq {seq}: {reason}")]
    AuditChainTampered {
        /// Sequence number where verification failed.
        seq: u64,
        /// Reason for failure.
        reason: String,
    },
}

/// Manages automated incident containment across `(tenant_id, session_id)` scopes.
#[derive(Debug, Clone)]
pub struct ContainmentController {
    authorized_operators: BTreeSet<String>,
    contained_sessions: BTreeMap<SessionKey, ContainmentState>,
    in_flight: BTreeMap<SessionKey, BTreeMap<String, InFlightOperation>>,
    audit_log: Vec<ContainmentAuditRecord>,
    next_seq: u64,
}

impl Default for ContainmentController {
    fn default() -> Self {
        Self::new(Vec::<String>::new())
    }
}

impl ContainmentController {
    /// Creates a new [`ContainmentController`] with an explicit set of authorized operator IDs.
    #[must_use]
    pub fn new<I, S>(authorized_operators: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let ops = authorized_operators
            .into_iter()
            .map(Into::into)
            .filter(|id| !id.trim().is_empty())
            .collect();
        Self {
            authorized_operators: ops,
            contained_sessions: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            audit_log: Vec::new(),
            next_seq: 1,
        }
    }

    /// Registers an authorized operator ID permitted to unlock contained sessions or reconcile ops.
    ///
    /// # Errors
    /// Returns [`ContainmentError::InvalidIdentifier`] if `operator_id` is empty or whitespace.
    pub fn add_authorized_operator(
        &mut self,
        operator_id: impl Into<String>,
    ) -> Result<(), ContainmentError> {
        let id = operator_id.into();
        validate_non_empty("operator_id", &id)?;
        self.authorized_operators.insert(id);
        Ok(())
    }

    /// Registers an in-flight operation for `(tenant_id, session_id)` if not contained.
    ///
    /// # Errors
    /// Returns [`ContainmentError::SessionContained`] if the session is already contained,
    /// or [`ContainmentError::InvalidIdentifier`] if any identifier is empty.
    pub fn register_in_flight(
        &mut self,
        tenant_id: &str,
        session_id: &str,
        operation_id: &str,
        operation_digest: &str,
        now_unix: u64,
    ) -> Result<(), ContainmentError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("session_id", session_id)?;
        validate_non_empty("operation_id", operation_id)?;
        validate_non_empty("operation_digest", operation_digest)?;

        self.check_action_allowed(tenant_id, session_id, operation_digest, now_unix)?;

        let key = SessionKey::new(tenant_id, session_id);
        let op = InFlightOperation {
            operation_id: operation_id.to_string(),
            operation_digest: operation_digest.to_string(),
            started_at_unix: now_unix,
            outcome: None,
            reconciled: false,
        };
        self.in_flight
            .entry(key)
            .or_default()
            .insert(operation_id.to_string(), op);
        Ok(())
    }

    /// Resolves an in-flight operation's observed outcome (`Committed`, `Aborted`, or
    /// `UncertainReconcileRequired`) and emits a non-secret audit record.
    ///
    /// # Errors
    /// Returns [`ContainmentError::OperationNotFound`] if the operation is not tracked.
    pub fn resolve_in_flight(
        &mut self,
        tenant_id: &str,
        session_id: &str,
        operation_id: &str,
        outcome: InFlightOutcome,
        actor_id: &str,
        now_unix: u64,
    ) -> Result<InFlightOperation, ContainmentError> {
        validate_non_empty("actor_id", actor_id)?;
        let key = SessionKey::new(tenant_id, session_id);
        let updated = {
            let ops = self.in_flight.get_mut(&key).ok_or_else(|| {
                ContainmentError::OperationNotFound {
                    tenant_id: tenant_id.to_string(),
                    session_id: session_id.to_string(),
                    operation_id: operation_id.to_string(),
                }
            })?;
            let op =
                ops.get_mut(operation_id)
                    .ok_or_else(|| ContainmentError::OperationNotFound {
                        tenant_id: tenant_id.to_string(),
                        session_id: session_id.to_string(),
                        operation_id: operation_id.to_string(),
                    })?;
            op.outcome = Some(outcome);
            if outcome != InFlightOutcome::UncertainReconcileRequired {
                op.reconciled = true;
            }
            op.clone()
        };

        let detail = format!("op={operation_id};outcome={outcome}");
        self.append_audit(
            now_unix,
            tenant_id,
            session_id,
            ContainmentAuditEventKind::InFlightResolved,
            None,
            Vec::new(),
            actor_id,
            &sha256_prefixed(detail.as_bytes()),
        );

        Ok(updated)
    }

    /// Contains a compromised `(tenant_id, session_id)`.
    ///
    /// Blocks new actions for that session while leaving unrelated tenants and sessions
    /// available. Any still-running in-flight operations for the contained session are
    /// marked [`InFlightOutcome::UncertainReconcileRequired`] rather than falsely claiming
    /// cancellation.
    ///
    /// # Errors
    /// Returns [`ContainmentError::InvalidIdentifier`] if required identifiers are empty.
    pub fn contain_session(
        &mut self,
        request: &ContainRequest,
    ) -> Result<ContainmentState, ContainmentError> {
        validate_non_empty("tenant_id", &request.tenant_id)?;
        validate_non_empty("session_id", &request.session_id)?;
        validate_non_empty("initiated_by", &request.initiated_by)?;
        validate_non_empty("reason", &request.reason)?;

        let mut action_set: BTreeSet<ContainmentAction> = match &request.custom_actions {
            Some(list) if !list.is_empty() => list.iter().copied().collect(),
            _ => request.severity.default_actions().into_iter().collect(),
        };
        // Containment always blocks new actions and preserves evidence.
        action_set.insert(ContainmentAction::BlockNewActions);
        action_set.insert(ContainmentAction::PreserveEvidence);
        let actions: Vec<ContainmentAction> = action_set.into_iter().collect();

        let key = SessionKey::new(&request.tenant_id, &request.session_id);
        let reason_digest = sha256_prefixed(request.reason.as_bytes());
        let state = ContainmentState {
            session: key.clone(),
            severity: request.severity,
            actions: actions.clone(),
            reason_digest: reason_digest.clone(),
            initiated_by: request.initiated_by.clone(),
            contained_at_unix: request.now_unix,
        };

        self.contained_sessions.insert(key.clone(), state.clone());
        self.append_audit(
            request.now_unix,
            &request.tenant_id,
            &request.session_id,
            ContainmentAuditEventKind::Contained,
            Some(request.severity),
            actions,
            &request.initiated_by,
            &reason_digest,
        );

        // Transition unresolved in-flight operations to UncertainReconcileRequired
        // without claiming cancellation.
        let mut uncertain_ops = Vec::new();
        if let Some(ops) = self.in_flight.get_mut(&key) {
            for op in ops.values_mut() {
                if op.outcome.is_none() {
                    op.outcome = Some(InFlightOutcome::UncertainReconcileRequired);
                    op.reconciled = false;
                    uncertain_ops.push(op.operation_id.clone());
                }
            }
        }

        for op_id in uncertain_ops {
            let detail = format!("op={op_id};outcome=uncertain_reconcile_required");
            self.append_audit(
                request.now_unix,
                &request.tenant_id,
                &request.session_id,
                ContainmentAuditEventKind::InFlightMarkedUncertain,
                Some(request.severity),
                Vec::new(),
                &request.initiated_by,
                &sha256_prefixed(detail.as_bytes()),
            );
        }

        Ok(state)
    }

    /// Checks whether a new action is permitted for `(tenant_id, session_id)`.
    ///
    /// Unrelated tenants and non-contained sessions remain available (`Ok(())`).
    /// If the session is contained, emits a non-secret `ActionBlocked` audit record and
    /// returns [`ContainmentError::SessionContained`].
    ///
    /// # Errors
    /// Returns [`ContainmentError::SessionContained`] if `(tenant_id, session_id)` is contained.
    pub fn check_action_allowed(
        &mut self,
        tenant_id: &str,
        session_id: &str,
        action_digest: &str,
        now_unix: u64,
    ) -> Result<(), ContainmentError> {
        validate_non_empty("tenant_id", tenant_id)?;
        validate_non_empty("session_id", session_id)?;

        let key = SessionKey::new(tenant_id, session_id);
        if let Some(state) = self.contained_sessions.get(&key).cloned() {
            self.append_audit(
                now_unix,
                tenant_id,
                session_id,
                ContainmentAuditEventKind::ActionBlocked,
                Some(state.severity),
                state.actions.clone(),
                "containment_gate",
                &sha256_prefixed(action_digest.as_bytes()),
            );
            return Err(ContainmentError::SessionContained {
                tenant_id: tenant_id.to_string(),
                session_id: session_id.to_string(),
                severity: state.severity,
                actions: state.actions,
            });
        }
        Ok(())
    }

    /// Reconciles an `UncertainReconcileRequired` in-flight operation after operator verification.
    ///
    /// # Errors
    /// Returns [`ContainmentError::UnauthorizedOperator`] if `operator_id` is not authorized,
    /// or [`ContainmentError::OperationNotFound`] if the operation does not exist.
    pub fn reconcile_in_flight(
        &mut self,
        tenant_id: &str,
        session_id: &str,
        operation_id: &str,
        reconciled_outcome: InFlightOutcome,
        operator_id: &str,
        now_unix: u64,
    ) -> Result<InFlightOperation, ContainmentError> {
        if !self.is_authorized_operator(operator_id) {
            return Err(ContainmentError::UnauthorizedOperator {
                operator_id: operator_id.to_string(),
                reason: "operator is not in the authorized containment operator set".to_string(),
            });
        }

        let key = SessionKey::new(tenant_id, session_id);
        let updated = {
            let ops = self.in_flight.get_mut(&key).ok_or_else(|| {
                ContainmentError::OperationNotFound {
                    tenant_id: tenant_id.to_string(),
                    session_id: session_id.to_string(),
                    operation_id: operation_id.to_string(),
                }
            })?;
            let op =
                ops.get_mut(operation_id)
                    .ok_or_else(|| ContainmentError::OperationNotFound {
                        tenant_id: tenant_id.to_string(),
                        session_id: session_id.to_string(),
                        operation_id: operation_id.to_string(),
                    })?;
            op.outcome = Some(reconciled_outcome);
            op.reconciled = true;
            op.clone()
        };

        let detail = format!("op={operation_id};reconciled_outcome={reconciled_outcome}");
        self.append_audit(
            now_unix,
            tenant_id,
            session_id,
            ContainmentAuditEventKind::InFlightReconciled,
            None,
            Vec::new(),
            operator_id,
            &sha256_prefixed(detail.as_bytes()),
        );

        Ok(updated)
    }

    /// Unlocks a contained `(tenant_id, session_id)` only after explicit authorized operator approval.
    ///
    /// # Errors
    /// Returns [`ContainmentError::NotContained`] if the session is not contained,
    /// [`ContainmentError::UnauthorizedOperator`] if the operator or approval metadata is invalid,
    /// or [`ContainmentError::UnreconciledOperations`] if uncertain in-flight operations remain
    /// unreconciled and `acknowledge_unreconciled` is `false`.
    pub fn unlock_session(
        &mut self,
        request: &UnlockRequest,
    ) -> Result<ContainmentState, ContainmentError> {
        validate_non_empty("tenant_id", &request.tenant_id)?;
        validate_non_empty("session_id", &request.session_id)?;

        let key = SessionKey::new(&request.tenant_id, &request.session_id);
        let Some(state) = self.contained_sessions.get(&key).cloned() else {
            return Err(ContainmentError::NotContained {
                tenant_id: request.tenant_id.clone(),
                session_id: request.session_id.clone(),
            });
        };

        if !self.is_authorized_operator(&request.operator_id) {
            let reason = "operator is not authorized to unlock contained sessions";
            self.append_audit(
                request.now_unix,
                &request.tenant_id,
                &request.session_id,
                ContainmentAuditEventKind::UnlockRejected,
                Some(state.severity),
                state.actions.clone(),
                &request.operator_id,
                &sha256_prefixed(reason.as_bytes()),
            );
            return Err(ContainmentError::UnauthorizedOperator {
                operator_id: request.operator_id.clone(),
                reason: reason.to_string(),
            });
        }

        if request.approval_id.trim().is_empty() || request.reason.trim().is_empty() {
            let reason = "explicit approval_id and non-empty reason are required to unlock";
            self.append_audit(
                request.now_unix,
                &request.tenant_id,
                &request.session_id,
                ContainmentAuditEventKind::UnlockRejected,
                Some(state.severity),
                state.actions.clone(),
                &request.operator_id,
                &sha256_prefixed(reason.as_bytes()),
            );
            return Err(ContainmentError::UnauthorizedOperator {
                operator_id: request.operator_id.clone(),
                reason: reason.to_string(),
            });
        }

        let unreconciled = self.unreconciled_count(&key);
        if unreconciled > 0 && !request.acknowledge_unreconciled {
            let detail = format!("unreconciled_ops={unreconciled}");
            self.append_audit(
                request.now_unix,
                &request.tenant_id,
                &request.session_id,
                ContainmentAuditEventKind::UnlockRejected,
                Some(state.severity),
                state.actions.clone(),
                &request.operator_id,
                &sha256_prefixed(detail.as_bytes()),
            );
            return Err(ContainmentError::UnreconciledOperations {
                tenant_id: request.tenant_id.clone(),
                session_id: request.session_id.clone(),
                count: unreconciled,
            });
        }

        let removed = self.contained_sessions.remove(&key).unwrap_or(state);
        let detail = format!(
            "approval_id={};reason={};unreconciled={unreconciled}",
            request.approval_id, request.reason
        );
        self.append_audit(
            request.now_unix,
            &request.tenant_id,
            &request.session_id,
            ContainmentAuditEventKind::Unlocked,
            Some(removed.severity),
            removed.actions.clone(),
            &request.operator_id,
            &sha256_prefixed(detail.as_bytes()),
        );

        Ok(removed)
    }

    /// Returns the current containment state for `(tenant_id, session_id)`, if contained.
    #[must_use]
    pub fn containment_state(
        &self,
        tenant_id: &str,
        session_id: &str,
    ) -> Option<&ContainmentState> {
        let key = SessionKey::new(tenant_id, session_id);
        self.contained_sessions.get(&key)
    }

    /// Lists all tracked in-flight operations for `(tenant_id, session_id)`.
    #[must_use]
    pub fn in_flight_operations(
        &self,
        tenant_id: &str,
        session_id: &str,
    ) -> Vec<InFlightOperation> {
        let key = SessionKey::new(tenant_id, session_id);
        self.in_flight
            .get(&key)
            .map(|ops| ops.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Returns all emitted non-secret containment audit records in sequence order.
    #[must_use]
    pub fn audit_records(&self) -> &[ContainmentAuditRecord] {
        &self.audit_log
    }

    /// Verifies the integrity of the controller's entire hash-chained audit log.
    ///
    /// # Errors
    /// Returns [`ContainmentError::AuditChainTampered`] if any record hash or chain link is invalid.
    pub fn verify_audit_log(&self) -> Result<(), ContainmentError> {
        verify_audit_chain(&self.audit_log)
    }

    fn is_authorized_operator(&self, operator_id: &str) -> bool {
        !operator_id.trim().is_empty() && self.authorized_operators.contains(operator_id)
    }

    fn unreconciled_count(&self, key: &SessionKey) -> usize {
        self.in_flight
            .get(key)
            .map(|ops| {
                ops.values()
                    .filter(|op| {
                        op.outcome == Some(InFlightOutcome::UncertainReconcileRequired)
                            && !op.reconciled
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    #[allow(clippy::too_many_arguments)]
    fn append_audit(
        &mut self,
        timestamp_unix: u64,
        tenant_id: &str,
        session_id: &str,
        kind: ContainmentAuditEventKind,
        severity: Option<IncidentSeverity>,
        actions: Vec<ContainmentAction>,
        actor_id: &str,
        detail_digest: &str,
    ) {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);

        let prev_record_hash = self
            .audit_log
            .last()
            .map_or_else(|| GENESIS_HASH.to_string(), |r| r.record_hash.clone());
        let event_id = format!("cnt_evt_{seq:06}");

        let record_hash = compute_record_hash(
            seq,
            &event_id,
            timestamp_unix,
            tenant_id,
            session_id,
            kind,
            severity,
            &actions,
            actor_id,
            detail_digest,
            &prev_record_hash,
        );

        self.audit_log.push(ContainmentAuditRecord {
            seq,
            event_id,
            timestamp_unix,
            tenant_id: tenant_id.to_string(),
            session_id: session_id.to_string(),
            kind,
            severity,
            actions,
            actor_id: actor_id.to_string(),
            detail_digest: detail_digest.to_string(),
            prev_record_hash,
            record_hash,
        });
    }
}

/// Verifies a slice of [`ContainmentAuditRecord`]s for sequence continuity and hash-chain integrity.
///
/// # Errors
/// Returns [`ContainmentError::AuditChainTampered`] if any record is out of order, broken, or altered.
pub fn verify_audit_chain(records: &[ContainmentAuditRecord]) -> Result<(), ContainmentError> {
    let mut expected_prev = GENESIS_HASH;
    for (idx, record) in records.iter().enumerate() {
        let expected_seq = u64::try_from(idx + 1).unwrap_or(u64::MAX);
        if record.seq != expected_seq {
            return Err(ContainmentError::AuditChainTampered {
                seq: record.seq,
                reason: format!("expected seq {expected_seq}, found {}", record.seq),
            });
        }
        if record.prev_record_hash != expected_prev {
            return Err(ContainmentError::AuditChainTampered {
                seq: record.seq,
                reason: "previous record hash mismatch".to_string(),
            });
        }
        let recomputed = compute_record_hash(
            record.seq,
            &record.event_id,
            record.timestamp_unix,
            &record.tenant_id,
            &record.session_id,
            record.kind,
            record.severity,
            &record.actions,
            &record.actor_id,
            &record.detail_digest,
            &record.prev_record_hash,
        );
        if record.record_hash != recomputed {
            return Err(ContainmentError::AuditChainTampered {
                seq: record.seq,
                reason: "record hash mismatch".to_string(),
            });
        }
        expected_prev = &record.record_hash;
    }
    Ok(())
}

fn validate_non_empty(field: &'static str, value: &str) -> Result<(), ContainmentError> {
    if value.trim().is_empty() {
        return Err(ContainmentError::InvalidIdentifier { field });
    }
    Ok(())
}

fn sha256_prefixed(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut out = String::with_capacity("sha256:".len() + 64);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn compute_record_hash(
    seq: u64,
    event_id: &str,
    timestamp_unix: u64,
    tenant_id: &str,
    session_id: &str,
    kind: ContainmentAuditEventKind,
    severity: Option<IncidentSeverity>,
    actions: &[ContainmentAction],
    actor_id: &str,
    detail_digest: &str,
    prev_record_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_le_bytes());
    hash_len_prefixed(&mut hasher, event_id.as_bytes());
    hasher.update(timestamp_unix.to_le_bytes());
    hash_len_prefixed(&mut hasher, tenant_id.as_bytes());
    hash_len_prefixed(&mut hasher, session_id.as_bytes());
    hash_len_prefixed(&mut hasher, kind.as_str().as_bytes());
    match severity {
        Some(sev) => {
            hasher.update([1u8]);
            hash_len_prefixed(&mut hasher, sev.as_str().as_bytes());
        }
        None => hasher.update([0u8]),
    }
    hasher.update(
        u64::try_from(actions.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    for action in actions {
        hash_len_prefixed(&mut hasher, action.as_str().as_bytes());
    }
    hash_len_prefixed(&mut hasher, actor_id.as_bytes());
    hash_len_prefixed(&mut hasher, detail_digest.as_bytes());
    hash_len_prefixed(&mut hasher, prev_record_hash.as_bytes());

    let digest = hasher.finalize();
    let mut out = String::with_capacity("sha256:".len() + 64);
    out.push_str("sha256:");
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hash_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
    hasher.update(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_maps_to_expected_default_actions() {
        assert_eq!(
            IncidentSeverity::Low.default_actions(),
            vec![
                ContainmentAction::BlockNewActions,
                ContainmentAction::PreserveEvidence,
            ]
        );
        assert_eq!(
            IncidentSeverity::Critical.default_actions(),
            vec![
                ContainmentAction::BlockNewActions,
                ContainmentAction::SuspendSession,
                ContainmentAction::RevokeBrokerAccess,
                ContainmentAction::RestrictNetwork,
                ContainmentAction::PreserveEvidence,
            ]
        );
    }

    #[test]
    fn containment_blocks_compromised_session_but_keeps_unrelated_tenants_available() {
        let mut ctrl = ContainmentController::new(["sec-ops@example.com"]);

        ctrl.contain_session(&ContainRequest {
            tenant_id: "tenant-alpha".into(),
            session_id: "sess-compromised".into(),
            severity: IncidentSeverity::High,
            custom_actions: None,
            initiated_by: "anomaly-detector".into(),
            reason: "mass delete attempt detected".into(),
            now_unix: 1_000,
        })
        .unwrap();

        // Compromised (tenant-alpha, sess-compromised) is blocked.
        let blocked =
            ctrl.check_action_allowed("tenant-alpha", "sess-compromised", "sha256:op1", 1_001);
        assert!(matches!(
            blocked,
            Err(ContainmentError::SessionContained {
                ref tenant_id,
                ref session_id,
                severity: IncidentSeverity::High,
                ..
            }) if tenant_id == "tenant-alpha" && session_id == "sess-compromised"
        ));

        // Unrelated tenant remains completely available.
        assert!(ctrl
            .check_action_allowed("tenant-beta", "sess-compromised", "sha256:op2", 1_001)
            .is_ok());

        // Other non-compromised sessions in the same tenant remain available.
        assert!(ctrl
            .check_action_allowed("tenant-alpha", "sess-healthy", "sha256:op3", 1_001)
            .is_ok());
    }

    #[test]
    fn in_flight_operations_become_uncertain_without_claiming_cancellation() {
        let mut ctrl = ContainmentController::new(["sec-ops@example.com"]);

        ctrl.register_in_flight("tenant-a", "sess-1", "op-1", "sha256:111", 100)
            .unwrap();
        ctrl.register_in_flight("tenant-a", "sess-1", "op-2", "sha256:222", 101)
            .unwrap();

        // op-1 finishes before containment.
        let op1 = ctrl
            .resolve_in_flight(
                "tenant-a",
                "sess-1",
                "op-1",
                InFlightOutcome::Committed,
                "proxy",
                102,
            )
            .unwrap();
        assert_eq!(op1.outcome, Some(InFlightOutcome::Committed));
        assert!(op1.reconciled);

        // Containment triggers while op-2 is still in flight.
        ctrl.contain_session(&ContainRequest {
            tenant_id: "tenant-a".into(),
            session_id: "sess-1".into(),
            severity: IncidentSeverity::Critical,
            custom_actions: None,
            initiated_by: "guard".into(),
            reason: "prompt injection".into(),
            now_unix: 103,
        })
        .unwrap();

        let ops = ctrl.in_flight_operations("tenant-a", "sess-1");
        assert_eq!(ops.len(), 2);
        let op2 = ops.iter().find(|o| o.operation_id == "op-2").unwrap();
        // Must NOT claim Aborted/cancelled; must be UncertainReconcileRequired.
        assert_eq!(
            op2.outcome,
            Some(InFlightOutcome::UncertainReconcileRequired)
        );
        assert!(!op2.reconciled);

        // New in-flight registration for the contained session is blocked.
        let err = ctrl.register_in_flight("tenant-a", "sess-1", "op-3", "sha256:333", 104);
        assert!(matches!(
            err,
            Err(ContainmentError::SessionContained { .. })
        ));
    }

    #[test]
    fn unlock_requires_explicit_authorized_operator_and_reconciliation() {
        let mut ctrl = ContainmentController::new(["alice@sec"]);

        ctrl.register_in_flight("t1", "s1", "op-uncertain", "sha256:aaa", 500)
            .unwrap();
        ctrl.contain_session(&ContainRequest {
            tenant_id: "t1".into(),
            session_id: "s1".into(),
            severity: IncidentSeverity::Medium,
            custom_actions: None,
            initiated_by: "detector".into(),
            reason: "unexpected schema drop".into(),
            now_unix: 501,
        })
        .unwrap();

        // Unauthorized operator is rejected.
        let err = ctrl.unlock_session(&UnlockRequest {
            tenant_id: "t1".into(),
            session_id: "s1".into(),
            operator_id: "mallory@evil".into(),
            approval_id: "apr_1".into(),
            reason: "please unlock".into(),
            acknowledge_unreconciled: true,
            now_unix: 502,
        });
        assert!(matches!(
            err,
            Err(ContainmentError::UnauthorizedOperator { .. })
        ));

        // Authorized operator with missing approval_id is rejected.
        let err = ctrl.unlock_session(&UnlockRequest {
            tenant_id: "t1".into(),
            session_id: "s1".into(),
            operator_id: "alice@sec".into(),
            approval_id: "   ".into(),
            reason: "verified".into(),
            acknowledge_unreconciled: true,
            now_unix: 503,
        });
        assert!(matches!(
            err,
            Err(ContainmentError::UnauthorizedOperator { .. })
        ));

        // Authorized operator cannot unlock while uncertain ops are unreconciled without acknowledgement.
        let err = ctrl.unlock_session(&UnlockRequest {
            tenant_id: "t1".into(),
            session_id: "s1".into(),
            operator_id: "alice@sec".into(),
            approval_id: "apr_valid".into(),
            reason: "checked".into(),
            acknowledge_unreconciled: false,
            now_unix: 504,
        });
        assert!(matches!(
            err,
            Err(ContainmentError::UnreconciledOperations { count: 1, .. })
        ));

        // Reconcile the uncertain operation as Aborted.
        let reconciled = ctrl
            .reconcile_in_flight(
                "t1",
                "s1",
                "op-uncertain",
                InFlightOutcome::Aborted,
                "alice@sec",
                505,
            )
            .unwrap();
        assert_eq!(reconciled.outcome, Some(InFlightOutcome::Aborted));
        assert!(reconciled.reconciled);

        // Now unlock succeeds.
        let unlocked = ctrl
            .unlock_session(&UnlockRequest {
                tenant_id: "t1".into(),
                session_id: "s1".into(),
                operator_id: "alice@sec".into(),
                approval_id: "apr_valid".into(),
                reason: "incident resolved".into(),
                acknowledge_unreconciled: false,
                now_unix: 506,
            })
            .unwrap();
        assert_eq!(unlocked.severity, IncidentSeverity::Medium);
        assert!(ctrl.containment_state("t1", "s1").is_none());
        assert!(ctrl
            .check_action_allowed("t1", "s1", "sha256:new", 507)
            .is_ok());
    }

    #[test]
    fn audit_records_are_non_secret_and_hash_chain_verifiable() {
        let mut ctrl = ContainmentController::new(["alice@sec"]);
        let secret_payload = "SUPER_SECRET_ROW_VALUE_AND_API_KEY_12345";

        ctrl.contain_session(&ContainRequest {
            tenant_id: "tenant-x".into(),
            session_id: "sess-9".into(),
            severity: IncidentSeverity::High,
            custom_actions: None,
            initiated_by: "detector".into(),
            reason: secret_payload.into(),
            now_unix: 2_000,
        })
        .unwrap();
        let _ = ctrl.check_action_allowed("tenant-x", "sess-9", secret_payload, 2_001);
        ctrl.unlock_session(&UnlockRequest {
            tenant_id: "tenant-x".into(),
            session_id: "sess-9".into(),
            operator_id: "alice@sec".into(),
            approval_id: "apr_99".into(),
            reason: secret_payload.into(),
            acknowledge_unreconciled: true,
            now_unix: 2_002,
        })
        .unwrap();

        // Whole chain verifies cleanly.
        assert!(ctrl.verify_audit_log().is_ok());
        assert_eq!(ctrl.audit_records().len(), 3);

        // No raw secret text appears anywhere in serialized audit records.
        let serialized = serde_json::to_string(ctrl.audit_records()).unwrap();
        assert!(!serialized.contains(secret_payload));
        assert!(ctrl
            .audit_records()
            .iter()
            .all(|r| r.detail_digest.starts_with("sha256:")));

        // Tampering with any field breaks verification.
        let mut tampered = ctrl.audit_records().to_vec();
        tampered[1].tenant_id = "tenant-evil".into();
        let err = verify_audit_chain(&tampered);
        assert!(matches!(
            err,
            Err(ContainmentError::AuditChainTampered { seq: 2, .. })
        ));

        // Deleting an intermediate record breaks sequence/prev_hash linkage.
        let mut truncated = ctrl.audit_records().to_vec();
        truncated.remove(0);
        let err = verify_audit_chain(&truncated);
        assert!(matches!(
            err,
            Err(ContainmentError::AuditChainTampered { seq: 2, .. })
        ));
    }

    #[test]
    fn custom_actions_always_enforce_block_and_preserve_evidence() {
        let mut ctrl = ContainmentController::default();
        let state = ctrl
            .contain_session(&ContainRequest {
                tenant_id: "t-custom".into(),
                session_id: "s-custom".into(),
                severity: IncidentSeverity::Low,
                custom_actions: Some(vec![ContainmentAction::RestrictNetwork]),
                initiated_by: "policy-engine".into(),
                reason: "exfil pattern".into(),
                now_unix: 3_000,
            })
            .unwrap();

        assert!(state.actions.contains(&ContainmentAction::RestrictNetwork));
        assert!(state.actions.contains(&ContainmentAction::BlockNewActions));
        assert!(state.actions.contains(&ContainmentAction::PreserveEvidence));
    }

    #[test]
    fn rejects_empty_identifiers_and_uncontained_unlock() {
        let mut ctrl = ContainmentController::new(["alice@sec"]);

        let empty_tenant = ctrl.contain_session(&ContainRequest {
            tenant_id: "  ".into(),
            session_id: "s1".into(),
            severity: IncidentSeverity::Low,
            custom_actions: None,
            initiated_by: "detector".into(),
            reason: "anomaly".into(),
            now_unix: 4_000,
        });
        assert!(matches!(
            empty_tenant,
            Err(ContainmentError::InvalidIdentifier { field: "tenant_id" })
        ));

        let not_contained = ctrl.unlock_session(&UnlockRequest {
            tenant_id: "t1".into(),
            session_id: "s1".into(),
            operator_id: "alice@sec".into(),
            approval_id: "apr_1".into(),
            reason: "check".into(),
            acknowledge_unreconciled: false,
            now_unix: 4_001,
        });
        assert!(matches!(
            not_contained,
            Err(ContainmentError::NotContained { .. })
        ));
    }
}
