//! Workload identity, bounded sessions, and fail-closed verification (WP01).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Default clock-skew tolerance in seconds for session time-window checks.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 30;

/// Target deployment environment for a workload or session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    /// Non-production staging environment.
    Staging,
    /// Live production environment.
    Production,
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Staging => f.write_str("staging"),
            Self::Production => f.write_str("production"),
        }
    }
}

/// Registered workload identity bound to a tenant, environment, owner, and purpose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadIdentity {
    /// Unique workload/agent identifier within the tenant.
    pub agent_id: String,
    /// Tenant / organization identifier.
    pub tenant_id: String,
    /// Deployment environment this workload is permitted to operate in.
    pub environment: Environment,
    /// Human or team owner responsible for the workload.
    pub owner: String,
    /// Approved task purpose for audit and policy binding.
    pub approved_purpose: String,
    /// External identity provider or workload identity standard (e.g. `spiffe`, `oidc`).
    pub identity_provider: Option<String>,
    /// Optional mapping to an existing agent integration (e.g. `claude-code`, `cursor`).
    pub integration: Option<String>,
    /// Whether this workload is currently active.
    pub active: bool,
}

impl WorkloadIdentity {
    /// Validates that required identity fields are present and non-empty.
    pub fn validate(&self) -> Result<(), IdentityError> {
        if self.agent_id.trim().is_empty() {
            return Err(IdentityError::InvalidWorkload(
                "agent_id must not be empty".to_string(),
            ));
        }
        if self.tenant_id.trim().is_empty() {
            return Err(IdentityError::InvalidWorkload(
                "tenant_id must not be empty".to_string(),
            ));
        }
        if self.owner.trim().is_empty() {
            return Err(IdentityError::InvalidWorkload(
                "owner must not be empty".to_string(),
            ));
        }
        if self.approved_purpose.trim().is_empty() {
            return Err(IdentityError::InvalidWorkload(
                "approved_purpose must not be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// Short-lived, least-privilege session bound to a registered [`WorkloadIdentity`].
///
/// The `Debug` implementation intentionally redacts `session_token` so secrets
/// are never written to logs or error messages.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedSession {
    /// Unique session identifier.
    pub session_id: String,
    /// Workload/agent identifier.
    pub agent_id: String,
    /// Tenant / organization identifier.
    pub tenant_id: String,
    /// Environment this session is strictly bound to.
    pub environment: Environment,
    /// Intended service/gateway audience (e.g. `dais-proxy`, `dais-mcp`).
    pub audience: String,
    /// Canonical resource identifiers or patterns this session may access.
    /// Empty set denies all resources (fail-closed).
    pub allowed_resources: BTreeSet<String>,
    /// Canonical operations this session may perform.
    /// Empty set denies all actions (fail-closed).
    pub allowed_actions: BTreeSet<String>,
    /// Unix timestamp (seconds) when the session was issued.
    pub issued_at_unix_secs: u64,
    /// Unix timestamp (seconds) when the session expires.
    pub expires_at_unix_secs: u64,
    /// Optional authorizing principal that delegated this session.
    pub delegated_by: Option<String>,
    /// Approved task purpose carried from the workload or narrowed for this session.
    pub approved_purpose: String,
    /// Server-side session token used to verify authenticity of presented credentials.
    session_token: String,
    /// Whether this session has been explicitly revoked.
    pub revoked: bool,
    /// Optional revocation reason (must not contain secrets).
    pub revocation_reason: Option<String>,
}

impl fmt::Debug for BoundedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedSession")
            .field("session_id", &self.session_id)
            .field("agent_id", &self.agent_id)
            .field("tenant_id", &self.tenant_id)
            .field("environment", &self.environment)
            .field("audience", &self.audience)
            .field("allowed_resources", &self.allowed_resources)
            .field("allowed_actions", &self.allowed_actions)
            .field("issued_at_unix_secs", &self.issued_at_unix_secs)
            .field("expires_at_unix_secs", &self.expires_at_unix_secs)
            .field("delegated_by", &self.delegated_by)
            .field("approved_purpose", &self.approved_purpose)
            .field("session_token", &"[REDACTED]")
            .field("revoked", &self.revoked)
            .field("revocation_reason", &self.revocation_reason)
            .finish()
    }
}

impl BoundedSession {
    /// Returns a redacted view of the session token for safe diagnostics.
    #[must_use]
    pub fn redacted_token(&self) -> &'static str {
        "[REDACTED]"
    }
}

/// Parameters for issuing a new [`BoundedSession`] for a registered workload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionIssueRequest {
    /// Unique session identifier.
    pub session_id: String,
    /// Registered agent/workload ID.
    pub agent_id: String,
    /// Registered tenant ID.
    pub tenant_id: String,
    /// Target audience for this session.
    pub audience: String,
    /// Allowed canonical resources.
    pub allowed_resources: BTreeSet<String>,
    /// Allowed canonical actions.
    pub allowed_actions: BTreeSet<String>,
    /// Issue timestamp in Unix seconds.
    pub issued_at_unix_secs: u64,
    /// Expiry timestamp in Unix seconds (must be strictly greater than `issued_at_unix_secs`).
    pub expires_at_unix_secs: u64,
    /// Optional delegating principal.
    pub delegated_by: Option<String>,
    /// Optional narrowed purpose; defaults to the workload's approved purpose if `None`.
    pub approved_purpose: Option<String>,
    /// Caller-supplied or generated opaque session token (never logged).
    pub session_token: String,
}

/// Credentials presented by a caller for server-side verification.
///
/// `Debug` redacts `session_token`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentedSession {
    /// Session identifier claimed by the caller.
    pub session_id: String,
    /// Bearer/session token presented by the caller.
    pub session_token: String,
    /// Optional tenant ID claimed by the caller (must match server-side record if present).
    pub claimed_tenant_id: Option<String>,
    /// Optional agent ID claimed by the caller (must match server-side record if present).
    pub claimed_agent_id: Option<String>,
    /// Optional environment claimed by the caller (must match server-side record if present).
    pub claimed_environment: Option<Environment>,
}

impl fmt::Debug for PresentedSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PresentedSession")
            .field("session_id", &self.session_id)
            .field("session_token", &"[REDACTED]")
            .field("claimed_tenant_id", &self.claimed_tenant_id)
            .field("claimed_agent_id", &self.claimed_agent_id)
            .field("claimed_environment", &self.claimed_environment)
            .finish()
    }
}

/// Server-side authorization context for verifying an incoming request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationRequest {
    /// Credentials presented by the agent/client.
    pub presented: PresentedSession,
    /// Server-enforced target tenant ID.
    pub target_tenant_id: String,
    /// Server-enforced target environment.
    pub target_environment: Environment,
    /// Server-enforced target audience.
    pub target_audience: String,
    /// Canonical resource identifier being accessed.
    pub target_resource: String,
    /// Canonical action being requested.
    pub target_action: String,
    /// Current server time in Unix seconds.
    pub now_unix_secs: u64,
}

/// Trusted identity context produced only after fail-closed server-side verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedIdentity {
    /// Verified session identifier.
    pub session_id: String,
    /// Verified workload/agent identifier from server state.
    pub agent_id: String,
    /// Verified tenant identifier from server state.
    pub tenant_id: String,
    /// Verified environment from server state.
    pub environment: Environment,
    /// Verified audience.
    pub audience: String,
    /// Optional delegating principal.
    pub delegated_by: Option<String>,
    /// Approved purpose bound to the session.
    pub approved_purpose: String,
}

/// Audit event kind recorded by [`SessionRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityAuditKind {
    /// Workload registered.
    WorkloadRegistered,
    /// Bounded session issued.
    SessionIssued,
    /// Session revoked.
    SessionRevoked,
    /// Workload deactivated/revoked.
    WorkloadRevoked,
    /// Verification succeeded.
    VerificationAllowed,
    /// Verification denied.
    VerificationDenied,
}

/// Non-secret audit record for identity lifecycle and verification events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityAuditEvent {
    /// Event timestamp in Unix seconds.
    pub timestamp_unix_secs: u64,
    /// Event classification.
    pub kind: IdentityAuditKind,
    /// Tenant identifier, if known.
    pub tenant_id: Option<String>,
    /// Agent identifier, if known.
    pub agent_id: Option<String>,
    /// Session identifier, if known.
    pub session_id: Option<String>,
    /// Environment, if known.
    pub environment: Option<Environment>,
    /// Short, secret-free outcome reason.
    pub detail: String,
}

/// Errors returned by workload registration, session issuance, and verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentityError {
    /// Workload metadata failed validation.
    #[error("invalid workload identity: {0}")]
    InvalidWorkload(String),

    /// Session issuance parameters failed validation.
    #[error("invalid session parameters: {0}")]
    InvalidSessionParams(String),

    /// Referenced workload does not exist.
    #[error("workload '{agent_id}' in tenant '{tenant_id}' is not registered")]
    WorkloadNotFound { tenant_id: String, agent_id: String },

    /// Referenced workload is inactive/revoked.
    #[error("workload '{agent_id}' in tenant '{tenant_id}' is inactive")]
    WorkloadInactive { tenant_id: String, agent_id: String },

    /// Session ID already exists in the registry.
    #[error("session '{0}' already exists")]
    DuplicateSession(String),

    /// Session ID is unknown to the server (fail closed).
    #[error("unknown session")]
    UnknownSession,

    /// Presented token or claimed identity fields did not match server-side state.
    #[error("forged or mismatched identity: {0}")]
    ForgedIdentity(String),

    /// Session has been revoked.
    #[error("session has been revoked")]
    SessionRevoked,

    /// Session has expired beyond clock-skew tolerance.
    #[error("session has expired")]
    SessionExpired,

    /// Session is not yet valid (issued_at is beyond clock-skew tolerance).
    #[error("session is not yet valid")]
    SessionNotYetValid,

    /// Session tenant does not match the target tenant.
    #[error("cross-tenant access denied")]
    CrossTenantDenied,

    /// Session environment does not match the target environment (e.g. staging -> production).
    #[error("environment mismatch: session is bound to {session_env}, target is {target_env}")]
    EnvironmentMismatch {
        session_env: Environment,
        target_env: Environment,
    },

    /// Session audience does not match the target audience.
    #[error("audience mismatch")]
    AudienceMismatch,

    /// Target resource is not in the session's `allowed_resources`.
    #[error("resource access not allowed by session")]
    ResourceNotAllowed,

    /// Target action is not in the session's `allowed_actions`.
    #[error("action not allowed by session")]
    ActionNotAllowed,

    /// Internal lock error.
    #[error("identity registry lock poisoned")]
    RegistryLockPoisoned,
}

/// Fail-closed server-side verifier interface for agent sessions.
pub trait IdentityVerifier {
    /// Verifies a presented session against a server-enforced request context.
    fn verify_request(&self, req: &VerificationRequest) -> Result<VerifiedIdentity, IdentityError>;
}

#[derive(Debug, Default)]
struct RegistryState {
    workloads: BTreeMap<(String, String), WorkloadIdentity>,
    sessions: BTreeMap<String, BoundedSession>,
    audit_log: Vec<IdentityAuditEvent>,
}

/// Thread-safe server-side registry for workload identities and bounded sessions.
#[derive(Debug)]
pub struct SessionRegistry {
    clock_skew_secs: u64,
    state: RwLock<RegistryState>,
}

impl Default for SessionRegistry {
    fn default() -> Self {
        Self::new(DEFAULT_CLOCK_SKEW_SECS)
    }
}

impl SessionRegistry {
    /// Creates a new registry with the specified clock-skew tolerance in seconds.
    #[must_use]
    pub fn new(clock_skew_secs: u64) -> Self {
        Self {
            clock_skew_secs,
            state: RwLock::new(RegistryState::default()),
        }
    }

    /// Returns the configured clock-skew tolerance in seconds.
    #[must_use]
    pub fn clock_skew_secs(&self) -> u64 {
        self.clock_skew_secs
    }

    /// Registers or updates a [`WorkloadIdentity`].
    pub fn register_workload(
        &self,
        workload: WorkloadIdentity,
        now_unix_secs: u64,
    ) -> Result<(), IdentityError> {
        workload.validate()?;
        let mut guard = self
            .state
            .write()
            .map_err(|_| IdentityError::RegistryLockPoisoned)?;
        let key = (workload.tenant_id.clone(), workload.agent_id.clone());
        let event = IdentityAuditEvent {
            timestamp_unix_secs: now_unix_secs,
            kind: IdentityAuditKind::WorkloadRegistered,
            tenant_id: Some(workload.tenant_id.clone()),
            agent_id: Some(workload.agent_id.clone()),
            session_id: None,
            environment: Some(workload.environment),
            detail: "workload registered".to_string(),
        };
        guard.workloads.insert(key, workload);
        guard.audit_log.push(event);
        Ok(())
    }

    /// Issues a [`BoundedSession`] bound to a registered, active [`WorkloadIdentity`].
    pub fn issue_session(&self, req: SessionIssueRequest) -> Result<BoundedSession, IdentityError> {
        if req.session_id.trim().is_empty() {
            return Err(IdentityError::InvalidSessionParams(
                "session_id must not be empty".to_string(),
            ));
        }
        if req.audience.trim().is_empty() {
            return Err(IdentityError::InvalidSessionParams(
                "audience must not be empty".to_string(),
            ));
        }
        if req.session_token.trim().is_empty() {
            return Err(IdentityError::InvalidSessionParams(
                "session_token must not be empty".to_string(),
            ));
        }
        if req.expires_at_unix_secs <= req.issued_at_unix_secs {
            return Err(IdentityError::InvalidSessionParams(
                "expires_at_unix_secs must be greater than issued_at_unix_secs".to_string(),
            ));
        }

        let mut guard = self
            .state
            .write()
            .map_err(|_| IdentityError::RegistryLockPoisoned)?;

        if guard.sessions.contains_key(&req.session_id) {
            return Err(IdentityError::DuplicateSession(req.session_id));
        }

        let workload_key = (req.tenant_id.clone(), req.agent_id.clone());
        let workload = guard.workloads.get(&workload_key).cloned().ok_or_else(|| {
            IdentityError::WorkloadNotFound {
                tenant_id: req.tenant_id.clone(),
                agent_id: req.agent_id.clone(),
            }
        })?;

        if !workload.active {
            return Err(IdentityError::WorkloadInactive {
                tenant_id: workload.tenant_id,
                agent_id: workload.agent_id,
            });
        }

        let approved_purpose = req
            .approved_purpose
            .filter(|p| !p.trim().is_empty())
            .unwrap_or_else(|| workload.approved_purpose.clone());

        let session = BoundedSession {
            session_id: req.session_id.clone(),
            agent_id: workload.agent_id.clone(),
            tenant_id: workload.tenant_id.clone(),
            environment: workload.environment,
            audience: req.audience,
            allowed_resources: req.allowed_resources,
            allowed_actions: req.allowed_actions,
            issued_at_unix_secs: req.issued_at_unix_secs,
            expires_at_unix_secs: req.expires_at_unix_secs,
            delegated_by: req.delegated_by,
            approved_purpose,
            session_token: req.session_token,
            revoked: false,
            revocation_reason: None,
        };

        guard
            .sessions
            .insert(req.session_id.clone(), session.clone());
        guard.audit_log.push(IdentityAuditEvent {
            timestamp_unix_secs: req.issued_at_unix_secs,
            kind: IdentityAuditKind::SessionIssued,
            tenant_id: Some(workload.tenant_id),
            agent_id: Some(workload.agent_id),
            session_id: Some(req.session_id),
            environment: Some(workload.environment),
            detail: "bounded session issued".to_string(),
        });

        Ok(session)
    }

    /// Revokes an existing session immediately so no new requests are accepted.
    pub fn revoke_session(
        &self,
        session_id: &str,
        reason: &str,
        now_unix_secs: u64,
    ) -> Result<(), IdentityError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| IdentityError::RegistryLockPoisoned)?;

        let session = guard
            .sessions
            .get_mut(session_id)
            .ok_or(IdentityError::UnknownSession)?;
        session.revoked = true;
        session.revocation_reason = Some(reason.to_string());

        let tenant_id = Some(session.tenant_id.clone());
        let agent_id = Some(session.agent_id.clone());
        let env = Some(session.environment);

        guard.audit_log.push(IdentityAuditEvent {
            timestamp_unix_secs: now_unix_secs,
            kind: IdentityAuditKind::SessionRevoked,
            tenant_id,
            agent_id,
            session_id: Some(session_id.to_string()),
            environment: env,
            detail: format!("session revoked: {reason}"),
        });
        Ok(())
    }

    /// Deactivates a workload and revokes all of its active sessions.
    pub fn revoke_workload(
        &self,
        tenant_id: &str,
        agent_id: &str,
        reason: &str,
        now_unix_secs: u64,
    ) -> Result<usize, IdentityError> {
        let mut guard = self
            .state
            .write()
            .map_err(|_| IdentityError::RegistryLockPoisoned)?;

        let key = (tenant_id.to_string(), agent_id.to_string());
        let workload =
            guard
                .workloads
                .get_mut(&key)
                .ok_or_else(|| IdentityError::WorkloadNotFound {
                    tenant_id: tenant_id.to_string(),
                    agent_id: agent_id.to_string(),
                })?;
        workload.active = false;
        let env = workload.environment;

        let mut revoked_count = 0usize;
        for session in guard.sessions.values_mut() {
            if session.tenant_id == tenant_id && session.agent_id == agent_id && !session.revoked {
                session.revoked = true;
                session.revocation_reason = Some(reason.to_string());
                revoked_count += 1;
            }
        }

        guard.audit_log.push(IdentityAuditEvent {
            timestamp_unix_secs: now_unix_secs,
            kind: IdentityAuditKind::WorkloadRevoked,
            tenant_id: Some(tenant_id.to_string()),
            agent_id: Some(agent_id.to_string()),
            session_id: None,
            environment: Some(env),
            detail: format!("workload deactivated ({revoked_count} sessions revoked): {reason}"),
        });
        Ok(revoked_count)
    }

    /// Returns a snapshot of recorded non-secret identity audit events.
    pub fn audit_events(&self) -> Result<Vec<IdentityAuditEvent>, IdentityError> {
        let guard = self
            .state
            .read()
            .map_err(|_| IdentityError::RegistryLockPoisoned)?;
        Ok(guard.audit_log.clone())
    }

    fn record_audit(&self, event: IdentityAuditEvent) {
        if let Ok(mut guard) = self.state.write() {
            guard.audit_log.push(event);
        }
    }
}

impl IdentityVerifier for SessionRegistry {
    fn verify_request(&self, req: &VerificationRequest) -> Result<VerifiedIdentity, IdentityError> {
        let (session, workload_active) = {
            let guard = self
                .state
                .read()
                .map_err(|_| IdentityError::RegistryLockPoisoned)?;
            let session = match guard.sessions.get(&req.presented.session_id) {
                Some(s) => s.clone(),
                None => {
                    drop(guard);
                    self.record_audit(IdentityAuditEvent {
                        timestamp_unix_secs: req.now_unix_secs,
                        kind: IdentityAuditKind::VerificationDenied,
                        tenant_id: Some(req.target_tenant_id.clone()),
                        agent_id: req.presented.claimed_agent_id.clone(),
                        session_id: Some(req.presented.session_id.clone()),
                        environment: Some(req.target_environment),
                        detail: "denied: unknown session".to_string(),
                    });
                    return Err(IdentityError::UnknownSession);
                }
            };
            let workload_active = guard
                .workloads
                .get(&(session.tenant_id.clone(), session.agent_id.clone()))
                .is_some_and(|w| w.active);
            (session, workload_active)
        };

        let deny = |err: IdentityError, detail: &str| -> Result<VerifiedIdentity, IdentityError> {
            self.record_audit(IdentityAuditEvent {
                timestamp_unix_secs: req.now_unix_secs,
                kind: IdentityAuditKind::VerificationDenied,
                tenant_id: Some(session.tenant_id.clone()),
                agent_id: Some(session.agent_id.clone()),
                session_id: Some(session.session_id.clone()),
                environment: Some(session.environment),
                detail: format!("denied: {detail}"),
            });
            Err(err)
        };

        // 1. Constant-time token verification (fail closed on forged or empty token).
        if req.presented.session_token.is_empty()
            || !constant_time_eq(
                session.session_token.as_bytes(),
                req.presented.session_token.as_bytes(),
            )
        {
            return deny(
                IdentityError::ForgedIdentity("session token mismatch".to_string()),
                "token mismatch",
            );
        }

        // 2. Reject forged caller-claimed identity fields if provided.
        if let Some(claimed_tenant) = &req.presented.claimed_tenant_id {
            if claimed_tenant != &session.tenant_id {
                return deny(
                    IdentityError::ForgedIdentity("claimed tenant_id mismatch".to_string()),
                    "claimed tenant mismatch",
                );
            }
        }
        if let Some(claimed_agent) = &req.presented.claimed_agent_id {
            if claimed_agent != &session.agent_id {
                return deny(
                    IdentityError::ForgedIdentity("claimed agent_id mismatch".to_string()),
                    "claimed agent mismatch",
                );
            }
        }
        if let Some(claimed_env) = req.presented.claimed_environment {
            if claimed_env != session.environment {
                return deny(
                    IdentityError::ForgedIdentity("claimed environment mismatch".to_string()),
                    "claimed environment mismatch",
                );
            }
        }

        // 3. Workload and session revocation checks.
        if !workload_active {
            return deny(
                IdentityError::WorkloadInactive {
                    tenant_id: session.tenant_id.clone(),
                    agent_id: session.agent_id.clone(),
                },
                "workload inactive",
            );
        }
        if session.revoked {
            return deny(IdentityError::SessionRevoked, "session revoked");
        }

        // 4. Time-window checks with clock-skew tolerance.
        if req.now_unix_secs.saturating_add(self.clock_skew_secs) < session.issued_at_unix_secs {
            return deny(IdentityError::SessionNotYetValid, "session not yet valid");
        }
        if req.now_unix_secs
            > session
                .expires_at_unix_secs
                .saturating_add(self.clock_skew_secs)
        {
            return deny(IdentityError::SessionExpired, "session expired");
        }

        // 5. Tenant isolation check.
        if session.tenant_id != req.target_tenant_id {
            return deny(IdentityError::CrossTenantDenied, "cross-tenant denied");
        }

        // 6. Environment isolation check (e.g. staging session cannot touch production).
        if session.environment != req.target_environment {
            return deny(
                IdentityError::EnvironmentMismatch {
                    session_env: session.environment,
                    target_env: req.target_environment,
                },
                "environment mismatch",
            );
        }

        // 7. Audience check.
        if session.audience != req.target_audience {
            return deny(IdentityError::AudienceMismatch, "audience mismatch");
        }

        // 8. Resource and action scope checks (empty = fail closed).
        if !matches_scope(&session.allowed_resources, &req.target_resource) {
            return deny(IdentityError::ResourceNotAllowed, "resource not allowed");
        }
        if !matches_scope(&session.allowed_actions, &req.target_action) {
            return deny(IdentityError::ActionNotAllowed, "action not allowed");
        }

        self.record_audit(IdentityAuditEvent {
            timestamp_unix_secs: req.now_unix_secs,
            kind: IdentityAuditKind::VerificationAllowed,
            tenant_id: Some(session.tenant_id.clone()),
            agent_id: Some(session.agent_id.clone()),
            session_id: Some(session.session_id.clone()),
            environment: Some(session.environment),
            detail: "verification allowed".to_string(),
        });

        Ok(VerifiedIdentity {
            session_id: session.session_id,
            agent_id: session.agent_id,
            tenant_id: session.tenant_id,
            environment: session.environment,
            audience: session.audience,
            delegated_by: session.delegated_by,
            approved_purpose: session.approved_purpose,
        })
    }
}

fn matches_scope(allowed: &BTreeSet<String>, target: &str) -> bool {
    if target.trim().is_empty() || allowed.is_empty() {
        return false;
    }
    if allowed.contains("*") || allowed.contains(target) {
        return true;
    }
    allowed.iter().any(|pattern| {
        pattern
            .strip_suffix('*')
            .is_some_and(|prefix| !prefix.is_empty() && target.starts_with(prefix))
    })
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = a.len() ^ b.len();
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_workload(env: Environment) -> WorkloadIdentity {
        WorkloadIdentity {
            agent_id: "agent-alpha".to_string(),
            tenant_id: "tenant-acme".to_string(),
            environment: env,
            owner: "platform-team".to_string(),
            approved_purpose: "read-only diagnostics".to_string(),
            identity_provider: Some("spiffe".to_string()),
            integration: Some("claude-code".to_string()),
            active: true,
        }
    }

    fn issue_test_session(
        registry: &SessionRegistry,
        session_id: &str,
        token: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> BoundedSession {
        registry
            .issue_session(SessionIssueRequest {
                session_id: session_id.to_string(),
                agent_id: "agent-alpha".to_string(),
                tenant_id: "tenant-acme".to_string(),
                audience: "dais-proxy".to_string(),
                allowed_resources: BTreeSet::from(["postgres:public.orders".to_string()]),
                allowed_actions: BTreeSet::from(["select".to_string(), "delete".to_string()]),
                issued_at_unix_secs: issued_at,
                expires_at_unix_secs: expires_at,
                delegated_by: Some("alice@acme.example".to_string()),
                approved_purpose: None,
                session_token: token.to_string(),
            })
            .expect("session should issue")
    }

    fn base_request(
        session_id: &str,
        token: &str,
        env: Environment,
        now: u64,
    ) -> VerificationRequest {
        VerificationRequest {
            presented: PresentedSession {
                session_id: session_id.to_string(),
                session_token: token.to_string(),
                claimed_tenant_id: Some("tenant-acme".to_string()),
                claimed_agent_id: Some("agent-alpha".to_string()),
                claimed_environment: Some(env),
            },
            target_tenant_id: "tenant-acme".to_string(),
            target_environment: env,
            target_audience: "dais-proxy".to_string(),
            target_resource: "postgres:public.orders".to_string(),
            target_action: "select".to_string(),
            now_unix_secs: now,
        }
    }

    #[test]
    fn verifies_valid_bounded_session_and_returns_server_identity() {
        let registry = SessionRegistry::default();
        registry
            .register_workload(test_workload(Environment::Production), 1_000)
            .expect("register");
        issue_test_session(&registry, "sess-1", "tok-fake-test-secret", 1_000, 1_300);

        let req = base_request(
            "sess-1",
            "tok-fake-test-secret",
            Environment::Production,
            1_100,
        );
        let verified = registry.verify_request(&req).expect("valid session");
        assert_eq!(verified.session_id, "sess-1");
        assert_eq!(verified.tenant_id, "tenant-acme");
        assert_eq!(verified.agent_id, "agent-alpha");
        assert_eq!(verified.environment, Environment::Production);
        assert_eq!(verified.delegated_by.as_deref(), Some("alice@acme.example"));
    }

    #[test]
    fn denies_forged_token_and_claimed_identity_mismatch() {
        let registry = SessionRegistry::default();
        registry
            .register_workload(test_workload(Environment::Production), 1_000)
            .expect("register");
        issue_test_session(&registry, "sess-1", "tok-fake-real", 1_000, 1_300);

        let wrong_token = base_request("sess-1", "tok-fake-wrong", Environment::Production, 1_100);
        assert!(matches!(
            registry.verify_request(&wrong_token),
            Err(IdentityError::ForgedIdentity(_))
        ));

        let mut spoofed_tenant =
            base_request("sess-1", "tok-fake-real", Environment::Production, 1_100);
        spoofed_tenant.presented.claimed_tenant_id = Some("tenant-other".to_string());
        assert!(matches!(
            registry.verify_request(&spoofed_tenant),
            Err(IdentityError::ForgedIdentity(_))
        ));

        let mut spoofed_agent =
            base_request("sess-1", "tok-fake-real", Environment::Production, 1_100);
        spoofed_agent.presented.claimed_agent_id = Some("agent-spoof".to_string());
        assert!(matches!(
            registry.verify_request(&spoofed_agent),
            Err(IdentityError::ForgedIdentity(_))
        ));
    }

    #[test]
    fn denies_staging_session_touching_production() {
        let registry = SessionRegistry::default();
        registry
            .register_workload(test_workload(Environment::Staging), 1_000)
            .expect("register");
        issue_test_session(&registry, "sess-stg", "tok-fake-stg", 1_000, 1_300);

        let mut req = base_request("sess-stg", "tok-fake-stg", Environment::Staging, 1_100);
        req.target_environment = Environment::Production;
        assert_eq!(
            registry.verify_request(&req),
            Err(IdentityError::EnvironmentMismatch {
                session_env: Environment::Staging,
                target_env: Environment::Production,
            })
        );
    }

    #[test]
    fn denies_cross_tenant_and_wrong_audience() {
        let registry = SessionRegistry::default();
        registry
            .register_workload(test_workload(Environment::Production), 1_000)
            .expect("register");
        issue_test_session(&registry, "sess-1", "tok-fake-1", 1_000, 1_300);

        let mut cross_tenant = base_request("sess-1", "tok-fake-1", Environment::Production, 1_100);
        cross_tenant.target_tenant_id = "tenant-beta".to_string();
        assert_eq!(
            registry.verify_request(&cross_tenant),
            Err(IdentityError::CrossTenantDenied)
        );

        let mut wrong_aud = base_request("sess-1", "tok-fake-1", Environment::Production, 1_100);
        wrong_aud.target_audience = "dais-mcp".to_string();
        assert_eq!(
            registry.verify_request(&wrong_aud),
            Err(IdentityError::AudienceMismatch)
        );
    }

    #[test]
    fn enforces_expiry_with_clock_skew_tolerance() {
        let registry = SessionRegistry::new(30);
        registry
            .register_workload(test_workload(Environment::Production), 1_000)
            .expect("register");
        issue_test_session(&registry, "sess-1", "tok-fake-1", 1_000, 1_300);

        // Within 30s clock skew before issued_at and after expires_at.
        let slightly_early = base_request("sess-1", "tok-fake-1", Environment::Production, 975);
        assert!(registry.verify_request(&slightly_early).is_ok());

        let slightly_late = base_request("sess-1", "tok-fake-1", Environment::Production, 1_330);
        assert!(registry.verify_request(&slightly_late).is_ok());

        // Beyond clock skew.
        let too_early = base_request("sess-1", "tok-fake-1", Environment::Production, 969);
        assert_eq!(
            registry.verify_request(&too_early),
            Err(IdentityError::SessionNotYetValid)
        );

        let expired = base_request("sess-1", "tok-fake-1", Environment::Production, 1_331);
        assert_eq!(
            registry.verify_request(&expired),
            Err(IdentityError::SessionExpired)
        );
    }

    #[test]
    fn revocation_blocks_new_requests_immediately() {
        let registry = SessionRegistry::default();
        registry
            .register_workload(test_workload(Environment::Production), 1_000)
            .expect("register");
        issue_test_session(&registry, "sess-1", "tok-fake-1", 1_000, 1_300);

        registry
            .revoke_session("sess-1", "operator kill switch", 1_050)
            .expect("revoke");

        let req = base_request("sess-1", "tok-fake-1", Environment::Production, 1_051);
        assert_eq!(
            registry.verify_request(&req),
            Err(IdentityError::SessionRevoked)
        );
    }

    #[test]
    fn denies_unallowed_resource_or_action_and_empty_scopes_fail_closed() {
        let registry = SessionRegistry::default();
        registry
            .register_workload(test_workload(Environment::Production), 1_000)
            .expect("register");
        issue_test_session(&registry, "sess-1", "tok-fake-1", 1_000, 1_300);

        let mut bad_res = base_request("sess-1", "tok-fake-1", Environment::Production, 1_100);
        bad_res.target_resource = "postgres:public.users".to_string();
        assert_eq!(
            registry.verify_request(&bad_res),
            Err(IdentityError::ResourceNotAllowed)
        );

        let mut bad_act = base_request("sess-1", "tok-fake-1", Environment::Production, 1_100);
        bad_act.target_action = "drop_table".to_string();
        assert_eq!(
            registry.verify_request(&bad_act),
            Err(IdentityError::ActionNotAllowed)
        );

        // Empty allowed_resources fails closed.
        registry
            .issue_session(SessionIssueRequest {
                session_id: "sess-empty".to_string(),
                agent_id: "agent-alpha".to_string(),
                tenant_id: "tenant-acme".to_string(),
                audience: "dais-proxy".to_string(),
                allowed_resources: BTreeSet::new(),
                allowed_actions: BTreeSet::from(["select".to_string()]),
                issued_at_unix_secs: 1_000,
                expires_at_unix_secs: 1_300,
                delegated_by: None,
                approved_purpose: None,
                session_token: "tok-fake-empty".to_string(),
            })
            .expect("issue empty resource session");

        let empty_req = base_request(
            "sess-empty",
            "tok-fake-empty",
            Environment::Production,
            1_100,
        );
        assert_eq!(
            registry.verify_request(&empty_req),
            Err(IdentityError::ResourceNotAllowed)
        );
    }

    #[test]
    fn debug_redacts_session_tokens_and_audit_has_no_secrets() {
        let registry = SessionRegistry::default();
        registry
            .register_workload(test_workload(Environment::Production), 1_000)
            .expect("register");
        let secret = "super-secret-fake-token-12345";
        let session = issue_test_session(&registry, "sess-dbg", secret, 1_000, 1_300);

        let dbg_session = format!("{session:?}");
        assert!(!dbg_session.contains(secret));
        assert!(dbg_session.contains("[REDACTED]"));

        let req = base_request("sess-dbg", secret, Environment::Production, 1_100);
        let dbg_presented = format!("{:?}", req.presented);
        assert!(!dbg_presented.contains(secret));
        assert!(dbg_presented.contains("[REDACTED]"));

        let _ = registry.verify_request(&req);
        let events = registry.audit_events().expect("audit events");
        let serialized = serde_json::to_string(&events).expect("serialize audit");
        assert!(!serialized.contains(secret));
    }
}
