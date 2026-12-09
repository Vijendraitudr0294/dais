//! Cryptographic/context binding for human approvals (`V2-011`).
//!
//! Binds an approved decision to the exact operation, parameter values, policy,
//! schema fingerprint, agent, database, and expiration timestamp so that any
//! drift or replay outside the approved context is rejected.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use thiserror::Error;

/// Execution context captured when an approval is requested and re-verified at execution time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionContext {
    /// Digest of the normalised SQL operation (`sha256:<hex>`).
    pub operation_digest: String,
    /// Digest of the bound parameter values (`sha256:<hex>`).
    pub params_digest: String,
    /// Digest of the active policy bundle (`sha256:<hex>`).
    pub policy_digest: String,
    /// Fingerprint of the target table/database schema (`sha256:<hex>`).
    pub schema_fingerprint: String,
    /// Identifier of the agent requesting execution.
    pub agent_id: String,
    /// Identifier of the target database.
    pub database_id: String,
}

/// Immutable binding between a human approval and the exact execution context it authorises.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalBinding {
    /// Unique identifier of the human approval record.
    pub approval_id: String,
    /// Digest of the normalised SQL operation (`sha256:<hex>`).
    pub operation_digest: String,
    /// Digest of the bound parameter values (`sha256:<hex>`).
    pub params_digest: String,
    /// Digest of the active policy bundle (`sha256:<hex>`).
    pub policy_digest: String,
    /// Fingerprint of the target table/database schema (`sha256:<hex>`).
    pub schema_fingerprint: String,
    /// Identifier of the agent authorised to execute.
    pub agent_id: String,
    /// Identifier of the target database.
    pub database_id: String,
    /// Unix timestamp (seconds) after which the approval is no longer valid.
    pub expires_at_unix: u64,
}

/// Errors returned when validating an [`ApprovalBinding`] against the current [`ExecutionContext`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BindingError {
    /// The approval has passed its expiration timestamp.
    #[error(
        "approval '{approval_id}' expired at {expires_at_unix} (now: {now_unix}); re-request approval"
    )]
    Expired {
        /// Approval ID that expired.
        approval_id: String,
        /// Configured expiration timestamp.
        expires_at_unix: u64,
        /// Current timestamp at validation time.
        now_unix: u64,
    },

    /// The SQL operation digest changed since approval was granted.
    #[error(
        "operation digest mismatch: expected '{expected}', got '{actual}'; re-request approval for the modified statement"
    )]
    OperationMismatch {
        /// Digest bound to the approval.
        expected: String,
        /// Digest of the current operation.
        actual: String,
    },

    /// The bound parameter digest changed since approval was granted.
    #[error(
        "parameter digest mismatch: expected '{expected}', got '{actual}'; re-request approval for the current parameters"
    )]
    ParamsMismatch {
        /// Parameter digest bound to the approval.
        expected: String,
        /// Parameter digest of the current execution.
        actual: String,
    },

    /// The active policy bundle changed since approval was granted.
    #[error(
        "policy drift detected: expected '{expected}', got '{actual}'; re-request approval under the current policy"
    )]
    PolicyDrift {
        /// Policy digest bound to the approval.
        expected: String,
        /// Current policy digest.
        actual: String,
    },

    /// The target schema changed since approval was granted.
    #[error(
        "schema drift detected: expected '{expected}', got '{actual}'; re-request approval for the current schema"
    )]
    SchemaDrift {
        /// Schema fingerprint bound to the approval.
        expected: String,
        /// Current schema fingerprint.
        actual: String,
    },

    /// A different agent attempted to use the approval.
    #[error("agent mismatch: approval bound to '{expected}', current agent is '{actual}'")]
    AgentMismatch {
        /// Agent ID bound to the approval.
        expected: String,
        /// Current agent ID.
        actual: String,
    },

    /// The approval was requested for a different database.
    #[error("database mismatch: approval bound to '{expected}', current database is '{actual}'")]
    DatabaseMismatch {
        /// Database ID bound to the approval.
        expected: String,
        /// Current database ID.
        actual: String,
    },
}

/// Computes a lowercase hex SHA-256 digest formatted as `sha256:<hex>`.
#[must_use]
pub fn compute_digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + hash.len() * 2);
    out.push_str("sha256:");
    for byte in hash {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Creates an [`ApprovalBinding`] locking `approval_id` to `ctx` until `expires_at_unix`.
#[must_use]
pub fn bind_approval(
    approval_id: impl Into<String>,
    ctx: &ExecutionContext,
    expires_at_unix: u64,
) -> ApprovalBinding {
    ApprovalBinding {
        approval_id: approval_id.into(),
        operation_digest: ctx.operation_digest.clone(),
        params_digest: ctx.params_digest.clone(),
        policy_digest: ctx.policy_digest.clone(),
        schema_fingerprint: ctx.schema_fingerprint.clone(),
        agent_id: ctx.agent_id.clone(),
        database_id: ctx.database_id.clone(),
        expires_at_unix,
    }
}

/// Validates that `binding` has not expired and matches `current` across all bound dimensions.
///
/// # Errors
/// Returns [`BindingError`] if the approval is expired or any bound digest, fingerprint,
/// agent ID, or database ID differs from `current`.
pub fn validate_approval_binding(
    binding: &ApprovalBinding,
    current: &ExecutionContext,
    now_unix: u64,
) -> Result<(), BindingError> {
    if now_unix > binding.expires_at_unix {
        return Err(BindingError::Expired {
            approval_id: binding.approval_id.clone(),
            expires_at_unix: binding.expires_at_unix,
            now_unix,
        });
    }

    if binding.agent_id != current.agent_id {
        return Err(BindingError::AgentMismatch {
            expected: binding.agent_id.clone(),
            actual: current.agent_id.clone(),
        });
    }

    if binding.database_id != current.database_id {
        return Err(BindingError::DatabaseMismatch {
            expected: binding.database_id.clone(),
            actual: current.database_id.clone(),
        });
    }

    if !digests_equal(&binding.operation_digest, &current.operation_digest) {
        return Err(BindingError::OperationMismatch {
            expected: binding.operation_digest.clone(),
            actual: current.operation_digest.clone(),
        });
    }

    if !digests_equal(&binding.params_digest, &current.params_digest) {
        return Err(BindingError::ParamsMismatch {
            expected: binding.params_digest.clone(),
            actual: current.params_digest.clone(),
        });
    }

    if !digests_equal(&binding.policy_digest, &current.policy_digest) {
        return Err(BindingError::PolicyDrift {
            expected: binding.policy_digest.clone(),
            actual: current.policy_digest.clone(),
        });
    }

    if !digests_equal(&binding.schema_fingerprint, &current.schema_fingerprint) {
        return Err(BindingError::SchemaDrift {
            expected: binding.schema_fingerprint.clone(),
            actual: current.schema_fingerprint.clone(),
        });
    }

    Ok(())
}

fn digests_equal(expected: &str, actual: &str) -> bool {
    expected.as_bytes().ct_eq(actual.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_context() -> ExecutionContext {
        ExecutionContext {
            operation_digest: compute_digest(b"DELETE FROM customers WHERE city = $1"),
            params_digest: compute_digest(b"[\"Pune\"]"),
            policy_digest: compute_digest(b"permit(principal, action, resource);"),
            schema_fingerprint: compute_digest(b"customers(id:uuid,city:text)"),
            agent_id: "cursor-42".to_string(),
            database_id: "prod-pg-main".to_string(),
        }
    }

    #[test]
    fn compute_digest_produces_sha256_prefixed_hex() {
        let digest = compute_digest(b"hello dais");
        assert!(digest.starts_with("sha256:"));
        assert_eq!(digest.len(), 7 + 64);
        assert_eq!(digest, compute_digest(b"hello dais"));
        assert_ne!(digest, compute_digest(b"hello dais!"));
    }

    #[test]
    fn valid_binding_passes_at_and_before_expiry() {
        let ctx = sample_context();
        let binding = bind_approval("apr_001", &ctx, 1_700_000_100);

        assert!(validate_approval_binding(&binding, &ctx, 1_700_000_000).is_ok());
        assert!(validate_approval_binding(&binding, &ctx, 1_700_000_100).is_ok());
    }

    #[test]
    fn rejects_expired_approval() {
        let ctx = sample_context();
        let binding = bind_approval("apr_exp", &ctx, 1_700_000_100);

        let err = validate_approval_binding(&binding, &ctx, 1_700_000_101).unwrap_err();
        assert_eq!(
            err,
            BindingError::Expired {
                approval_id: "apr_exp".to_string(),
                expires_at_unix: 1_700_000_100,
                now_unix: 1_700_000_101,
            }
        );
    }

    #[test]
    fn rejects_operation_digest_mismatch() {
        let ctx = sample_context();
        let binding = bind_approval("apr_op", &ctx, 1_700_000_100);

        let mut modified = ctx.clone();
        modified.operation_digest = compute_digest(b"DROP TABLE customers");

        let err = validate_approval_binding(&binding, &modified, 1_700_000_050).unwrap_err();
        assert_eq!(
            err,
            BindingError::OperationMismatch {
                expected: ctx.operation_digest,
                actual: modified.operation_digest,
            }
        );
    }

    #[test]
    fn rejects_params_digest_mismatch() {
        let ctx = sample_context();
        let binding = bind_approval("apr_params", &ctx, 1_700_000_100);

        let mut modified = ctx.clone();
        modified.params_digest = compute_digest(b"[\"Mumbai\"]");

        let err = validate_approval_binding(&binding, &modified, 1_700_000_050).unwrap_err();
        assert_eq!(
            err,
            BindingError::ParamsMismatch {
                expected: ctx.params_digest,
                actual: modified.params_digest,
            }
        );
    }

    #[test]
    fn rejects_policy_drift() {
        let ctx = sample_context();
        let binding = bind_approval("apr_policy", &ctx, 1_700_000_100);

        let mut modified = ctx.clone();
        modified.policy_digest = compute_digest(b"forbid(principal, action, resource);");

        let err = validate_approval_binding(&binding, &modified, 1_700_000_050).unwrap_err();
        assert_eq!(
            err,
            BindingError::PolicyDrift {
                expected: ctx.policy_digest,
                actual: modified.policy_digest,
            }
        );
    }

    #[test]
    fn rejects_schema_drift() {
        let ctx = sample_context();
        let binding = bind_approval("apr_schema", &ctx, 1_700_000_100);

        let mut modified = ctx.clone();
        modified.schema_fingerprint =
            compute_digest(b"customers(id:uuid,city:text,deleted_at:timestamptz)");

        let err = validate_approval_binding(&binding, &modified, 1_700_000_050).unwrap_err();
        assert_eq!(
            err,
            BindingError::SchemaDrift {
                expected: ctx.schema_fingerprint,
                actual: modified.schema_fingerprint,
            }
        );
    }

    #[test]
    fn rejects_agent_mismatch() {
        let ctx = sample_context();
        let binding = bind_approval("apr_agent", &ctx, 1_700_000_100);

        let mut modified = ctx.clone();
        modified.agent_id = "claude-99".to_string();

        let err = validate_approval_binding(&binding, &modified, 1_700_000_050).unwrap_err();
        assert_eq!(
            err,
            BindingError::AgentMismatch {
                expected: "cursor-42".to_string(),
                actual: "claude-99".to_string(),
            }
        );
    }

    #[test]
    fn rejects_database_mismatch() {
        let ctx = sample_context();
        let binding = bind_approval("apr_db", &ctx, 1_700_000_100);

        let mut modified = ctx.clone();
        modified.database_id = "prod-pg-replica".to_string();

        let err = validate_approval_binding(&binding, &modified, 1_700_000_050).unwrap_err();
        assert_eq!(
            err,
            BindingError::DatabaseMismatch {
                expected: "prod-pg-main".to_string(),
                actual: "prod-pg-replica".to_string(),
            }
        );
    }
}
