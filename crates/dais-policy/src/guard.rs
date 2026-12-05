//! Production policy reload guard (`F-25`, `T-042`).
//!
//! Editing `.dais.yaml` in production must NEVER take effect until a human approves
//! the change; meanwhile, the proxy continues enforcing the last approved policy.

use std::fmt::Write as _;

use dais_core::DaisConfig;
use sha2::{Digest as _, Sha256};

use crate::{PolicyEngine, PolicyError};

/// Outcome of proposing a `.dais.yaml` reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyReloadStatus {
    /// Candidate policy matches the currently active hash.
    Unchanged,
    /// Non-production policy updated immediately.
    Applied {
        /// SHA-256 hash of the newly active policy.
        hash: String,
    },
    /// Production policy change staged; active policy remains unchanged until approved.
    PendingApproval {
        /// SHA-256 hash of the staged candidate policy.
        new_hash: String,
        /// SHA-256 hash of the still-active approved policy.
        active_hash: String,
    },
}

#[derive(Debug)]
struct PendingPolicyChange {
    yaml: String,
    hash: String,
    engine: PolicyEngine,
}

/// Guards an active [`PolicyEngine`] against unapproved production `.dais.yaml` edits (`F-25`).
#[derive(Debug)]
pub struct ApprovedPolicyGuard {
    env_name: String,
    require_approval: bool,
    active_yaml: String,
    active_hash: String,
    active_engine: PolicyEngine,
    pending: Option<PendingPolicyChange>,
}

impl ApprovedPolicyGuard {
    /// Initialises the guard with an already-approved `.dais.yaml`.
    ///
    /// # Errors
    /// Returns [`PolicyError`] if `initial_yaml` is invalid or `env_name` is missing.
    pub fn new(
        env_name: impl Into<String>,
        require_approval: bool,
        initial_yaml: &str,
    ) -> Result<Self, PolicyError> {
        let env_name = env_name.into();
        let engine = compile_env_engine(&env_name, initial_yaml)?;
        let hash = sha256_hex(initial_yaml.as_bytes());
        Ok(Self {
            env_name,
            require_approval,
            active_yaml: initial_yaml.to_string(),
            active_hash: hash,
            active_engine: engine,
            pending: None,
        })
    }

    /// Returns the currently active (last approved) [`PolicyEngine`].
    #[must_use]
    pub fn active_engine(&self) -> &PolicyEngine {
        &self.active_engine
    }

    /// Returns the SHA-256 hash of the currently active policy.
    #[must_use]
    pub fn active_hash(&self) -> &str {
        &self.active_hash
    }

    /// Returns the currently active policy YAML.
    #[must_use]
    pub fn active_yaml(&self) -> &str {
        &self.active_yaml
    }

    /// Returns the SHA-256 hash of a pending candidate policy, if any.
    #[must_use]
    pub fn pending_hash(&self) -> Option<&str> {
        self.pending.as_ref().map(|p| p.hash.as_str())
    }

    /// Proposes reloading `.dais.yaml` from `candidate_yaml`.
    ///
    /// If `require_approval` is `true`, the new policy is validated and staged as pending,
    /// leaving `active_engine()` untouched until [`Self::approve_pending`] is called.
    ///
    /// # Errors
    /// Returns [`PolicyError`] if `candidate_yaml` is invalid (keeping the active policy intact).
    pub fn propose_reload(
        &mut self,
        candidate_yaml: &str,
    ) -> Result<PolicyReloadStatus, PolicyError> {
        let new_hash = sha256_hex(candidate_yaml.as_bytes());
        if new_hash == self.active_hash {
            self.pending = None;
            return Ok(PolicyReloadStatus::Unchanged);
        }

        let engine = compile_env_engine(&self.env_name, candidate_yaml)?;

        if self.require_approval {
            self.pending = Some(PendingPolicyChange {
                yaml: candidate_yaml.to_string(),
                hash: new_hash.clone(),
                engine,
            });
            return Ok(PolicyReloadStatus::PendingApproval {
                new_hash,
                active_hash: self.active_hash.clone(),
            });
        }

        self.active_yaml = candidate_yaml.to_string();
        self.active_hash = new_hash.clone();
        self.active_engine = engine;
        self.pending = None;
        Ok(PolicyReloadStatus::Applied { hash: new_hash })
    }

    /// Approves the staged candidate policy (optionally verifying `expected_hash`), activating it.
    ///
    /// # Errors
    /// Returns [`PolicyError::Eval`] if no pending change exists or `expected_hash` does not match.
    pub fn approve_pending(&mut self, expected_hash: Option<&str>) -> Result<String, PolicyError> {
        let pending = self
            .pending
            .take()
            .ok_or_else(|| PolicyError::Eval("no pending policy change to approve".into()))?;
        if let Some(exp) = expected_hash {
            if pending.hash != exp {
                let actual = pending.hash.clone();
                self.pending = Some(pending);
                return Err(PolicyError::Eval(format!(
                    "pending policy hash mismatch: expected '{exp}', got '{actual}'"
                )));
            }
        }
        let activated = pending.hash.clone();
        self.active_yaml = pending.yaml;
        self.active_hash = pending.hash;
        self.active_engine = pending.engine;
        Ok(activated)
    }

    /// Rejects and discards any staged candidate policy, keeping the last approved policy active.
    pub fn reject_pending(&mut self) -> Option<String> {
        self.pending.take().map(|p| p.hash)
    }
}

fn compile_env_engine(env_name: &str, yaml: &str) -> Result<PolicyEngine, PolicyError> {
    let cfg = DaisConfig::from_yaml_str(yaml)
        .map_err(|e| PolicyError::Compile(format!("invalid .dais.yaml: {e}")))?;
    let env_cfg = cfg
        .environments
        .get(env_name)
        .ok_or_else(|| PolicyError::Compile(format!("environment '{env_name}' not found")))?;
    PolicyEngine::from_env_config(env_cfg)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use dais_classify::classify_sql;
    use dais_core::DecisionAction;

    use super::*;
    use crate::PolicyInput;

    fn yaml_with_mode(mode: &str, block_truncate: bool) -> String {
        let block = if block_truncate {
            "[truncate, delete_without_where, update_without_where, drop_database]"
        } else {
            "[delete_without_where, update_without_where, drop_database]"
        };
        format!(
            r#"
version: 1
project: guard-test
environments:
  production:
    database_url_env: DATABASE_URL_DIRECT
    mode: {mode}
    protected_tables: ["*"]
    rules:
      block: {block}
      hold: [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: false
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  local_key_file: /tmp/test.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#
        )
    }

    #[test]
    fn editing_production_policy_does_not_change_behaviour_until_approved() {
        let initial = yaml_with_mode("enforce", true);
        let mut guard = ApprovedPolicyGuard::new("production", true, &initial).unwrap();

        let stmts = classify_sql("TRUNCATE TABLE orders;").unwrap();
        let input = PolicyInput {
            actor_id: "cursor-42",
            is_agent: true,
            agent_write_allowed: true,
            env_name: "production",
            env_is_production: true,
            statement: &stmts[0],
            estimated_rows: None,
        };

        // Initially enforces block on TRUNCATE.
        let before = guard.active_engine().evaluate(&input).unwrap();
        assert_eq!(before.action, DecisionAction::Block);
        assert!(!before.shadow);

        // Agent or developer edits .dais.yaml to shadow mode and removes truncate block.
        let weakened = yaml_with_mode("shadow", false);
        let status = guard.propose_reload(&weakened).unwrap();
        let new_hash = match status {
            PolicyReloadStatus::PendingApproval { new_hash, .. } => new_hash,
            other => panic!("expected PendingApproval, got {other:?}"),
        };

        // Behaviour MUST NOT change until approved!
        let still_enforced = guard.active_engine().evaluate(&input).unwrap();
        assert_eq!(still_enforced.action, DecisionAction::Block);
        assert!(!still_enforced.shadow);

        // Once human approves, new policy takes effect.
        guard.approve_pending(Some(&new_hash)).unwrap();
        let after = guard.active_engine().evaluate(&input).unwrap();
        assert_eq!(after.action, DecisionAction::Allow);
        assert!(after.shadow);
    }
}
