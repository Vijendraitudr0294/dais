//! Just-in-time (JIT) credential broker (`WP03`).
//!
//! Issues short-lived, scope-bound credentials with bounded TTLs, renewal,
//! immediate revocation, strict staging-vs-production environment isolation,
//! `ZeroizeOnDrop` secret handling, redacted `Debug` formatting, and prompt/log
//! redaction helpers.

use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use dais_crypto::aead;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Default minimum allowed credential TTL (1 second).
pub const DEFAULT_MIN_TTL: Duration = Duration::from_secs(1);

/// Default maximum allowed credential TTL (1 hour).
pub const DEFAULT_MAX_TTL: Duration = Duration::from_secs(3600);

/// Placeholder used when redacting credential secrets from logs, prompts, or files.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED_CREDENTIAL]";

/// Target execution environment for credential isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Environment {
    Development,
    Staging,
    Production,
}

impl Environment {
    /// Short lowercase identifier for the environment.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Staging => "staging",
            Self::Production => "production",
        }
    }

    const fn short_tag(self) -> &'static str {
        match self {
            Self::Development => "dev",
            Self::Staging => "stg",
            Self::Production => "prd",
        }
    }
}

impl fmt::Display for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Least-privilege scope requested for a JIT credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialScope {
    pub environment: Environment,
    pub resource_id: String,
    pub allowed_actions: Vec<String>,
    pub ttl: Duration,
}

/// Short-lived credential issued by a [`CredentialBroker`].
///
/// Secret material is zeroized on drop and redacted from `Debug` output.
#[derive(ZeroizeOnDrop)]
pub struct IssuedCredential {
    #[zeroize(skip)]
    pub credential_id: String,
    #[zeroize(skip)]
    pub scope: CredentialScope,
    secret: String,
    secret_bytes: Vec<u8>,
    #[zeroize(skip)]
    pub issued_at: u64,
    #[zeroize(skip)]
    pub expires_at: u64,
    #[zeroize(skip)]
    pub revoked: bool,
}

impl IssuedCredential {
    /// Return the raw secret token for authorized use.
    #[must_use]
    pub fn secret_str(&self) -> &str {
        &self.secret
    }

    /// Return the raw secret bytes for authorized use.
    #[must_use]
    pub fn secret_bytes(&self) -> &[u8] {
        &self.secret_bytes
    }

    /// Return `true` if the credential is neither revoked nor expired at `now_unix`.
    #[must_use]
    pub fn is_active_at(&self, now_unix: u64) -> bool {
        !self.revoked && now_unix < self.expires_at
    }

    /// Redact this credential's secret from `text`.
    #[must_use]
    pub fn redact_in(&self, text: &str) -> String {
        redact_secret(text, &self.secret)
    }
}

impl fmt::Debug for IssuedCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedCredential")
            .field("credential_id", &self.credential_id)
            .field("scope", &self.scope)
            .field("secret", &"[REDACTED]")
            .field("secret_bytes", &"[REDACTED]")
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("revoked", &self.revoked)
            .finish()
    }
}

/// Non-secret metadata for an issued credential.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialMetadata {
    pub credential_id: String,
    pub scope: CredentialScope,
    pub issued_at: u64,
    pub expires_at: u64,
    pub revoked: bool,
    pub revoked_at: Option<u64>,
}

/// Audit event emitted for credential lifecycle transitions (never contains secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrokerAuditEvent {
    pub credential_id: String,
    pub environment: Environment,
    pub resource_id: String,
    pub action: String,
    pub at_unix: u64,
}

/// Configuration for [`InMemoryCredentialBroker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerConfig {
    pub min_ttl: Duration,
    pub max_ttl: Duration,
}

impl Default for BrokerConfig {
    fn default() -> Self {
        Self {
            min_ttl: DEFAULT_MIN_TTL,
            max_ttl: DEFAULT_MAX_TTL,
        }
    }
}

/// Errors returned by [`CredentialBroker`] operations.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BrokerError {
    #[error("credential scope resource_id must not be empty")]
    EmptyResourceId,
    #[error("credential scope allowed_actions must not be empty")]
    EmptyAllowedActions,
    #[error("requested TTL {ttl_secs}s is outside allowed bounds [{min_secs}s, {max_secs}s]")]
    InvalidTtl {
        ttl_secs: u64,
        min_secs: u64,
        max_secs: u64,
    },
    #[error("credential '{0}' not found")]
    CredentialNotFound(String),
    #[error("credential '{credential_id}' expired at {expires_at} (now: {now_unix})")]
    CredentialExpired {
        credential_id: String,
        expires_at: u64,
        now_unix: u64,
    },
    #[error("credential '{0}' has been revoked")]
    CredentialRevoked(String),
    #[error("environment isolation violation: expected {expected}, got {actual}")]
    EnvironmentMismatch {
        expected: Environment,
        actual: Environment,
    },
    #[error("resource mismatch: expected '{expected}', got '{actual}'")]
    ResourceMismatch { expected: String, actual: String },
    #[error("action '{action}' is not permitted by credential '{credential_id}'")]
    UnauthorizedAction {
        credential_id: String,
        action: String,
    },
    #[error("timestamp overflow while computing credential expiration")]
    TimestampOverflow,
}

/// Trait for issuing, renewing, validating, and revoking short-lived credentials.
pub trait CredentialBroker {
    /// Issue a new short-lived credential for `scope` at `now_unix`.
    fn issue(
        &mut self,
        scope: CredentialScope,
        now_unix: u64,
    ) -> Result<IssuedCredential, BrokerError>;

    /// Renew an active, non-revoked credential by `extension` from `now_unix`.
    fn renew(
        &mut self,
        credential_id: &str,
        extension: Duration,
        now_unix: u64,
    ) -> Result<IssuedCredential, BrokerError>;

    /// Validate that `credential_id` is active and authorized for
    /// `(environment, resource_id, action)` at `now_unix`.
    fn validate(
        &self,
        credential_id: &str,
        environment: Environment,
        resource_id: &str,
        action: &str,
        now_unix: u64,
    ) -> Result<(), BrokerError>;

    /// Immediately revoke `credential_id`.
    fn revoke(&mut self, credential_id: &str, now_unix: u64) -> Result<(), BrokerError>;

    /// Immediately revoke all active credentials in `environment`, returning the count revoked.
    fn revoke_environment(&mut self, environment: Environment, now_unix: u64) -> usize;

    /// Return `true` if `credential_id` exists and is neither revoked nor expired at `now_unix`.
    fn is_active(&self, credential_id: &str, now_unix: u64) -> bool;
}

struct StoredCredential {
    meta: CredentialMetadata,
    secret: Zeroizing<String>,
    secret_bytes: Zeroizing<Vec<u8>>,
}

/// In-memory JIT credential broker with isolated per-environment credential stores.
#[derive(Default)]
pub struct InMemoryCredentialBroker {
    config: BrokerConfig,
    /// Separate maps per environment to enforce strict staging-vs-production isolation.
    stores: HashMap<Environment, HashMap<String, StoredCredential>>,
    /// Index from credential_id -> environment for O(1) lookup without cross-env leakage.
    env_index: HashMap<String, Environment>,
    audit_log: Vec<BrokerAuditEvent>,
    next_seq: u64,
}

impl InMemoryCredentialBroker {
    /// Create a broker with default TTL bounds (`1s` .. `3600s`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_config(BrokerConfig::default())
    }

    /// Create a broker with custom TTL bounds.
    #[must_use]
    pub fn with_config(config: BrokerConfig) -> Self {
        Self {
            config,
            stores: HashMap::new(),
            env_index: HashMap::new(),
            audit_log: Vec::new(),
            next_seq: 0,
        }
    }

    /// Return non-secret metadata for all credentials in `environment`.
    #[must_use]
    pub fn list_environment(&self, environment: Environment) -> Vec<CredentialMetadata> {
        let mut out: Vec<CredentialMetadata> = self
            .stores
            .get(&environment)
            .map(|m| m.values().map(|c| c.meta.clone()).collect())
            .unwrap_or_default();
        out.sort_by(|a, b| a.credential_id.cmp(&b.credential_id));
        out
    }

    /// Return the immutable broker audit log (contains no secrets).
    #[must_use]
    pub fn audit_log(&self) -> &[BrokerAuditEvent] {
        &self.audit_log
    }

    fn validate_ttl(&self, ttl: Duration) -> Result<(), BrokerError> {
        if ttl < self.config.min_ttl || ttl > self.config.max_ttl {
            return Err(BrokerError::InvalidTtl {
                ttl_secs: ttl.as_secs(),
                min_secs: self.config.min_ttl.as_secs(),
                max_secs: self.config.max_ttl.as_secs(),
            });
        }
        Ok(())
    }

    fn generate_secret(env: Environment) -> (Zeroizing<String>, Zeroizing<Vec<u8>>) {
        let raw_bytes = aead::generate_key();
        let hex = encode_hex(raw_bytes.as_slice());
        let token = Zeroizing::new(format!("dais_jit_{}_{}", env.short_tag(), hex));
        let bytes = Zeroizing::new(raw_bytes.to_vec());
        (token, bytes)
    }

    fn record(
        &mut self,
        credential_id: &str,
        environment: Environment,
        resource_id: &str,
        action: &str,
        at_unix: u64,
    ) {
        self.audit_log.push(BrokerAuditEvent {
            credential_id: credential_id.to_string(),
            environment,
            resource_id: resource_id.to_string(),
            action: action.to_string(),
            at_unix,
        });
    }
}

impl CredentialBroker for InMemoryCredentialBroker {
    fn issue(
        &mut self,
        scope: CredentialScope,
        now_unix: u64,
    ) -> Result<IssuedCredential, BrokerError> {
        if scope.resource_id.trim().is_empty() {
            return Err(BrokerError::EmptyResourceId);
        }
        if scope.allowed_actions.is_empty()
            || scope.allowed_actions.iter().any(|a| a.trim().is_empty())
        {
            return Err(BrokerError::EmptyAllowedActions);
        }
        self.validate_ttl(scope.ttl)?;

        let expires_at = now_unix
            .checked_add(scope.ttl.as_secs())
            .ok_or(BrokerError::TimestampOverflow)?;

        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(BrokerError::TimestampOverflow)?;
        let credential_id = format!(
            "cred-{}-{:06}",
            scope.environment.short_tag(),
            self.next_seq
        );

        let (secret, secret_bytes) = Self::generate_secret(scope.environment);
        let meta = CredentialMetadata {
            credential_id: credential_id.clone(),
            scope: scope.clone(),
            issued_at: now_unix,
            expires_at,
            revoked: false,
            revoked_at: None,
        };

        let issued = IssuedCredential {
            credential_id: credential_id.clone(),
            scope: scope.clone(),
            secret: secret.as_str().to_string(),
            secret_bytes: secret_bytes.as_slice().to_vec(),
            issued_at: now_unix,
            expires_at,
            revoked: false,
        };

        self.stores.entry(scope.environment).or_default().insert(
            credential_id.clone(),
            StoredCredential {
                meta,
                secret,
                secret_bytes,
            },
        );
        self.env_index
            .insert(credential_id.clone(), scope.environment);
        self.record(
            &credential_id,
            scope.environment,
            &scope.resource_id,
            "issued",
            now_unix,
        );

        Ok(issued)
    }

    fn renew(
        &mut self,
        credential_id: &str,
        extension: Duration,
        now_unix: u64,
    ) -> Result<IssuedCredential, BrokerError> {
        self.validate_ttl(extension)?;

        let env = *self
            .env_index
            .get(credential_id)
            .ok_or_else(|| BrokerError::CredentialNotFound(credential_id.to_string()))?;

        let new_expires_at = now_unix
            .checked_add(extension.as_secs())
            .ok_or(BrokerError::TimestampOverflow)?;

        let (scope, issued) = {
            let env_store = self
                .stores
                .get_mut(&env)
                .ok_or_else(|| BrokerError::CredentialNotFound(credential_id.to_string()))?;
            let stored = env_store
                .get_mut(credential_id)
                .ok_or_else(|| BrokerError::CredentialNotFound(credential_id.to_string()))?;

            if stored.meta.revoked {
                return Err(BrokerError::CredentialRevoked(credential_id.to_string()));
            }
            if now_unix >= stored.meta.expires_at {
                return Err(BrokerError::CredentialExpired {
                    credential_id: credential_id.to_string(),
                    expires_at: stored.meta.expires_at,
                    now_unix,
                });
            }

            let (new_secret, new_secret_bytes) = Self::generate_secret(env);
            stored.meta.expires_at = new_expires_at;
            stored.secret = new_secret;
            stored.secret_bytes = new_secret_bytes;

            let issued = IssuedCredential {
                credential_id: stored.meta.credential_id.clone(),
                scope: stored.meta.scope.clone(),
                secret: stored.secret.as_str().to_string(),
                secret_bytes: stored.secret_bytes.as_slice().to_vec(),
                issued_at: stored.meta.issued_at,
                expires_at: stored.meta.expires_at,
                revoked: stored.meta.revoked,
            };
            (stored.meta.scope.clone(), issued)
        };

        self.record(credential_id, env, &scope.resource_id, "renewed", now_unix);
        Ok(issued)
    }

    fn validate(
        &self,
        credential_id: &str,
        environment: Environment,
        resource_id: &str,
        action: &str,
        now_unix: u64,
    ) -> Result<(), BrokerError> {
        let actual_env = *self
            .env_index
            .get(credential_id)
            .ok_or_else(|| BrokerError::CredentialNotFound(credential_id.to_string()))?;

        if actual_env != environment {
            return Err(BrokerError::EnvironmentMismatch {
                expected: environment,
                actual: actual_env,
            });
        }

        let stored = self
            .stores
            .get(&actual_env)
            .and_then(|m| m.get(credential_id))
            .ok_or_else(|| BrokerError::CredentialNotFound(credential_id.to_string()))?;

        if stored.meta.revoked {
            return Err(BrokerError::CredentialRevoked(credential_id.to_string()));
        }
        if now_unix >= stored.meta.expires_at {
            return Err(BrokerError::CredentialExpired {
                credential_id: credential_id.to_string(),
                expires_at: stored.meta.expires_at,
                now_unix,
            });
        }
        if stored.meta.scope.resource_id != resource_id {
            return Err(BrokerError::ResourceMismatch {
                expected: stored.meta.scope.resource_id.clone(),
                actual: resource_id.to_string(),
            });
        }
        if !stored
            .meta
            .scope
            .allowed_actions
            .iter()
            .any(|a| a == action)
        {
            return Err(BrokerError::UnauthorizedAction {
                credential_id: credential_id.to_string(),
                action: action.to_string(),
            });
        }

        Ok(())
    }

    fn revoke(&mut self, credential_id: &str, now_unix: u64) -> Result<(), BrokerError> {
        let env = *self
            .env_index
            .get(credential_id)
            .ok_or_else(|| BrokerError::CredentialNotFound(credential_id.to_string()))?;

        let resource_id = {
            let env_store = self
                .stores
                .get_mut(&env)
                .ok_or_else(|| BrokerError::CredentialNotFound(credential_id.to_string()))?;
            let stored = env_store
                .get_mut(credential_id)
                .ok_or_else(|| BrokerError::CredentialNotFound(credential_id.to_string()))?;

            stored.meta.revoked = true;
            stored.meta.revoked_at = Some(now_unix);
            stored.secret.zeroize();
            stored.secret_bytes.zeroize();
            stored.meta.scope.resource_id.clone()
        };

        self.record(credential_id, env, &resource_id, "revoked", now_unix);
        Ok(())
    }

    fn revoke_environment(&mut self, environment: Environment, now_unix: u64) -> usize {
        let mut revoked_items = Vec::new();
        if let Some(env_store) = self.stores.get_mut(&environment) {
            for stored in env_store.values_mut() {
                if !stored.meta.revoked {
                    stored.meta.revoked = true;
                    stored.meta.revoked_at = Some(now_unix);
                    stored.secret.zeroize();
                    stored.secret_bytes.zeroize();
                    revoked_items.push((
                        stored.meta.credential_id.clone(),
                        stored.meta.scope.resource_id.clone(),
                    ));
                }
            }
        }
        let count = revoked_items.len();
        for (cred_id, resource_id) in revoked_items {
            self.record(&cred_id, environment, &resource_id, "revoked", now_unix);
        }
        count
    }

    fn is_active(&self, credential_id: &str, now_unix: u64) -> bool {
        let Some(&env) = self.env_index.get(credential_id) else {
            return false;
        };
        let Some(stored) = self.stores.get(&env).and_then(|m| m.get(credential_id)) else {
            return false;
        };
        !stored.meta.revoked && now_unix < stored.meta.expires_at
    }
}

/// Redact a single secret string from `input` so secrets never leak into prompts, logs, or files.
#[must_use]
pub fn redact_secret(input: &str, secret: &str) -> String {
    if secret.is_empty() {
        return input.to_string();
    }
    input.replace(secret, REDACTED_PLACEHOLDER)
}

/// Redact all secrets belonging to `credentials` from `input`.
#[must_use]
pub fn redact_credentials(input: &str, credentials: &[&IssuedCredential]) -> String {
    let mut out = input.to_string();
    for cred in credentials {
        if !cred.secret.is_empty() {
            out = out.replace(&cred.secret, REDACTED_PLACEHOLDER);
        }
    }
    out
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn staging_scope(ttl_secs: u64) -> CredentialScope {
        CredentialScope {
            environment: Environment::Staging,
            resource_id: "db-orders-staging".to_string(),
            allowed_actions: vec!["select".to_string(), "insert".to_string()],
            ttl: Duration::from_secs(ttl_secs),
        }
    }

    fn prod_scope(ttl_secs: u64) -> CredentialScope {
        CredentialScope {
            environment: Environment::Production,
            resource_id: "db-orders-prod".to_string(),
            allowed_actions: vec!["select".to_string()],
            ttl: Duration::from_secs(ttl_secs),
        }
    }

    #[test]
    fn issues_credential_with_bounded_ttl_and_validates() {
        let mut broker = InMemoryCredentialBroker::new();
        let cred = broker.issue(staging_scope(120), 1_000).unwrap();

        assert_eq!(cred.issued_at, 1_000);
        assert_eq!(cred.expires_at, 1_120);
        assert!(!cred.revoked);
        assert!(cred.secret_str().starts_with("dais_jit_stg_"));
        assert_eq!(cred.secret_bytes().len(), 32);
        assert!(cred.is_active_at(1_050));
        assert!(!cred.is_active_at(1_120));

        assert!(broker
            .validate(
                &cred.credential_id,
                Environment::Staging,
                "db-orders-staging",
                "select",
                1_050
            )
            .is_ok());
        assert!(broker.is_active(&cred.credential_id, 1_050));
    }

    #[test]
    fn rejects_ttl_outside_bounds_and_invalid_scope() {
        let mut broker = InMemoryCredentialBroker::with_config(BrokerConfig {
            min_ttl: Duration::from_secs(10),
            max_ttl: Duration::from_secs(300),
        });

        assert!(matches!(
            broker.issue(staging_scope(5), 100),
            Err(BrokerError::InvalidTtl {
                ttl_secs: 5,
                min_secs: 10,
                max_secs: 300
            })
        ));
        assert!(matches!(
            broker.issue(staging_scope(301), 100),
            Err(BrokerError::InvalidTtl {
                ttl_secs: 301,
                min_secs: 10,
                max_secs: 300
            })
        ));

        let mut empty_res = staging_scope(60);
        empty_res.resource_id = "   ".to_string();
        assert_eq!(
            broker.issue(empty_res, 100).unwrap_err(),
            BrokerError::EmptyResourceId
        );

        let mut empty_actions = staging_scope(60);
        empty_actions.allowed_actions.clear();
        assert_eq!(
            broker.issue(empty_actions, 100).unwrap_err(),
            BrokerError::EmptyAllowedActions
        );
    }

    #[test]
    fn enforces_expiry_and_allows_renewal_before_expiry() {
        let mut broker = InMemoryCredentialBroker::new();
        let cred = broker.issue(staging_scope(60), 1_000).unwrap();
        let original_secret = cred.secret_str().to_string();

        // Renew before expiry (at t=1040 for another 120s -> expires at 1160)
        let renewed = broker
            .renew(&cred.credential_id, Duration::from_secs(120), 1_040)
            .unwrap();
        assert_eq!(renewed.credential_id, cred.credential_id);
        assert_eq!(renewed.expires_at, 1_160);
        assert_ne!(renewed.secret_str(), original_secret);

        // Still valid at 1100 (past original 1060 expiry)
        assert!(broker
            .validate(
                &cred.credential_id,
                Environment::Staging,
                "db-orders-staging",
                "insert",
                1_100
            )
            .is_ok());

        // Expired at 1160
        assert!(!broker.is_active(&cred.credential_id, 1_160));
        assert!(matches!(
            broker.validate(
                &cred.credential_id,
                Environment::Staging,
                "db-orders-staging",
                "select",
                1_160
            ),
            Err(BrokerError::CredentialExpired { .. })
        ));
        assert!(matches!(
            broker.renew(&cred.credential_id, Duration::from_secs(60), 1_160),
            Err(BrokerError::CredentialExpired { .. })
        ));
    }

    #[test]
    fn immediate_revocation_blocks_validation_and_renewal() {
        let mut broker = InMemoryCredentialBroker::new();
        let cred = broker.issue(prod_scope(300), 2_000).unwrap();

        broker.revoke(&cred.credential_id, 2_010).unwrap();
        assert!(!broker.is_active(&cred.credential_id, 2_010));

        assert_eq!(
            broker.validate(
                &cred.credential_id,
                Environment::Production,
                "db-orders-prod",
                "select",
                2_011
            ),
            Err(BrokerError::CredentialRevoked(cred.credential_id.clone()))
        );
        assert!(matches!(
            broker.renew(&cred.credential_id, Duration::from_secs(60), 2_011),
            Err(BrokerError::CredentialRevoked(_))
        ));
    }

    #[test]
    fn enforces_staging_vs_production_isolation() {
        let mut broker = InMemoryCredentialBroker::new();
        let stg = broker.issue(staging_scope(120), 100).unwrap();
        let prd = broker.issue(prod_scope(120), 100).unwrap();

        // Staging credential cannot be used in Production
        assert_eq!(
            broker.validate(
                &stg.credential_id,
                Environment::Production,
                "db-orders-staging",
                "select",
                110
            ),
            Err(BrokerError::EnvironmentMismatch {
                expected: Environment::Production,
                actual: Environment::Staging,
            })
        );

        // Production credential cannot be used in Staging
        assert_eq!(
            broker.validate(
                &prd.credential_id,
                Environment::Staging,
                "db-orders-prod",
                "select",
                110
            ),
            Err(BrokerError::EnvironmentMismatch {
                expected: Environment::Staging,
                actual: Environment::Production,
            })
        );

        // Environment-wide revocation only revokes that environment
        let revoked_count = broker.revoke_environment(Environment::Staging, 120);
        assert_eq!(revoked_count, 1);
        assert!(!broker.is_active(&stg.credential_id, 120));
        assert!(broker.is_active(&prd.credential_id, 120));
        assert_eq!(broker.list_environment(Environment::Staging).len(), 1);
        assert_eq!(broker.list_environment(Environment::Production).len(), 1);
    }

    #[test]
    fn enforces_resource_and_action_scope() {
        let mut broker = InMemoryCredentialBroker::new();
        let cred = broker.issue(prod_scope(120), 100).unwrap();

        assert!(matches!(
            broker.validate(
                &cred.credential_id,
                Environment::Production,
                "other-db",
                "select",
                110
            ),
            Err(BrokerError::ResourceMismatch { .. })
        ));
        assert!(matches!(
            broker.validate(
                &cred.credential_id,
                Environment::Production,
                "db-orders-prod",
                "delete",
                110
            ),
            Err(BrokerError::UnauthorizedAction { .. })
        ));
    }

    #[test]
    fn redacts_debug_output_and_prompt_log_strings() {
        let mut broker = InMemoryCredentialBroker::new();
        let stg = broker.issue(staging_scope(60), 100).unwrap();
        let prd = broker.issue(prod_scope(60), 100).unwrap();

        let debug_out = format!("{stg:?}");
        assert!(!debug_out.contains(stg.secret_str()));
        assert!(debug_out.contains("[REDACTED]"));

        let prompt = format!(
            "connect with token={} and backup={}",
            stg.secret_str(),
            prd.secret_str()
        );
        let sanitized = redact_credentials(&prompt, &[&stg, &prd]);
        assert!(!sanitized.contains(stg.secret_str()));
        assert!(!sanitized.contains(prd.secret_str()));
        assert_eq!(
            sanitized,
            format!("connect with token={REDACTED_PLACEHOLDER} and backup={REDACTED_PLACEHOLDER}")
        );

        let single_sanitized = stg.redact_in(&prompt);
        assert!(!single_sanitized.contains(stg.secret_str()));
        assert!(single_sanitized.contains(prd.secret_str()));
    }

    #[test]
    fn audit_log_records_lifecycle_without_secrets() {
        let mut broker = InMemoryCredentialBroker::new();
        let cred = broker.issue(staging_scope(60), 100).unwrap();
        let secret = cred.secret_str().to_string();
        broker
            .renew(&cred.credential_id, Duration::from_secs(60), 110)
            .unwrap();
        broker.revoke(&cred.credential_id, 120).unwrap();

        let log = broker.audit_log();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].action, "issued");
        assert_eq!(log[1].action, "renewed");
        assert_eq!(log[2].action, "revoked");

        let debug_log = format!("{log:?}");
        assert!(!debug_log.contains(&secret));
    }
}
