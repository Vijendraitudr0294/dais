//! Configuration structs and `.dais.yaml` loader with validation (F-25).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::DaisError;
use crate::types::Mode;

const SUPPORTED_CONFIG_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

fn default_mass_write_threshold() -> u64 {
    100
}

fn default_retention_days() -> u32 {
    7
}

/// Top-level `.dais.yaml` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaisConfig {
    /// Config format version (must be `1`).
    pub version: u32,
    /// Project identifier.
    pub project: String,
    /// Environment configurations keyed by name (e.g. `production`, `staging`).
    pub environments: BTreeMap<String, EnvironmentConfig>,
    /// Immutable recovery vault configuration.
    pub vault: VaultConfig,
    /// Receipt signing configuration.
    pub receipts: ReceiptsConfig,
}

/// Per-environment firewall and approval configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentConfig {
    /// Name of the environment variable holding the direct PostgreSQL URL.
    pub database_url_env: String,
    /// Enforcement mode (`shadow` or `enforce`). Defaults to `shadow`.
    #[serde(default)]
    pub mode: Mode,
    /// Tables protected by capture triggers (e.g. `["*"]` or `["public.customers"]`).
    pub protected_tables: Vec<String>,
    /// Delete firewall rule configuration.
    pub rules: RulesConfig,
    /// Whether agent identities are read-only unless explicitly allowed.
    #[serde(default = "default_true")]
    pub agents_read_only_by_default: bool,
    /// Approval channels.
    #[serde(default)]
    pub approvals: ApprovalsConfig,
}

/// Delete firewall rule configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesConfig {
    /// Rule IDs that immediately block matching statements.
    #[serde(default)]
    pub block: Vec<String>,
    /// Rule IDs that hold matching statements for human approval.
    #[serde(default)]
    pub hold: Vec<String>,
    /// Row-count threshold above which writes are held.
    #[serde(default = "default_mass_write_threshold")]
    pub mass_write_threshold_rows: u64,
    /// Days to retain soft-dropped tables in `dais_quarantine`.
    #[serde(default = "default_retention_days")]
    pub soft_drop_retention_days: u32,
}

/// Approval channel configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalsConfig {
    /// Enable terminal approvals (`dais approve` / `dais reject`).
    #[serde(default = "default_true")]
    pub terminal: bool,
    /// Optional environment variable holding the Slack webhook URL.
    #[serde(default)]
    pub slack_webhook_env: Option<String>,
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self {
            terminal: true,
            slack_webhook_env: None,
        }
    }
}

/// Supported vault storage backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultKind {
    /// S3-compatible object storage with Object Lock (AWS S3 or MinIO).
    S3,
}

/// Recovery vault configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultConfig {
    /// Storage backend kind.
    pub kind: VaultKind,
    /// Environment variable holding the vault bucket name.
    pub bucket_env: String,
    /// Object-lock retention period in days.
    #[serde(default = "default_retention_days")]
    pub object_lock_days: u32,
    /// Environment variable holding the KMS key ID (for production).
    #[serde(default)]
    pub kms_key_env: Option<String>,
    /// Local key file path (for development only).
    #[serde(default)]
    pub local_key_file: Option<String>,
}

/// Receipt signing configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptsConfig {
    /// Environment variable holding the Ed25519 receipt signing key.
    pub signing_key_env: String,
}

impl DaisConfig {
    /// Parse and validate a `.dais.yaml` configuration from a YAML string.
    pub fn from_yaml_str(yaml: &str) -> Result<Self, DaisError> {
        let cfg: Self = serde_yaml::from_str(yaml)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Read, parse, and validate a `.dais.yaml` file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, DaisError> {
        let path_ref = path.as_ref();
        let contents = fs::read_to_string(path_ref).map_err(|source| DaisError::ConfigIo {
            path: path_ref.to_path_buf(),
            source,
        })?;
        Self::from_yaml_str(&contents)
    }

    /// Validate semantic invariants on the configuration.
    pub fn validate(&self) -> Result<(), DaisError> {
        if self.version != SUPPORTED_CONFIG_VERSION {
            return Err(DaisError::ConfigValidation(format!(
                "unsupported config version {}; expected {}",
                self.version, SUPPORTED_CONFIG_VERSION
            )));
        }
        if self.project.trim().is_empty() {
            return Err(DaisError::ConfigValidation(
                "project name must not be empty; set 'project: <name>' in .dais.yaml".into(),
            ));
        }
        if self.environments.is_empty() {
            return Err(DaisError::ConfigValidation(
                "at least one environment must be configured under 'environments'".into(),
            ));
        }

        for (env_name, env) in &self.environments {
            validate_env_var_name(
                &format!("environments.{env_name}.database_url_env"),
                &env.database_url_env,
            )?;
            if env.protected_tables.is_empty() {
                return Err(DaisError::ConfigValidation(format!(
                    "environments.{env_name}.protected_tables must not be empty (use [\"*\"] to protect all tables)"
                )));
            }
            if env.rules.mass_write_threshold_rows == 0 {
                return Err(DaisError::ConfigValidation(format!(
                    "environments.{env_name}.rules.mass_write_threshold_rows must be greater than 0"
                )));
            }
            if env.rules.soft_drop_retention_days == 0 {
                return Err(DaisError::ConfigValidation(format!(
                    "environments.{env_name}.rules.soft_drop_retention_days must be greater than 0"
                )));
            }
            if let Some(slack_env) = &env.approvals.slack_webhook_env {
                validate_env_var_name(
                    &format!("environments.{env_name}.approvals.slack_webhook_env"),
                    slack_env,
                )?;
            }
        }

        validate_env_var_name("vault.bucket_env", &self.vault.bucket_env)?;
        if self.vault.object_lock_days == 0 {
            return Err(DaisError::ConfigValidation(
                "vault.object_lock_days must be greater than 0".into(),
            ));
        }

        let has_kms = self
            .vault
            .kms_key_env
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_local_key = self
            .vault
            .local_key_file
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        if !has_kms && !has_local_key {
            return Err(DaisError::ConfigValidation(
                "vault must specify either 'kms_key_env' or 'local_key_file' (dev only)".into(),
            ));
        }
        if let Some(kms_env) = &self.vault.kms_key_env {
            validate_env_var_name("vault.kms_key_env", kms_env)?;
        }

        validate_env_var_name("receipts.signing_key_env", &self.receipts.signing_key_env)?;

        Ok(())
    }
}

fn validate_env_var_name(field: &str, value: &str) -> Result<(), DaisError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(DaisError::ConfigValidation(format!(
            "{field} must not be empty; provide an environment variable name"
        )));
    }
    if trimmed.contains("://") || trimmed.contains('=') || trimmed.contains(char::is_whitespace) {
        return Err(DaisError::ConfigValidation(format!(
            "{field} must be an environment variable name (not a literal URL or secret)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARCH_EXAMPLE_YAML: &str = r#"
version: 1
project: my-app
environments:
  production:
    database_url_env: DATABASE_URL_DIRECT
    mode: shadow
    protected_tables: ["*"]
    rules:
      block: [truncate, delete_without_where, update_without_where, drop_database]
      hold:  [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: true
    approvals:
      terminal: true
      slack_webhook_env: DAIS_SLACK_WEBHOOK
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  kms_key_env: DAIS_KMS_KEY_ID
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#;

    #[test]
    fn loads_architecture_example_config() {
        let cfg = DaisConfig::from_yaml_str(ARCH_EXAMPLE_YAML).expect("example config is valid");
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.project, "my-app");
        let prod = cfg.environments.get("production").expect("production env");
        assert_eq!(prod.mode, Mode::Shadow);
        assert_eq!(prod.database_url_env, "DATABASE_URL_DIRECT");
        assert_eq!(prod.protected_tables, vec!["*"]);
        assert_eq!(prod.rules.mass_write_threshold_rows, 100);
        assert_eq!(prod.rules.soft_drop_retention_days, 7);
        assert!(prod.agents_read_only_by_default);
        assert!(prod.approvals.terminal);
        assert_eq!(
            prod.approvals.slack_webhook_env.as_deref(),
            Some("DAIS_SLACK_WEBHOOK")
        );
        assert_eq!(cfg.vault.kind, VaultKind::S3);
        assert_eq!(cfg.vault.object_lock_days, 7);
        assert_eq!(cfg.receipts.signing_key_env, "DAIS_RECEIPT_KEY");
    }

    #[test]
    fn rejects_wrong_version() {
        let yaml = ARCH_EXAMPLE_YAML.replace("version: 1", "version: 2");
        let err = DaisConfig::from_yaml_str(&yaml).unwrap_err();
        assert!(err.to_string().contains("unsupported config version 2"));
    }

    #[test]
    fn rejects_literal_database_url_instead_of_env_var() {
        let yaml = ARCH_EXAMPLE_YAML.replace(
            "database_url_env: DATABASE_URL_DIRECT",
            "database_url_env: postgres://user:pass@localhost/db",
        );
        let err = DaisConfig::from_yaml_str(&yaml).unwrap_err();
        assert!(err.to_string().contains("environment variable name"));
    }

    #[test]
    fn rejects_missing_vault_key_config() {
        let yaml = ARCH_EXAMPLE_YAML.replace("  kms_key_env: DAIS_KMS_KEY_ID\n", "");
        let err = DaisConfig::from_yaml_str(&yaml).unwrap_err();
        assert!(err.to_string().contains("kms_key_env"));
    }

    #[test]
    fn rejects_zero_mass_write_threshold() {
        let yaml = ARCH_EXAMPLE_YAML.replace(
            "mass_write_threshold_rows: 100",
            "mass_write_threshold_rows: 0",
        );
        let err = DaisConfig::from_yaml_str(&yaml).unwrap_err();
        assert!(err
            .to_string()
            .contains("mass_write_threshold_rows must be greater than 0"));
    }
}
