//! `dais init` wizard (`F-24`, `T-041`).

use std::fs;
use std::path::PathBuf;

use dais_capture::{discover_protected_tables, install_triggers};
use dais_core::DaisConfig;
use dais_hooks::{antigravity_hook_template, claude_code_hook_template, cursor_hook_template};
use dais_mcp::mcp_config_template;

/// Detected PostgreSQL hosting provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseProvider {
    /// Supabase managed PostgreSQL.
    Supabase,
    /// Neon serverless PostgreSQL.
    Neon,
    /// Amazon RDS for PostgreSQL.
    Rds,
    /// Local PostgreSQL instance.
    LocalPostgres,
    /// Generic / unknown PostgreSQL host.
    GenericPostgres,
}

impl DatabaseProvider {
    /// Human-readable provider label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Supabase => "Supabase",
            Self::Neon => "Neon",
            Self::Rds => "Amazon RDS",
            Self::LocalPostgres => "Local PostgreSQL",
            Self::GenericPostgres => "PostgreSQL",
        }
    }
}

/// Detects the PostgreSQL provider from a connection string (`F-24`).
#[must_use]
pub fn detect_provider(db_url: &str) -> DatabaseProvider {
    let lower = db_url.to_ascii_lowercase();
    if lower.contains(".supabase.co") || lower.contains("pooler.supabase.com") {
        DatabaseProvider::Supabase
    } else if lower.contains(".neon.tech") {
        DatabaseProvider::Neon
    } else if lower.contains(".rds.amazonaws.com") {
        DatabaseProvider::Rds
    } else if lower.contains("localhost") || lower.contains("127.0.0.1") {
        DatabaseProvider::LocalPostgres
    } else {
        DatabaseProvider::GenericPostgres
    }
}

/// Builds a valid `.dais.yaml` starting in **shadow mode** (`F-24`, `AGENTS.md` §6.3).
#[must_use]
pub fn build_default_dais_yaml(
    project: &str,
    env_name: &str,
    tables: &[String],
    retention_days: u32,
) -> String {
    let tables_yaml = if tables.is_empty() {
        "[\"*\"]".to_string()
    } else {
        let quoted: Vec<String> = tables.iter().map(|t| format!("\"{t}\"")).collect();
        format!("[{}]", quoted.join(", "))
    };

    format!(
        r#"version: 1
project: {project}
environments:
  {env_name}:
    database_url_env: DATABASE_URL_DIRECT
    mode: shadow
    protected_tables: {tables_yaml}
    rules:
      block: [truncate, delete_without_where, update_without_where, drop_database]
      hold: [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: {retention_days}
    agents_read_only_by_default: true
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: {retention_days}
  kms_key_env: DAIS_KMS_KEY_ID
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#
    )
}

/// Options for `dais init`.
#[derive(Debug, Clone)]
pub struct InitOptions {
    /// Target workspace directory.
    pub project_dir: PathBuf,
    /// Project name in `.dais.yaml`.
    pub project_name: String,
    /// Environment name (e.g. `production`).
    pub env_name: String,
    /// Protected tables (`*` or explicit list).
    pub tables: Vec<String>,
    /// Optional direct database URL (used for provider detection & trigger installation).
    pub db_url: Option<String>,
    /// Whether to connect and install `dais_capture` triggers.
    pub install_triggers: bool,
    /// Write Claude Code hook & skill files.
    pub configure_claude: bool,
    /// Write Cursor hook config.
    pub configure_cursor: bool,
    /// Write Antigravity hook config.
    pub configure_antigravity: bool,
    /// Write `.mcp.json` config.
    pub configure_mcp: bool,
    /// Preview actions without writing files or touching the DB.
    pub dry_run: bool,
}

/// Summary of artifacts created or planned by `dais init`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitResult {
    /// Detected database provider.
    pub provider: DatabaseProvider,
    /// Files written (or planned in `--dry-run`).
    pub files: Vec<PathBuf>,
    /// Tables where capture triggers were installed.
    pub triggers_installed: Vec<String>,
}

/// Runs `dais init` and writes `.dais.yaml`, hooks, and `.mcp.json` (`F-24`).
///
/// # Errors
/// Returns a human-readable error if config validation, file writes, or trigger installation fails.
pub async fn execute_init(opts: &InitOptions) -> Result<InitResult, String> {
    let provider = opts
        .db_url
        .as_deref()
        .map(detect_provider)
        .unwrap_or(DatabaseProvider::GenericPostgres);

    let yaml = build_default_dais_yaml(&opts.project_name, &opts.env_name, &opts.tables, 7);
    DaisConfig::from_yaml_str(&yaml).map_err(|e| format!("generated invalid .dais.yaml: {e}"))?;

    let mut files = Vec::new();
    let dais_yaml_path = opts.project_dir.join(".dais.yaml");
    files.push(dais_yaml_path.clone());

    let mcp_path = opts.project_dir.join(".mcp.json");
    if opts.configure_mcp {
        files.push(mcp_path.clone());
    }
    let claude_path = opts.project_dir.join(".claude").join("settings.json");
    if opts.configure_claude {
        files.push(claude_path.clone());
    }
    let cursor_path = opts.project_dir.join(".cursor").join("hooks.json");
    if opts.configure_cursor {
        files.push(cursor_path.clone());
    }
    let agy_path = opts.project_dir.join(".agents").join("hooks.json");
    if opts.configure_antigravity {
        files.push(agy_path.clone());
    }

    if !opts.dry_run {
        fs::create_dir_all(&opts.project_dir).map_err(|e| e.to_string())?;
        fs::write(&dais_yaml_path, yaml).map_err(|e| e.to_string())?;

        if opts.configure_mcp {
            let content =
                serde_json::to_string_pretty(&mcp_config_template()).map_err(|e| e.to_string())?;
            fs::write(&mcp_path, content).map_err(|e| e.to_string())?;
        }
        if opts.configure_claude {
            if let Some(parent) = claude_path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let content = serde_json::to_string_pretty(&claude_code_hook_template())
                .map_err(|e| e.to_string())?;
            fs::write(&claude_path, content).map_err(|e| e.to_string())?;
        }
        if opts.configure_cursor {
            if let Some(parent) = cursor_path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let content =
                serde_json::to_string_pretty(&cursor_hook_template()).map_err(|e| e.to_string())?;
            fs::write(&cursor_path, content).map_err(|e| e.to_string())?;
        }
        if opts.configure_antigravity {
            if let Some(parent) = agy_path.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            let content = serde_json::to_string_pretty(&antigravity_hook_template())
                .map_err(|e| e.to_string())?;
            fs::write(&agy_path, content).map_err(|e| e.to_string())?;
        }
    }

    let mut triggers_installed = Vec::new();
    if opts.install_triggers && !opts.dry_run {
        let db_url = opts.db_url.as_deref().ok_or_else(|| {
            "--install-triggers requires DAIS_DATABASE_URL or DATABASE_URL".to_string()
        })?;
        let (client, conn) = tokio_postgres::connect(db_url, tokio_postgres::NoTls)
            .await
            .map_err(|e| format!("failed to connect to PostgreSQL: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let targets = discover_protected_tables(&client, &opts.tables)
            .await
            .map_err(|e| format!("failed to discover protected tables: {e}"))?;

        install_triggers(&client, &targets)
            .await
            .map_err(|e| format!("failed to install capture triggers: {e}"))?;

        for target in targets {
            triggers_installed.push(format!("{}.{}", target.schema, target.table));
        }
    }

    Ok(InitResult {
        provider,
        files,
        triggers_installed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_supabase_neon_rds_and_local_providers() {
        assert_eq!(
            detect_provider("postgres://postgres:pw@db.xyz.supabase.co:5432/postgres"),
            DatabaseProvider::Supabase
        );
        assert_eq!(
            detect_provider(
                "postgres://neondb_owner:pw@ep-soft-river.us-east-2.aws.neon.tech/neondb"
            ),
            DatabaseProvider::Neon
        );
        assert_eq!(
            detect_provider("postgres://u:pw@mydb.12345.us-east-1.rds.amazonaws.com:5432/app"),
            DatabaseProvider::Rds
        );
        assert_eq!(
            detect_provider("postgres://postgres:pw@127.0.0.1:5432/app"),
            DatabaseProvider::LocalPostgres
        );
    }

    #[tokio::test]
    async fn init_writes_valid_shadow_config_hooks_and_mcp_files() {
        let dir = std::env::temp_dir().join(format!("dais-init-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let res = execute_init(&InitOptions {
            project_dir: dir.clone(),
            project_name: "supabase-demo".into(),
            env_name: "production".into(),
            tables: vec!["*".into()],
            db_url: Some("postgres://postgres:fake@db.demo.supabase.co:5432/postgres".into()),
            install_triggers: false,
            configure_claude: true,
            configure_cursor: true,
            configure_antigravity: true,
            configure_mcp: true,
            dry_run: false,
        })
        .await
        .unwrap();

        assert_eq!(res.provider, DatabaseProvider::Supabase);
        assert!(dir.join(".dais.yaml").exists());
        assert!(dir.join(".mcp.json").exists());
        assert!(dir.join(".claude/settings.json").exists());
        assert!(dir.join(".cursor/hooks.json").exists());
        assert!(dir.join(".agents/hooks.json").exists());

        let yaml = fs::read_to_string(dir.join(".dais.yaml")).unwrap();
        let cfg = DaisConfig::from_yaml_str(&yaml).unwrap();
        assert_eq!(cfg.environments["production"].mode, dais_core::Mode::Shadow);

        let _ = fs::remove_dir_all(&dir);
    }
}
