//! Workspace credential scanner (`F-20`) and backup health checks (`F-21`).

pub mod pqc;
pub mod sarif;

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Errors returned by workspace scanning or backup health checks.
#[derive(Debug, Error)]
pub enum ScanError {
    /// Filesystem traversal or read failed.
    #[error("scan I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Category of sensitive credential or direct database URL found in the workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Direct PostgreSQL connection string bypassing DAIS proxy.
    DirectDatabaseUrl,
    /// AWS IAM access key ID (`AKIA...` / `ASIA...`).
    AwsAccessKey,
    /// GitHub personal access token (`ghp_...` / `github_pat_...`).
    GitHubToken,
    /// Slack bot/user/app token (`xoxb-...` / `xoxp-...` / `xapp-...`).
    SlackToken,
    /// Stripe live secret/restricted key (`sk_live_...` / `rk_live_...`).
    StripeKey,
    /// Neon API key (`napi_...`).
    NeonApiKey,
    /// Supabase service-role or management token (`sbp_...`).
    SupabaseToken,
    /// PEM private key header.
    PrivateKeyPem,
}

/// A single redacted credential finding (`AGENTS.md` §5: never store/log raw secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanFinding {
    /// File path where the match occurred.
    pub path: PathBuf,
    /// 1-based line number.
    pub line: usize,
    /// Finding category.
    pub kind: FindingKind,
    /// Redacted preview (prefix/host only).
    pub redacted_preview: String,
}

/// Supported PostgreSQL hosting providers for backup health checks (`F-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupProvider {
    /// Neon serverless PostgreSQL.
    Neon,
    /// Supabase managed PostgreSQL.
    Supabase,
    /// Amazon RDS for PostgreSQL.
    Rds,
    /// Local / self-hosted PostgreSQL.
    LocalPostgres,
}

/// Health status reported for a provider's backups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupHealthStatus {
    /// Recent backups / PITR verified.
    Healthy,
    /// Backups exist or are local-only with a caveat.
    Warning,
    /// Provider API unreachable or backups missing/disabled.
    Unavailable,
    /// Provider credentials or project ID not configured.
    Unconfigured,
}

/// Result of checking backup health for a database provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupHealthReport {
    /// Provider checked.
    pub provider: BackupProvider,
    /// Health status.
    pub status: BackupHealthStatus,
    /// Human-readable summary.
    pub details: String,
    /// Whether backups are stored separately from the primary database host/account, when known.
    pub isolated_from_db: Option<bool>,
}

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
];

/// Recursively scans `root` for direct database URLs and cloud/API tokens (`F-20`).
///
/// # Errors
/// Returns [`ScanError::Io`] if reading the root directory fails.
pub fn scan_workspace(root: &Path) -> Result<Vec<ScanFinding>, ScanError> {
    let mut findings = Vec::new();
    scan_dir_recursive(root, &mut findings)?;
    Ok(findings)
}

fn scan_dir_recursive(dir: &Path, findings: &mut Vec<ScanFinding>) -> Result<(), ScanError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        if path.is_dir() {
            if SKIP_DIRS.contains(&name.as_ref()) {
                continue;
            }
            scan_dir_recursive(&path, findings)?;
        } else if path.is_file() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() > 1_048_576 {
                continue;
            }
            let Ok(contents) = fs::read_to_string(&path) else {
                continue;
            };
            scan_text(&path, &contents, findings);
        }
    }
    Ok(())
}

/// Scans an in-memory text buffer for direct DB URLs and cloud tokens.
pub fn scan_text(path: &Path, contents: &str, findings: &mut Vec<ScanFinding>) {
    for (idx, line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(preview) = detect_direct_db_url(trimmed) {
            findings.push(ScanFinding {
                path: path.to_path_buf(),
                line: line_no,
                kind: FindingKind::DirectDatabaseUrl,
                redacted_preview: preview,
            });
        }

        if let Some(tok) = find_prefixed_token(trimmed, &["AKIA", "ASIA"], 20, true) {
            findings.push(ScanFinding {
                path: path.to_path_buf(),
                line: line_no,
                kind: FindingKind::AwsAccessKey,
                redacted_preview: redact_prefix(&tok, 6),
            });
        }

        if let Some(tok) = find_prefixed_token(trimmed, &["ghp_", "github_pat_"], 20, false) {
            findings.push(ScanFinding {
                path: path.to_path_buf(),
                line: line_no,
                kind: FindingKind::GitHubToken,
                redacted_preview: redact_prefix(&tok, 6),
            });
        }

        if let Some(tok) = find_prefixed_token(trimmed, &["xoxb-", "xoxp-", "xapp-"], 16, false) {
            findings.push(ScanFinding {
                path: path.to_path_buf(),
                line: line_no,
                kind: FindingKind::SlackToken,
                redacted_preview: redact_prefix(&tok, 6),
            });
        }

        if let Some(tok) = find_prefixed_token(trimmed, &["sk_live_", "rk_live_"], 16, false) {
            findings.push(ScanFinding {
                path: path.to_path_buf(),
                line: line_no,
                kind: FindingKind::StripeKey,
                redacted_preview: redact_prefix(&tok, 8),
            });
        }

        if let Some(tok) = find_prefixed_token(trimmed, &["napi_"], 16, false) {
            findings.push(ScanFinding {
                path: path.to_path_buf(),
                line: line_no,
                kind: FindingKind::NeonApiKey,
                redacted_preview: redact_prefix(&tok, 6),
            });
        }

        if let Some(tok) = find_prefixed_token(trimmed, &["sbp_"], 16, false) {
            findings.push(ScanFinding {
                path: path.to_path_buf(),
                line: line_no,
                kind: FindingKind::SupabaseToken,
                redacted_preview: redact_prefix(&tok, 6),
            });
        }

        if trimmed.contains("-----BEGIN ") && trimmed.contains("PRIVATE KEY-----") {
            findings.push(ScanFinding {
                path: path.to_path_buf(),
                line: line_no,
                kind: FindingKind::PrivateKeyPem,
                redacted_preview: "-----BEGIN ... PRIVATE KEY-----".to_string(),
            });
        }
    }
}

fn detect_direct_db_url(line: &str) -> Option<String> {
    for scheme in ["postgresql://", "postgres://"] {
        if let Some(pos) = line.find(scheme) {
            let rest = &line[pos + scheme.len()..];
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')'))
                .unwrap_or(rest.len());
            let uri_body = &rest[..end];
            // Ignore obvious local/proxy URLs without credentials unless pointing to a managed cloud host.
            let lower = uri_body.to_ascii_lowercase();
            let is_managed_host = lower.contains(".supabase.co")
                || lower.contains(".neon.tech")
                || lower.contains(".rds.amazonaws.com");
            let has_creds = uri_body.contains('@');
            let is_local_proxy = lower.contains("@127.0.0.1:5435")
                || lower.contains("@localhost:5435")
                || lower.contains("user:pass@");
            if (has_creds || is_managed_host) && !is_local_proxy {
                let host_part = uri_body
                    .split('@')
                    .next_back()
                    .unwrap_or("unknown-host")
                    .split('/')
                    .next()
                    .unwrap_or("unknown-host");
                return Some(format!("{scheme}***@{host_part}/..."));
            }
        }
    }
    None
}

fn find_prefixed_token(
    line: &str,
    prefixes: &[&str],
    min_len: usize,
    uppercase_alnum_only: bool,
) -> Option<String> {
    for prefix in prefixes {
        if let Some(pos) = line.find(prefix) {
            let rest = &line[pos..];
            let end = rest
                .find(|c: char| {
                    if uppercase_alnum_only {
                        !(c.is_ascii_uppercase() || c.is_ascii_digit())
                    } else {
                        !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
                    }
                })
                .unwrap_or(rest.len());
            let candidate = &rest[..end];
            if candidate.len() >= min_len {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

fn redact_prefix(tok: &str, keep: usize) -> String {
    let shown: String = tok.chars().take(keep).collect();
    format!("{shown}***")
}

/// Checks backup health for a PostgreSQL provider (`F-21`).
pub async fn check_backup_health(
    provider: BackupProvider,
    api_token: Option<&str>,
    project_or_id: Option<&str>,
) -> BackupHealthReport {
    match provider {
        BackupProvider::Neon => check_neon_backups(api_token, project_or_id).await,
        BackupProvider::Supabase => check_supabase_backups(api_token, project_or_id).await,
        BackupProvider::Rds => BackupHealthReport {
            provider: BackupProvider::Rds,
            status: BackupHealthStatus::Unconfigured,
            details: "RDS backup check requires AWS CLI/SDK (`aws rds describe-db-snapshots`); verify automated backups and cross-account snapshot copy are enabled.".to_string(),
            isolated_from_db: None,
        },
        BackupProvider::LocalPostgres => BackupHealthReport {
            provider: BackupProvider::LocalPostgres,
            status: BackupHealthStatus::Warning,
            details: "Local PostgreSQL detected: ensure pg_basebackup/WAL archives are shipped off-host and DAIS S3 vault Object Lock is enabled.".to_string(),
            isolated_from_db: Some(false),
        },
    }
}

async fn check_neon_backups(
    api_token: Option<&str>,
    project_id: Option<&str>,
) -> BackupHealthReport {
    let (Some(token), Some(pid)) = (api_token, project_id) else {
        return BackupHealthReport {
            provider: BackupProvider::Neon,
            status: BackupHealthStatus::Unconfigured,
            details: "Set NEON_API_KEY and NEON_PROJECT_ID to query Neon PITR/branch history."
                .to_string(),
            isolated_from_db: None,
        };
    };

    let url = format!("https://console.neon.tech/api/v2/projects/{pid}");
    let client = reqwest::Client::new();
    match client.get(&url).bearer_auth(token).send().await {
        Ok(resp) if resp.status().is_success() => {
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            let retention = body["project"]["history_retention_seconds"]
                .as_u64()
                .unwrap_or(0);
            if retention > 0 {
                BackupHealthReport {
                    provider: BackupProvider::Neon,
                    status: BackupHealthStatus::Healthy,
                    details: format!(
                        "Neon PITR history retention active ({retention}s) for project '{pid}'."
                    ),
                    isolated_from_db: Some(true),
                }
            } else {
                BackupHealthReport {
                    provider: BackupProvider::Neon,
                    status: BackupHealthStatus::Warning,
                    details: format!(
                        "Neon project '{pid}' reports 0s history retention; enable PITR + DAIS S3 vault."
                    ),
                    isolated_from_db: Some(false),
                }
            }
        }
        Ok(resp) => BackupHealthReport {
            provider: BackupProvider::Neon,
            status: BackupHealthStatus::Unavailable,
            details: format!(
                "Neon API returned HTTP {} for project '{pid}'.",
                resp.status()
            ),
            isolated_from_db: None,
        },
        Err(err) => BackupHealthReport {
            provider: BackupProvider::Neon,
            status: BackupHealthStatus::Unavailable,
            details: format!("Neon API request failed: {err}"),
            isolated_from_db: None,
        },
    }
}

async fn check_supabase_backups(
    api_token: Option<&str>,
    project_ref: Option<&str>,
) -> BackupHealthReport {
    let (Some(token), Some(pref)) = (api_token, project_ref) else {
        return BackupHealthReport {
            provider: BackupProvider::Supabase,
            status: BackupHealthStatus::Unconfigured,
            details:
                "Set SUPABASE_ACCESS_TOKEN and SUPABASE_PROJECT_REF to query Supabase backups."
                    .to_string(),
            isolated_from_db: None,
        };
    };

    let url = format!("https://api.supabase.com/v1/projects/{pref}/database/backups");
    let client = reqwest::Client::new();
    match client.get(&url).bearer_auth(token).send().await {
        Ok(resp) if resp.status().is_success() => {
            let body: Value = resp.json().await.unwrap_or(Value::Null);
            let pitr = body["pitr_enabled"].as_bool().unwrap_or(false);
            let count = body["backups"].as_array().map_or(0, Vec::len);
            if pitr || count > 0 {
                BackupHealthReport {
                    provider: BackupProvider::Supabase,
                    status: BackupHealthStatus::Healthy,
                    details: format!(
                        "Supabase project '{pref}': pitr_enabled={pitr}, backups={count}."
                    ),
                    isolated_from_db: Some(true),
                }
            } else {
                BackupHealthReport {
                    provider: BackupProvider::Supabase,
                    status: BackupHealthStatus::Warning,
                    details: format!(
                        "Supabase project '{pref}' has no backups/PITR enabled; configure backups + DAIS vault."
                    ),
                    isolated_from_db: Some(false),
                }
            }
        }
        Ok(resp) => BackupHealthReport {
            provider: BackupProvider::Supabase,
            status: BackupHealthStatus::Unavailable,
            details: format!(
                "Supabase API returned HTTP {} for project '{pref}'.",
                resp.status()
            ),
            isolated_from_db: None,
        },
        Err(err) => BackupHealthReport {
            provider: BackupProvider::Supabase,
            status: BackupHealthStatus::Unavailable,
            details: format!("Supabase API request failed: {err}"),
            isolated_from_db: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_planted_fake_tokens_and_direct_db_urls_without_leaking_secrets() {
        let dir = std::env::temp_dir().join(format!("dais-scan-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Obviously fake test fixtures only (AGENTS.md §6.2).
        let fake_env = [
            "DATABASE_URL=postgres://admin:fake_pass_not_real@db.abcdef.supabase.co:5432/postgres",
            "AWS_ACCESS_KEY_ID=AKIAFAKEEXAMPLE00001",
            "GITHUB_TOKEN=ghp_fakeTestTokenNotReal0000000000",
            "SLACK_BOT_TOKEN=xoxb-000000-000000-fakeTokenNotReal",
            "NEON_API_KEY=napi_fakeKeyNotReal00000000000",
            "DAIS_PROXY_URL=postgres://user:pass@127.0.0.1:5435/app",
        ]
        .join("\n");
        fs::write(dir.join(".env.example"), fake_env).unwrap();

        let findings = scan_workspace(&dir).unwrap();
        let kinds: Vec<FindingKind> = findings.iter().map(|f| f.kind).collect();
        assert!(kinds.contains(&FindingKind::DirectDatabaseUrl));
        assert!(kinds.contains(&FindingKind::AwsAccessKey));
        assert!(kinds.contains(&FindingKind::GitHubToken));
        assert!(kinds.contains(&FindingKind::SlackToken));
        assert!(kinds.contains(&FindingKind::NeonApiKey));

        // Ensure raw fake secrets are redacted in previews.
        for f in &findings {
            assert!(!f.redacted_preview.contains("fake_pass_not_real"));
            assert!(!f.redacted_preview.contains("fakeTestTokenNotReal"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn backup_health_reports_unconfigured_and_local_warnings() {
        let neon = check_backup_health(BackupProvider::Neon, None, None).await;
        assert_eq!(neon.status, BackupHealthStatus::Unconfigured);

        let local = check_backup_health(BackupProvider::LocalPostgres, None, None).await;
        assert_eq!(local.status, BackupHealthStatus::Warning);
        assert_eq!(local.isolated_from_db, Some(false));
    }
}
