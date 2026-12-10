//! Local Security Intelligence Dashboard for DAIS (`v0.2.4`).
//!
//! Serves an embedded dark-mode web UI (`/`) and JSON API (`/api/snapshot`,
//! `/api/approvals`, `/api/approvals/<id>/approve`, `/api/approvals/<id>/reject`)
//! over loopback TCP with authentication, RBAC (`Admin`, `Approver`, `Auditor`),
//! and per-session CSRF protection.

pub mod auth;
mod html;
mod http;

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dais_approvals::{load_request_from_dir, ApprovalQueue, ApprovalStatus};
use dais_cbom::{CbomAsset, CbomDocument, CryptoPurpose, QuantumStatus};
use dais_risk::{assess_hndl, DataSensitivity, HndlInput, NetworkExposure};
use dais_scan::pqc::{scan_pqc_workspace, summarize_pqc_findings, PqcFinding};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpListener;

pub use auth::{
    generate_random_hex, AuthConfig, Principal, Role, Session, SessionStore, TokenEntry,
};
use http::{handle_connection, DashboardState};

/// Dashboard errors.
#[derive(Debug, Error)]
pub enum DashboardError {
    #[error("dashboard I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("dashboard JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configuration for [`serve_dashboard_with_config`].
#[derive(Debug, Clone)]
pub struct DashboardConfig {
    /// Workspace root scanned for PQC assets and CBOM generation.
    pub workspace_dir: PathBuf,
    /// Optional directory containing disk-persisted approval requests.
    pub approvals_dir: Option<PathBuf>,
    /// Optional live in-memory [`ApprovalQueue`] shared with the proxy.
    pub approval_queue: Option<Arc<ApprovalQueue>>,
    /// Authentication & RBAC token configuration.
    pub auth: AuthConfig,
}

impl DashboardConfig {
    /// Creates a configuration using environment-configured tokens or a generated
    /// ephemeral random `Admin` token if none are set.
    #[must_use]
    pub fn from_env(
        workspace_dir: PathBuf,
        approvals_dir: Option<PathBuf>,
        approval_queue: Option<Arc<ApprovalQueue>>,
    ) -> Self {
        Self {
            workspace_dir,
            approvals_dir,
            approval_queue,
            auth: AuthConfig::from_env_or_random(),
        }
    }
}

/// Summary snapshot rendered by the dashboard UI and `/api/snapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardSnapshot {
    pub workspace: String,
    pub total_assets: usize,
    pub vulnerable_assets: usize,
    pub quantum_readiness_pct: u8,
    pub critical_hndl_assets: usize,
    pub pending_approvals: usize,
    pub findings: Vec<PqcFinding>,
    pub cbom_json: String,
}

/// Build a [`DashboardSnapshot`] from the local workspace and optional approvals dir.
pub fn build_snapshot(workspace_dir: &Path, approvals_dir: Option<&Path>) -> DashboardSnapshot {
    let findings = scan_pqc_workspace(workspace_dir).unwrap_or_default();
    let summary = summarize_pqc_findings(&findings);

    let mut critical_hndl = 0usize;
    let mut cbom = CbomDocument::new(workspace_dir.display().to_string(), "2026-12-10T00:00:00Z");
    for (i, f) in findings.iter().enumerate() {
        let status = match f.quantum_status {
            dais_scan::pqc::QuantumStatus::QuantumSafe => QuantumStatus::QuantumSafe,
            dais_scan::pqc::QuantumStatus::QuantumWeakened => QuantumStatus::Weakened,
            dais_scan::pqc::QuantumStatus::NeedsReview => QuantumStatus::Unknown,
            dais_scan::pqc::QuantumStatus::QuantumVulnerable => QuantumStatus::Vulnerable,
        };
        let risk = assess_hndl(&HndlInput {
            quantum_status: status,
            data_sensitivity: DataSensitivity::Confidential,
            confidentiality_years: 10,
            network_exposure: NetworkExposure::InternalNetwork,
            auth_lifetime_years: 5,
        });
        if matches!(
            risk.priority,
            dais_risk::MigrationPriority::Critical | dais_risk::MigrationPriority::High
        ) {
            critical_hndl += 1;
        }
        cbom.add_asset(CbomAsset {
            id: format!("asset-{i:04}"),
            name: f.algorithm.clone(),
            algorithm: f.algorithm.clone(),
            key_size_bits: None,
            purpose: CryptoPurpose::Unknown,
            quantum_status: status,
            source_location: Some(format!("{}:{}", f.path.display(), f.line)),
            recommended_replacement: Some(f.recommended_replacement.clone()),
        });
    }

    let cbom_json = cbom
        .export_cyclonedx_json()
        .unwrap_or_else(|_| "{}".to_string());

    let total_assets = summary.total;
    let vulnerable_assets = summary.quantum_vulnerable;
    let readiness = if total_assets == 0 {
        100
    } else {
        let safe = total_assets.saturating_sub(vulnerable_assets);
        ((safe * 100) / total_assets) as u8
    };

    let pending_approvals = approvals_dir
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter_map(|e| {
                    e.path()
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .map(str::to_string)
                })
                .filter(|id| {
                    approvals_dir
                        .and_then(|d| load_request_from_dir(d, id).ok())
                        .is_some_and(|r| r.status == ApprovalStatus::Pending)
                })
                .count()
        })
        .unwrap_or(0);

    DashboardSnapshot {
        workspace: workspace_dir.display().to_string(),
        total_assets,
        vulnerable_assets,
        quantum_readiness_pct: readiness,
        critical_hndl_assets: critical_hndl,
        pending_approvals,
        findings,
        cbom_json,
    }
}

/// Render an embedded self-contained HTML5 security dashboard page.
#[must_use]
pub fn render_dashboard_html(snap: &DashboardSnapshot) -> String {
    html::render_dashboard_html_with_context(snap, &[], None, None)
}

/// Serve the local dashboard over HTTP until `shutdown` resolves.
///
/// Uses [`DashboardConfig::from_env`] for authentication and RBAC.
///
/// # Errors
/// Returns [`DashboardError::Io`] if binding `bind_addr` or accepting connections fails.
pub async fn serve_dashboard(
    bind_addr: &str,
    workspace_dir: PathBuf,
    approvals_dir: Option<PathBuf>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), DashboardError> {
    let config = DashboardConfig::from_env(workspace_dir, approvals_dir, None);
    serve_dashboard_with_config(bind_addr, config, shutdown).await
}

/// Serve the local dashboard with explicit [`DashboardConfig`] until `shutdown` resolves.
///
/// # Errors
/// Returns [`DashboardError::Io`] if binding `bind_addr` or accepting connections fails.
pub async fn serve_dashboard_with_config(
    bind_addr: &str,
    config: DashboardConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), DashboardError> {
    let listener = TcpListener::bind(bind_addr).await?;
    serve_dashboard_on_listener(listener, config, shutdown).await
}

/// Serve the dashboard on an already-bound [`TcpListener`] (useful for ephemeral port `127.0.0.1:0` tests).
///
/// # Errors
/// Returns [`DashboardError::Io`] if accepting a connection fails.
pub async fn serve_dashboard_on_listener(
    listener: TcpListener,
    config: DashboardConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), DashboardError> {
    let state = DashboardState {
        workspace_dir: config.workspace_dir,
        approvals_dir: config.approvals_dir,
        approval_queue: config.approval_queue,
        auth: config.auth,
        sessions: SessionStore::new(),
    };
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accept_res = listener.accept() => {
                let (stream, _) = accept_res?;
                let conn_state = state.clone();
                tokio::spawn(async move {
                    handle_connection(stream, conn_state).await;
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::Duration;

    use dais_approvals::{
        persist_request_to_dir, ApprovalOutcome, ApprovalRequest, NewApprovalRequest,
    };
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::sync::oneshot;

    fn test_auth_config() -> (AuthConfig, String, String, String) {
        let admin_tok = format!("test-fake-admin-{}", generate_random_hex(8));
        let approver_tok = format!("test-fake-approver-{}", generate_random_hex(8));
        let auditor_tok = format!("test-fake-auditor-{}", generate_random_hex(8));
        let auth = AuthConfig::with_tokens(vec![
            TokenEntry::new(admin_tok.clone(), "alice-admin", Role::Admin),
            TokenEntry::new(approver_tok.clone(), "bob-approver", Role::Approver),
            TokenEntry::new(auditor_tok.clone(), "carol-auditor", Role::Auditor),
        ]);
        (auth, admin_tok, approver_tok, auditor_tok)
    }

    async fn spawn_test_server(
        ws_dir: PathBuf,
        approvals_dir: Option<PathBuf>,
        approval_queue: Option<Arc<ApprovalQueue>>,
        auth: AuthConfig,
    ) -> (std::net::SocketAddr, oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel();
        let config = DashboardConfig {
            workspace_dir: ws_dir,
            approvals_dir,
            approval_queue,
            auth,
        };
        tokio::spawn(async move {
            let _ = serve_dashboard_on_listener(listener, config, async {
                let _ = rx.await;
            })
            .await;
        });
        (addr, tx)
    }

    struct RawHttpResponse {
        status: u16,
        headers: std::collections::HashMap<String, String>,
        body: String,
    }

    async fn send_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: &str,
    ) -> RawHttpResponse {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);

        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw);
        let (head, body_str) = text.split_once("\r\n\r\n").unwrap();
        let mut lines = head.split("\r\n");
        let status_line = lines.next().unwrap();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = std::collections::HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        RawHttpResponse {
            status,
            headers,
            body: body_str.to_string(),
        }
    }

    #[test]
    fn builds_snapshot_and_renders_html() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[dependencies]\ned25519-dalek = \"2\"\n",
        )
        .unwrap();

        let snap = build_snapshot(dir.path(), None);
        assert_eq!(snap.total_assets, 1);
        assert_eq!(snap.vulnerable_assets, 1);
        assert_eq!(snap.quantum_readiness_pct, 0);
        assert!(snap.cbom_json.contains("CycloneDX"));

        let html = render_dashboard_html(&snap);
        assert!(html.contains("DAIS Security Center"));
        assert!(html.contains("ed25519-dalek"));
    }

    #[test]
    fn debug_redacts_tokens_and_sessions() {
        let entry = TokenEntry::new("test-fake-secret-value", "alice", Role::Admin);
        let dbg = format!("{entry:?}");
        assert!(!dbg.contains("test-fake-secret-value"));
        assert!(dbg.contains("[REDACTED]"));

        let sess = Session {
            id: "test-fake-session-id".into(),
            principal: Principal {
                subject: "alice".into(),
                role: Role::Admin,
            },
            csrf_token: "test-fake-csrf-secret".into(),
        };
        let sess_dbg = format!("{sess:?}");
        assert!(!sess_dbg.contains("test-fake-session-id"));
        assert!(!sess_dbg.contains("test-fake-csrf-secret"));
        assert!(sess_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn html_escapes_approval_fields_and_hides_buttons_for_auditor() {
        let dir = tempdir().unwrap();
        let snap = build_snapshot(dir.path(), None);
        let req = ApprovalRequest {
            id: "apr_01".into(),
            created_at: "2026-12-10T00:00:00Z".into(),
            expires_at_unix: 9_999_999_999,
            actor_id: "<script>alert(1)</script>".into(),
            env_name: "prod".into(),
            rule: "mass_delete".into(),
            summary: "Deletes 10 rows from `users`".into(),
            estimated_rows: Some(10),
            tables: vec!["users".into()],
            sql_hash: "sha256:abc".into(),
            status: ApprovalStatus::Pending,
        };

        let approver_html = html::render_dashboard_html_with_context(
            &snap,
            std::slice::from_ref(&req),
            Some(&Principal {
                subject: "bob".into(),
                role: Role::Approver,
            }),
            Some("csrf-test-123"),
        );
        assert!(!approver_html.contains("<script>alert(1)</script>"));
        assert!(approver_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(approver_html.contains("btn-approve"));
        assert!(approver_html.contains("btn-reject"));
        assert!(approver_html.contains("csrf-test-123"));

        let auditor_html = html::render_dashboard_html_with_context(
            &snap,
            &[req],
            Some(&Principal {
                subject: "carol".into(),
                role: Role::Auditor,
            }),
            Some("csrf-test-456"),
        );
        assert!(!auditor_html.contains("class=\"btn-approve\""));
        assert!(!auditor_html.contains("class=\"btn-reject\""));
        assert!(auditor_html.contains("Read-only (Auditor)"));
    }

    #[tokio::test]
    async fn unauthenticated_requests_fail_closed_with_401() {
        let dir = tempdir().unwrap();
        let (auth, _, _, _) = test_auth_config();
        let (addr, shutdown) = spawn_test_server(dir.path().to_path_buf(), None, None, auth).await;

        let r_root = send_http(addr, "GET", "/", &[], "").await;
        assert_eq!(r_root.status, 401);
        assert!(r_root.body.contains("Sign In"));

        let r_snap = send_http(addr, "GET", "/api/snapshot", &[], "").await;
        assert_eq!(r_snap.status, 401);

        let r_apr = send_http(addr, "GET", "/api/approvals", &[], "").await;
        assert_eq!(r_apr.status, 401);

        let r_post = send_http(addr, "POST", "/api/approvals/apr_1/approve", &[], "{}").await;
        assert_eq!(r_post.status, 401);

        let r_bad_tok = send_http(
            addr,
            "GET",
            "/api/snapshot",
            &[("Authorization", "Bearer wrong-token")],
            "",
        )
        .await;
        assert_eq!(r_bad_tok.status, 401);

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn csrf_and_rbac_enforced_on_mutations_with_in_memory_queue() {
        let dir = tempdir().unwrap();
        let queue = Arc::new(ApprovalQueue::default());
        let req1 = queue
            .submit(
                NewApprovalRequest {
                    actor_id: "agent-1".into(),
                    env_name: "prod".into(),
                    rule: "mass_delete".into(),
                    summary: "Deletes 42 rows from `orders`".into(),
                    estimated_rows: Some(42),
                    tables: vec!["orders".into()],
                    sql_hash: "sha256:111".into(),
                },
                Duration::from_secs(30),
            )
            .await
            .unwrap();
        let req2 = queue
            .submit(
                NewApprovalRequest {
                    actor_id: "agent-2".into(),
                    env_name: "prod".into(),
                    rule: "drop_table".into(),
                    summary: "Drops table `temp_logs`".into(),
                    estimated_rows: None,
                    tables: vec!["temp_logs".into()],
                    sql_hash: "sha256:222".into(),
                },
                Duration::from_secs(30),
            )
            .await
            .unwrap();

        let (auth, admin_tok, approver_tok, auditor_tok) = test_auth_config();
        let (addr, shutdown) = spawn_test_server(
            dir.path().to_path_buf(),
            None,
            Some(Arc::clone(&queue)),
            auth,
        )
        .await;

        let admin_auth = format!("Bearer {admin_tok}");
        let approver_auth = format!("Bearer {approver_tok}");
        let auditor_auth = format!("Bearer {auditor_tok}");

        // 1. Auditor can read snapshot, approvals, and HTML, and HTML does not leak bearer token.
        let r_aud_html = send_http(addr, "GET", "/", &[("Authorization", &auditor_auth)], "").await;
        assert_eq!(r_aud_html.status, 200);
        assert!(!r_aud_html.body.contains(&auditor_tok));
        assert!(r_aud_html.body.contains("Read-only (Auditor)"));

        let r_aud_csrf = send_http(
            addr,
            "GET",
            "/api/auth/csrf",
            &[("Authorization", &auditor_auth)],
            "",
        )
        .await;
        assert_eq!(r_aud_csrf.status, 200);
        let aud_csrf_json: serde_json::Value = serde_json::from_str(&r_aud_csrf.body).unwrap();
        let aud_csrf = aud_csrf_json["csrf_token"].as_str().unwrap();

        // 2. Auditor cannot approve or reject even with valid CSRF token -> 403 Forbidden.
        let r_aud_approve = send_http(
            addr,
            "POST",
            &format!("/api/approvals/{}/approve", req1.id),
            &[("Authorization", &auditor_auth), ("X-CSRF-Token", aud_csrf)],
            "{}",
        )
        .await;
        assert_eq!(r_aud_approve.status, 403);
        assert_eq!(queue.list_pending().await.len(), 2);

        // 3. Approver without CSRF token -> 403 Forbidden.
        let r_no_csrf = send_http(
            addr,
            "POST",
            &format!("/api/approvals/{}/approve", req1.id),
            &[("Authorization", &approver_auth)],
            "{}",
        )
        .await;
        assert_eq!(r_no_csrf.status, 403);

        // 4. Approver with wrong CSRF token -> 403 Forbidden.
        let r_bad_csrf = send_http(
            addr,
            "POST",
            &format!("/api/approvals/{}/approve", req1.id),
            &[
                ("Authorization", &approver_auth),
                ("X-CSRF-Token", "wrong-csrf"),
            ],
            "{}",
        )
        .await;
        assert_eq!(r_bad_csrf.status, 403);

        // 5. Approver fetches CSRF token and approves req1 -> 200 OK & wakes waiter.
        let r_app_csrf = send_http(
            addr,
            "GET",
            "/api/auth/csrf",
            &[("Authorization", &approver_auth)],
            "",
        )
        .await;
        let app_csrf_json: serde_json::Value = serde_json::from_str(&r_app_csrf.body).unwrap();
        let app_csrf = app_csrf_json["csrf_token"].as_str().unwrap();

        let r_approve = send_http(
            addr,
            "POST",
            &format!("/api/approvals/{}/approve", req1.id),
            &[
                ("Authorization", &approver_auth),
                ("X-CSRF-Token", app_csrf),
            ],
            "{}",
        )
        .await;
        assert_eq!(r_approve.status, 200);
        let outcome1 = queue
            .wait_for_resolution(&req1.id, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(
            outcome1,
            ApprovalOutcome::Approved {
                approver: "bob-approver".into()
            }
        );

        // 6. Admin fetches CSRF token and rejects req2 with custom reason -> 200 OK.
        let r_adm_csrf = send_http(
            addr,
            "GET",
            "/api/auth/csrf",
            &[("Authorization", &admin_auth)],
            "",
        )
        .await;
        let adm_csrf_json: serde_json::Value = serde_json::from_str(&r_adm_csrf.body).unwrap();
        let adm_csrf = adm_csrf_json["csrf_token"].as_str().unwrap();

        let r_reject = send_http(
            addr,
            "POST",
            &format!("/api/approvals/{}/reject", req2.id),
            &[
                ("Authorization", &admin_auth),
                ("X-CSRF-Token", adm_csrf),
                ("Content-Type", "application/json"),
            ],
            r#"{"reason":"too risky during peak"}"#,
        )
        .await;
        assert_eq!(r_reject.status, 200);
        let outcome2 = queue
            .wait_for_resolution(&req2.id, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(
            outcome2,
            ApprovalOutcome::Rejected {
                actor: "alice-admin".into(),
                reason: "too risky during peak".into(),
            }
        );

        let _ = shutdown.send(());
    }

    #[tokio::test]
    async fn session_cookie_login_logout_and_disk_approvals_work() {
        let ws_dir = tempdir().unwrap();
        let apr_dir = tempdir().unwrap();

        let req = ApprovalRequest {
            id: "apr_disk_01".into(),
            created_at: "2026-12-10T00:00:00Z".into(),
            expires_at_unix: 9_999_999_999,
            actor_id: "claude".into(),
            env_name: "staging".into(),
            rule: "mass_update".into(),
            summary: "Updates 200 rows in `invoices`".into(),
            estimated_rows: Some(200),
            tables: vec!["invoices".into()],
            sql_hash: "sha256:999".into(),
            status: ApprovalStatus::Pending,
        };
        persist_request_to_dir(apr_dir.path(), &req).unwrap();

        let (auth, admin_tok, _, _) = test_auth_config();
        let (addr, shutdown) = spawn_test_server(
            ws_dir.path().to_path_buf(),
            Some(apr_dir.path().to_path_buf()),
            None,
            auth,
        )
        .await;

        // Login via JSON body -> receives HttpOnly session cookie + CSRF token.
        let login_body = serde_json::json!({ "token": admin_tok }).to_string();
        let r_login = send_http(
            addr,
            "POST",
            "/api/auth/login",
            &[("Content-Type", "application/json")],
            &login_body,
        )
        .await;
        assert_eq!(r_login.status, 200);
        let set_cookie = r_login.headers.get("set-cookie").unwrap();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        let cookie_kv = set_cookie.split(';').next().unwrap();
        let login_json: serde_json::Value = serde_json::from_str(&r_login.body).unwrap();
        let csrf = login_json["csrf_token"].as_str().unwrap();

        // Path traversal ID is rejected with 400 Bad Request.
        let r_trav = send_http(
            addr,
            "POST",
            "/api/approvals/../approve",
            &[("Cookie", cookie_kv), ("X-CSRF-Token", csrf)],
            "{}",
        )
        .await;
        assert_eq!(r_trav.status, 400);

        // Missing ID returns 404 Not Found.
        let r_missing = send_http(
            addr,
            "POST",
            "/api/approvals/apr_nonexistent/approve",
            &[("Cookie", cookie_kv), ("X-CSRF-Token", csrf)],
            "{}",
        )
        .await;
        assert_eq!(r_missing.status, 404);

        // Valid disk approval succeeds (200) and second attempt returns 409 Conflict.
        let r_ok = send_http(
            addr,
            "POST",
            "/api/approvals/apr_disk_01/approve",
            &[("Cookie", cookie_kv), ("X-CSRF-Token", csrf)],
            "{}",
        )
        .await;
        assert_eq!(r_ok.status, 200);
        let r_dup = send_http(
            addr,
            "POST",
            "/api/approvals/apr_disk_01/reject",
            &[("Cookie", cookie_kv), ("X-CSRF-Token", csrf)],
            "{}",
        )
        .await;
        assert_eq!(r_dup.status, 409);

        // Logout without CSRF fails with 403; with CSRF succeeds (200) and invalidates cookie.
        let r_logout_no_csrf = send_http(
            addr,
            "POST",
            "/api/auth/logout",
            &[("Cookie", cookie_kv)],
            "",
        )
        .await;
        assert_eq!(r_logout_no_csrf.status, 403);

        let r_logout = send_http(
            addr,
            "POST",
            "/api/auth/logout",
            &[("Cookie", cookie_kv), ("X-CSRF-Token", csrf)],
            "",
        )
        .await;
        assert_eq!(r_logout.status, 200);

        let r_after_logout =
            send_http(addr, "GET", "/api/snapshot", &[("Cookie", cookie_kv)], "").await;
        assert_eq!(r_after_logout.status, 401);

        let _ = shutdown.send(());
    }
}
