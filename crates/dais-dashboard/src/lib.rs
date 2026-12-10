//! Local Security Intelligence Dashboard for DAIS (`v0.2.4`).
//!
//! Serves an embedded dark-mode web UI (`/`) and JSON API (`/api/snapshot`) over
//! loopback TCP without requiring Node.js or external telemetry.

use std::future::Future;
use std::path::{Path, PathBuf};

use dais_approvals::{load_request_from_dir, ApprovalStatus};
use dais_cbom::{CbomAsset, CbomDocument, CryptoPurpose, QuantumStatus};
use dais_risk::{assess_hndl, DataSensitivity, HndlInput, NetworkExposure};
use dais_scan::pqc::{scan_pqc_workspace, summarize_pqc_findings, PqcFinding};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Dashboard errors.
#[derive(Debug, Error)]
pub enum DashboardError {
    #[error("dashboard I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("dashboard JSON error: {0}")]
    Json(#[from] serde_json::Error),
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
    let mut rows = String::new();
    for f in snap.findings.iter().take(100) {
        let path = html_escape(&f.path.display().to_string());
        let alg = html_escape(&f.algorithm);
        let repl = html_escape(&f.recommended_replacement);
        rows.push_str(&format!(
            "<tr><td>{path}:{}</td><td><code>{alg}</code></td><td>{:?}</td><td>{repl}</td></tr>",
            f.line, f.quantum_status
        ));
    }
    if rows.is_empty() {
        rows.push_str(
            "<tr><td colspan=\"4\">No quantum-vulnerable assets detected in workspace.</td></tr>",
        );
    }

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>DAIS Security Center</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0B1120; color: #E2E8F0; margin: 0; padding: 24px; }}
  h1 {{ margin: 0 0 8px; color: #38BDF8; }}
  .sub {{ color: #94A3B8; margin-bottom: 24px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }}
  .card {{ background: #1E293B; border: 1px solid #334155; border-radius: 10px; padding: 16px; }}
  .num {{ font-size: 28px; font-weight: 700; color: #34D399; }}
  .warn {{ color: #FBBF24; }}
  table {{ width: 100%; border-collapse: collapse; background: #1E293B; border-radius: 10px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; font-size: 14px; }}
  th {{ background: #0F172A; color: #94A3B8; }}
  code {{ color: #38BDF8; }}
</style>
</head>
<body>
  <h1>DAIS Security Center</h1>
  <div class="sub">Workspace: {ws} | <a href="/api/snapshot" style="color:#38BDF8">JSON API</a></div>
  <div class="grid">
    <div class="card"><div>Quantum Readiness</div><div class="num">{ready}%</div></div>
    <div class="card"><div>Crypto Assets Found</div><div class="num">{total}</div></div>
    <div class="card"><div>Quantum-Vulnerable</div><div class="num warn">{vuln}</div></div>
    <div class="card"><div>High/Critical HNDL</div><div class="num warn">{hndl}</div></div>
    <div class="card"><div>Pending Approvals</div><div class="num">{pending}</div></div>
  </div>
  <table>
    <thead><tr><th>Location</th><th>Algorithm</th><th>Status</th><th>Recommended Replacement</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</body>
</html>"#,
        ws = html_escape(&snap.workspace),
        ready = snap.quantum_readiness_pct,
        total = snap.total_assets,
        vuln = snap.vulnerable_assets,
        hndl = snap.critical_hndl_assets,
        pending = snap.pending_approvals,
        rows = rows
    )
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// Serve the local dashboard over HTTP until `shutdown` resolves.
pub async fn serve_dashboard(
    bind_addr: &str,
    workspace_dir: PathBuf,
    approvals_dir: Option<PathBuf>,
    shutdown: impl Future<Output = ()>,
) -> Result<(), DashboardError> {
    let listener = TcpListener::bind(bind_addr).await?;
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accept_res = listener.accept() => {
                let (mut stream, _) = accept_res?;
                let ws = workspace_dir.clone();
                let app = approvals_dir.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/");
                    let snap = build_snapshot(&ws, app.as_deref());
                    let (ctype, body) = if path == "/api/snapshot" {
                        ("application/json", serde_json::to_string_pretty(&snap).unwrap_or_else(|_| "{}".into()))
                    } else {
                        ("text/html; charset=utf-8", render_dashboard_html(&snap))
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.flush().await;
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
    use tempfile::tempdir;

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
}
