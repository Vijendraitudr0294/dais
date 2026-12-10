//! Self-contained HTML5 views for the DAIS Security Center dashboard.

use dais_approvals::{ApprovalRequest, ApprovalStatus};

use crate::auth::Principal;
use crate::DashboardSnapshot;

/// Escapes HTML special characters to prevent XSS in rendered templates.
#[must_use]
pub fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Renders the unauthenticated login page (served with HTTP 401).
#[must_use]
pub fn render_login_html(error_msg: Option<&str>) -> String {
    let err_block = match error_msg {
        Some(msg) if !msg.is_empty() => format!("<div class=\"err\">{}</div>", html_escape(msg)),
        _ => String::new(),
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>DAIS Security Center - Sign In</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0B1120; color: #E2E8F0; margin: 0; display: grid; place-items: center; min-height: 100vh; }}
  .box {{ background: #1E293B; border: 1px solid #334155; border-radius: 12px; padding: 28px; width: 100%; max-width: 400px; }}
  h1 {{ margin: 0 0 8px; color: #38BDF8; font-size: 22px; }}
  p {{ color: #94A3B8; font-size: 14px; margin: 0 0 20px; }}
  label {{ display: block; font-size: 13px; color: #CBD5E1; margin-bottom: 6px; }}
  input {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #475569; background: #0F172A; color: #E2E8F0; margin-bottom: 16px; }}
  button {{ width: 100%; padding: 10px 14px; border: 0; border-radius: 8px; background: #0284C7; color: #fff; font-weight: 600; cursor: pointer; }}
  button:hover {{ background: #0369A1; }}
  .err {{ background: #450A0A; border: 1px solid #DC2626; color: #FCA5A5; padding: 10px; border-radius: 8px; margin-bottom: 14px; font-size: 13px; }}
</style>
</head>
<body>
  <div class="box">
    <h1>DAIS Security Center</h1>
    <p>Authentication required. Enter your dashboard access token.</p>
    {err_block}
    <div id="login-err" class="err" style="display:none"></div>
    <form id="login-form">
      <label for="token">Access Token</label>
      <input id="token" name="token" type="password" autocomplete="off" required />
      <button type="submit">Sign In</button>
    </form>
  </div>
  <script>
    document.getElementById('login-form').addEventListener('submit', async (e) => {{
      e.preventDefault();
      const errEl = document.getElementById('login-err');
      errEl.style.display = 'none';
      const token = document.getElementById('token').value;
      const resp = await fetch('/api/auth/login', {{
        method: 'POST',
        headers: {{ 'Content-Type': 'application/json' }},
        body: JSON.stringify({{ token }})
      }});
      if (resp.ok) {{
        window.location.href = '/';
      }} else {{
        errEl.textContent = 'Invalid access token.';
        errEl.style.display = 'block';
      }}
    }});
  </script>
</body>
</html>"#
    )
}

/// Renders the full interactive dashboard HTML page with optional authenticated context.
#[must_use]
pub fn render_dashboard_html_with_context(
    snap: &DashboardSnapshot,
    approvals: &[ApprovalRequest],
    principal: Option<&Principal>,
    csrf_token: Option<&str>,
) -> String {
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

    let can_mutate = principal.is_some_and(|p| p.role.can_mutate());
    let mut approval_rows = String::new();
    for req in approvals.iter().take(100) {
        let id = html_escape(&req.id);
        let actor = html_escape(&req.actor_id);
        let env_name = html_escape(&req.env_name);
        let rule = html_escape(&req.rule);
        let summary = html_escape(&req.summary);
        let tables = html_escape(&req.tables.join(", "));
        let est_rows = req
            .estimated_rows
            .map_or_else(|| "-".to_string(), |n| n.to_string());
        let status_html = match &req.status {
            ApprovalStatus::Pending => "<span class=\"badge pending\">Pending</span>".to_string(),
            ApprovalStatus::Approved { approver, .. } => format!(
                "<span class=\"badge approved\">Approved by {}</span>",
                html_escape(approver)
            ),
            ApprovalStatus::Rejected { actor, reason, .. } => format!(
                "<span class=\"badge rejected\">Rejected by {}: {}</span>",
                html_escape(actor),
                html_escape(reason)
            ),
            ApprovalStatus::TimedOut { .. } => {
                "<span class=\"badge rejected\">Timed Out</span>".to_string()
            }
        };

        let action_html = if matches!(req.status, ApprovalStatus::Pending) {
            if can_mutate {
                format!(
                    "<div class=\"actions\">\
                     <button class=\"btn-approve\" data-id=\"{id}\" onclick=\"resolveApproval('{id}', 'approve')\">Approve</button>\
                     <input class=\"reason-input\" id=\"reason-{id}\" type=\"text\" placeholder=\"Rejection reason\" />\
                     <button class=\"btn-reject\" data-id=\"{id}\" onclick=\"resolveApproval('{id}', 'reject')\">Reject</button>\
                     </div>"
                )
            } else {
                "<span class=\"muted\">Read-only (Auditor)</span>".to_string()
            }
        } else {
            "<span class=\"muted\">Resolved</span>".to_string()
        };

        approval_rows.push_str(&format!(
            "<tr><td><code>{id}</code></td><td>{actor}</td><td>{env_name}</td><td>{rule}</td><td>{summary}</td><td>{tables}</td><td>{est_rows}</td><td>{status_html}</td><td>{action_html}</td></tr>"
        ));
    }
    if approval_rows.is_empty() {
        approval_rows.push_str("<tr><td colspan=\"9\">No approval requests in queue.</td></tr>");
    }

    let csrf_meta = csrf_token.map_or_else(String::new, |t| {
        format!(
            "<meta name=\"csrf-token\" content=\"{}\" />",
            html_escape(t)
        )
    });

    let auth_bar = match principal {
        Some(p) => format!(
            "<div class=\"auth-bar\">Signed in as <strong>{}</strong> (<code>{}</code>) \
             <button class=\"btn-logout\" onclick=\"logout()\">Sign Out</button></div>",
            html_escape(&p.subject),
            html_escape(p.role.as_str())
        ),
        None => String::new(),
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
{csrf_meta}
<title>DAIS Security Center</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0B1120; color: #E2E8F0; margin: 0; padding: 24px; }}
  .header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; margin-bottom: 8px; }}
  h1 {{ margin: 0; color: #38BDF8; }}
  h2 {{ margin: 28px 0 12px; color: #E2E8F0; font-size: 18px; }}
  .sub {{ color: #94A3B8; margin-bottom: 24px; }}
  .auth-bar {{ color: #CBD5E1; font-size: 14px; display: flex; align-items: center; gap: 10px; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 24px; }}
  .card {{ background: #1E293B; border: 1px solid #334155; border-radius: 10px; padding: 16px; }}
  .num {{ font-size: 28px; font-weight: 700; color: #34D399; }}
  .warn {{ color: #FBBF24; }}
  table {{ width: 100%; border-collapse: collapse; background: #1E293B; border-radius: 10px; overflow: hidden; margin-bottom: 24px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #334155; font-size: 14px; }}
  th {{ background: #0F172A; color: #94A3B8; }}
  code {{ color: #38BDF8; }}
  .actions {{ display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }}
  button {{ border: 0; border-radius: 6px; padding: 6px 10px; font-size: 12px; font-weight: 600; cursor: pointer; }}
  .btn-approve {{ background: #059669; color: #fff; }}
  .btn-reject {{ background: #DC2626; color: #fff; }}
  .btn-logout {{ background: #334155; color: #E2E8F0; }}
  .reason-input {{ background: #0F172A; border: 1px solid #475569; color: #E2E8F0; border-radius: 6px; padding: 5px 8px; font-size: 12px; width: 140px; }}
  .badge {{ padding: 3px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; }}
  .badge.pending {{ background: #78350F; color: #FDE68A; }}
  .badge.approved {{ background: #064E3B; color: #6EE7B7; }}
  .badge.rejected {{ background: #7F1D1D; color: #FCA5A5; }}
  .muted {{ color: #94A3B8; font-size: 12px; }}
  #action-msg {{ margin-bottom: 12px; font-size: 13px; color: #38BDF8; }}
</style>
</head>
<body>
  <div class="header">
    <h1>DAIS Security Center</h1>
    {auth_bar}
  </div>
  <div class="sub">Workspace: {ws} | <a href="/api/snapshot" style="color:#38BDF8">Snapshot JSON</a> | <a href="/api/approvals" style="color:#38BDF8">Approvals JSON</a></div>
  <div class="grid">
    <div class="card"><div>Quantum Readiness</div><div class="num">{ready}%</div></div>
    <div class="card"><div>Crypto Assets Found</div><div class="num">{total}</div></div>
    <div class="card"><div>Quantum-Vulnerable</div><div class="num warn">{vuln}</div></div>
    <div class="card"><div>High/Critical HNDL</div><div class="num warn">{hndl}</div></div>
    <div class="card"><div>Pending Approvals</div><div class="num">{pending}</div></div>
  </div>
  <h2>Approval Queue</h2>
  <div id="action-msg"></div>
  <table>
    <thead><tr><th>ID</th><th>Actor</th><th>Env</th><th>Rule</th><th>Summary</th><th>Tables</th><th>Rows</th><th>Status</th><th>Actions</th></tr></thead>
    <tbody>{approval_rows}</tbody>
  </table>
  <h2>Post-Quantum Cryptography Findings</h2>
  <table>
    <thead><tr><th>Location</th><th>Algorithm</th><th>Status</th><th>Recommended Replacement</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
  <script>
    function getCsrfToken() {{
      const meta = document.querySelector('meta[name="csrf-token"]');
      return meta ? meta.getAttribute('content') : '';
    }}
    async function resolveApproval(id, action) {{
      const msg = document.getElementById('action-msg');
      const reasonInput = document.getElementById('reason-' + id);
      const reason = reasonInput ? reasonInput.value : '';
      const payload = action === 'reject' ? {{ reason: reason || 'rejected via dashboard' }} : {{}};
      const resp = await fetch('/api/approvals/' + encodeURIComponent(id) + '/' + action, {{
        method: 'POST',
        headers: {{
          'Content-Type': 'application/json',
          'X-CSRF-Token': getCsrfToken()
        }},
        body: JSON.stringify(payload)
      }});
      if (resp.ok) {{
        window.location.reload();
      }} else {{
        const text = await resp.text();
        msg.textContent = 'Action failed (' + resp.status + '): ' + text;
      }}
    }}
    async function logout() {{
      await fetch('/api/auth/logout', {{
        method: 'POST',
        headers: {{ 'X-CSRF-Token': getCsrfToken() }}
      }});
      window.location.reload();
    }}
  </script>
</body>
</html>"#,
        ws = html_escape(&snap.workspace),
        ready = snap.quantum_readiness_pct,
        total = snap.total_assets,
        vuln = snap.vulnerable_assets,
        hndl = snap.critical_hndl_assets,
        pending = snap.pending_approvals,
    )
}
