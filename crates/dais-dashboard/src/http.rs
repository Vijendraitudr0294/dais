//! HTTP/1.1 request parser, router, and security enforcement for the DAIS dashboard.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use dais_approvals::{
    load_request_from_dir, resolve_request_in_dir, ApprovalError, ApprovalQueue, ApprovalRequest,
};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::auth::{constant_time_eq, AuthConfig, Principal, Session, SessionStore};
use crate::html::{render_dashboard_html_with_context, render_login_html};
use crate::{build_snapshot, DashboardSnapshot};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Shared server state for handling dashboard HTTP connections.
#[derive(Clone)]
pub struct DashboardState {
    pub workspace_dir: PathBuf,
    pub approvals_dir: Option<PathBuf>,
    pub approval_queue: Option<Arc<ApprovalQueue>>,
    pub auth: AuthConfig,
    pub sessions: SessionStore,
}

struct ParsedRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct HttpResponse {
    status_code: u16,
    status_text: &'static str,
    content_type: &'static str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum AuthContext {
    Session(Session),
    Bearer(Principal),
}

impl AuthContext {
    fn principal(&self) -> &Principal {
        match self {
            Self::Session(s) => &s.principal,
            Self::Bearer(p) => p,
        }
    }
}

#[derive(Deserialize)]
struct LoginBody {
    token: String,
}

#[derive(Deserialize, Default)]
struct RejectBody {
    reason: Option<String>,
    csrf_token: Option<String>,
}

#[derive(Deserialize, Default)]
struct ApproveBody {
    csrf_token: Option<String>,
}

/// Handles a single incoming TCP connection.
pub async fn handle_connection(mut stream: TcpStream, state: DashboardState) {
    let req = match read_http_request(&mut stream).await {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(msg) => {
            let resp = json_error(400, "Bad Request", &msg);
            let _ = write_http_response(&mut stream, resp).await;
            return;
        }
    };

    let resp = route_request(req, &state).await;
    let _ = write_http_response(&mut stream, resp).await;
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<ParsedRequest>, String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("HTTP headers exceed maximum allowed size".to_string());
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| "failed to read request".to_string())?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF while reading HTTP headers".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "missing HTTP request line".to_string())?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "missing HTTP method".to_string())?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or_else(|| "missing HTTP request target".to_string())?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }

    let content_length = match headers.get("content-length") {
        Some(v) => v
            .parse::<usize>()
            .map_err(|_| "invalid Content-Length header".to_string())?,
        None => 0,
    };
    if content_length > MAX_BODY_BYTES {
        return Err("request body exceeds maximum allowed size".to_string());
    }

    let body_start = header_end + 4;
    let mut body = if buf.len() > body_start {
        buf[body_start..].to_vec()
    } else {
        Vec::new()
    };

    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .await
            .map_err(|_| "failed to read request body".to_string())?;
        if n == 0 {
            return Err("unexpected EOF while reading request body".to_string());
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    Ok(Some(ParsedRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn route_request(req: ParsedRequest, state: &DashboardState) -> HttpResponse {
    if req.method == "POST" && req.path == "/api/auth/login" {
        return handle_login(&req, state).await;
    }

    let Some(auth_ctx) = resolve_auth(&req, state).await else {
        if req.method == "GET" && req.path == "/" {
            return HttpResponse {
                status_code: 401,
                status_text: "Unauthorized",
                content_type: "text/html; charset=utf-8",
                extra_headers: vec![],
                body: render_login_html(None).into_bytes(),
            };
        }
        return json_error(
            401,
            "Unauthorized",
            "authentication required: provide a valid Bearer token or session cookie",
        );
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/") => {
            let csrf = csrf_for_context(&auth_ctx, state).await;
            let snap = build_snapshot(&state.workspace_dir, state.approvals_dir.as_deref());
            let approvals = collect_approvals(state).await;
            let html = render_dashboard_html_with_context(
                &snap,
                &approvals,
                Some(auth_ctx.principal()),
                Some(&csrf),
            );
            HttpResponse {
                status_code: 200,
                status_text: "OK",
                content_type: "text/html; charset=utf-8",
                extra_headers: vec![],
                body: html.into_bytes(),
            }
        }
        ("GET", "/api/snapshot") => {
            let snap: DashboardSnapshot =
                build_snapshot(&state.workspace_dir, state.approvals_dir.as_deref());
            json_ok(&snap)
        }
        ("GET", "/api/approvals") => {
            let approvals = collect_approvals(state).await;
            json_ok(&approvals)
        }
        ("GET", "/api/auth/csrf") => {
            let csrf = csrf_for_context(&auth_ctx, state).await;
            let principal = auth_ctx.principal();
            json_ok(&serde_json::json!({
                "csrf_token": csrf,
                "subject": principal.subject,
                "role": principal.role.as_str(),
            }))
        }
        ("POST", "/api/auth/logout") => {
            if !validate_csrf(&req, &auth_ctx, None, state).await {
                return json_error(403, "Forbidden", "missing or invalid CSRF token");
            }
            if let AuthContext::Session(sess) = auth_ctx {
                state.sessions.remove_session(&sess.id).await;
            }
            HttpResponse {
                status_code: 200,
                status_text: "OK",
                content_type: "application/json",
                extra_headers: vec![(
                    "Set-Cookie".to_string(),
                    "dais_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0".to_string(),
                )],
                body: b"{\"authenticated\":false}".to_vec(),
            }
        }
        ("POST", path) if path.starts_with("/api/approvals/") => {
            handle_approval_mutation(&req, path, &auth_ctx, state).await
        }
        _ => json_error(404, "Not Found", "unknown dashboard endpoint"),
    }
}

async fn handle_login(req: &ParsedRequest, state: &DashboardState) -> HttpResponse {
    let token = extract_bearer_token(&req.headers).or_else(|| {
        serde_json::from_slice::<LoginBody>(&req.body)
            .ok()
            .map(|b| b.token)
    });

    let Some(token) = token else {
        return json_error(401, "Unauthorized", "missing access token");
    };

    let Some(principal) = state.auth.authenticate_token(&token) else {
        return json_error(401, "Unauthorized", "invalid access token");
    };

    let session = state.sessions.create_session(principal.clone()).await;
    let body = serde_json::to_vec(&serde_json::json!({
        "authenticated": true,
        "subject": principal.subject,
        "role": principal.role.as_str(),
        "csrf_token": session.csrf_token,
    }))
    .unwrap_or_else(|_| b"{}".to_vec());

    HttpResponse {
        status_code: 200,
        status_text: "OK",
        content_type: "application/json",
        extra_headers: vec![(
            "Set-Cookie".to_string(),
            format!(
                "dais_session={}; HttpOnly; SameSite=Strict; Path=/",
                session.id
            ),
        )],
        body,
    }
}

async fn handle_approval_mutation(
    req: &ParsedRequest,
    path: &str,
    auth_ctx: &AuthContext,
    state: &DashboardState,
) -> HttpResponse {
    let Some(rest) = path.strip_prefix("/api/approvals/") else {
        return json_error(404, "Not Found", "unknown approval endpoint");
    };
    let Some((id, action)) = rest.split_once('/') else {
        return json_error(
            404,
            "Not Found",
            "expected /api/approvals/<id>/approve or /reject",
        );
    };

    let approve = match action {
        "approve" => true,
        "reject" => false,
        _ => return json_error(404, "Not Found", "unknown approval action"),
    };

    if !is_valid_approval_id(id) {
        return json_error(400, "Bad Request", "invalid approval request ID");
    }

    let (body_csrf, reason) = if approve {
        let parsed: ApproveBody = serde_json::from_slice(&req.body).unwrap_or_default();
        (parsed.csrf_token, None)
    } else {
        let parsed: RejectBody = serde_json::from_slice(&req.body).unwrap_or_default();
        (parsed.csrf_token, parsed.reason)
    };

    if !validate_csrf(req, auth_ctx, body_csrf.as_deref(), state).await {
        return json_error(403, "Forbidden", "missing or invalid CSRF token");
    }

    let principal = auth_ctx.principal();
    if !principal.role.can_mutate() {
        return json_error(
            403,
            "Forbidden",
            "insufficient permissions: auditor role is read-only",
        );
    }

    match resolve_approval(state, id, approve, &principal.subject, reason.as_deref()).await {
        Ok(updated) => json_ok(&updated),
        Err(ApprovalError::NotFound(_)) => {
            json_error(404, "Not Found", "approval request not found")
        }
        Err(ApprovalError::AlreadyResolved(_, current_state)) => json_error(
            409,
            "Conflict",
            &format!("approval request is already resolved ({current_state})"),
        ),
        Err(_) => json_error(
            500,
            "Internal Server Error",
            "failed to update approval request",
        ),
    }
}

async fn resolve_approval(
    state: &DashboardState,
    id: &str,
    approve: bool,
    actor: &str,
    reason: Option<&str>,
) -> Result<ApprovalRequest, ApprovalError> {
    if let Some(queue) = &state.approval_queue {
        let res = if approve {
            queue.approve(id, actor).await
        } else {
            queue
                .reject(id, actor, reason.unwrap_or("rejected via dashboard"))
                .await
        };
        match res {
            Ok(updated) => return Ok(updated),
            Err(ApprovalError::NotFound(_)) if state.approvals_dir.is_some() => {}
            Err(e) => return Err(e),
        }
    }

    if let Some(dir) = &state.approvals_dir {
        return resolve_request_in_dir(dir, id, approve, actor, reason);
    }

    Err(ApprovalError::NotFound(id.to_string()))
}

async fn collect_approvals(state: &DashboardState) -> Vec<ApprovalRequest> {
    let mut by_id: BTreeMap<String, ApprovalRequest> = BTreeMap::new();

    if let Some(dir) = &state.approvals_dir {
        for req in load_all_from_dir(dir) {
            by_id.insert(req.id.clone(), req);
        }
    }

    if let Some(queue) = &state.approval_queue {
        for req in queue.list_pending().await {
            by_id.insert(req.id.clone(), req);
        }
    }

    by_id.into_values().collect()
}

fn load_all_from_dir(dir: &Path) -> Vec<ApprovalRequest> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Some(id) = path.file_stem().and_then(|s| s.to_str()) {
            if is_valid_approval_id(id) {
                if let Ok(req) = load_request_from_dir(dir, id) {
                    out.push(req);
                }
            }
        }
    }
    out
}

async fn resolve_auth(req: &ParsedRequest, state: &DashboardState) -> Option<AuthContext> {
    if let Some(bearer) = extract_bearer_token(&req.headers) {
        return state
            .auth
            .authenticate_token(&bearer)
            .map(AuthContext::Bearer);
    }

    if let Some(sid) = extract_session_cookie(&req.headers) {
        return state
            .sessions
            .get_session(&sid)
            .await
            .map(AuthContext::Session);
    }

    None
}

async fn csrf_for_context(auth_ctx: &AuthContext, state: &DashboardState) -> String {
    match auth_ctx {
        AuthContext::Session(s) => s.csrf_token.clone(),
        AuthContext::Bearer(p) => state.sessions.get_or_create_bearer_csrf(p).await,
    }
}

async fn validate_csrf(
    req: &ParsedRequest,
    auth_ctx: &AuthContext,
    body_csrf: Option<&str>,
    state: &DashboardState,
) -> bool {
    let submitted = req
        .headers
        .get("x-csrf-token")
        .map(String::as_str)
        .or(body_csrf)
        .unwrap_or("");
    if submitted.is_empty() {
        return false;
    }

    match auth_ctx {
        AuthContext::Session(sess) => {
            constant_time_eq(sess.csrf_token.as_bytes(), submitted.as_bytes())
        }
        AuthContext::Bearer(principal) => {
            state
                .sessions
                .validate_bearer_csrf(principal, submitted)
                .await
        }
    }
}

fn extract_bearer_token(headers: &HashMap<String, String>) -> Option<String> {
    let auth = headers.get("authorization")?;
    let (scheme, token) = auth.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn extract_session_cookie(headers: &HashMap<String, String>) -> Option<String> {
    let cookie_hdr = headers.get("cookie")?;
    for part in cookie_hdr.split(';') {
        if let Some((name, val)) = part.trim().split_once('=') {
            if name.trim() == "dais_session" {
                let v = val.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

fn is_valid_approval_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn json_ok<T: serde::Serialize>(value: &T) -> HttpResponse {
    let body = serde_json::to_vec_pretty(value).unwrap_or_else(|_| b"{}".to_vec());
    HttpResponse {
        status_code: 200,
        status_text: "OK",
        content_type: "application/json",
        extra_headers: vec![],
        body,
    }
}

fn json_error(status_code: u16, status_text: &'static str, message: &str) -> HttpResponse {
    let body = serde_json::to_vec(&serde_json::json!({ "error": message }))
        .unwrap_or_else(|_| b"{\"error\":\"internal error\"}".to_vec());
    HttpResponse {
        status_code,
        status_text,
        content_type: "application/json",
        extra_headers: vec![],
        body,
    }
}

async fn write_http_response(stream: &mut TcpStream, resp: HttpResponse) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nCache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors 'none'\r\n",
        resp.status_code,
        resp.status_text,
        resp.content_type,
        resp.body.len()
    );
    for (k, v) in resp.extra_headers {
        use std::fmt::Write as _;
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    stream.flush().await
}
