//! HTTP/1.1 request parser, router, and EaaS endpoint handlers for `dais-crypt`.

use std::collections::HashMap;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use dais_core::Receipt;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::{CryptEngine, CryptError, KeyMetadata};

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;

/// Shared HTTP server state.
#[derive(Clone)]
pub struct HttpState {
    pub engine: Arc<CryptEngine>,
    pub auth_token: Option<String>,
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
    body: Vec<u8>,
}

#[derive(Deserialize)]
struct EncryptRequestBody {
    plaintext: String,
    #[serde(default)]
    aad: Option<String>,
}

#[derive(Serialize)]
struct EncryptResponseBody {
    key_name: String,
    key_version: u32,
    algorithm: String,
    nonce: String,
    ciphertext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<Receipt>,
}

#[derive(Deserialize)]
struct DecryptRequestBody {
    ciphertext: String,
    nonce: String,
    #[serde(default)]
    key_version: Option<u32>,
    #[serde(default)]
    aad: Option<String>,
}

#[derive(Serialize)]
struct DecryptResponseBody {
    key_name: String,
    key_version: u32,
    plaintext: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<Receipt>,
}

#[derive(Serialize)]
struct RotateResponseBody {
    key_name: String,
    key_version: u32,
    previous_version: Option<u32>,
    algorithm: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    receipt: Option<Receipt>,
}

#[derive(Serialize)]
struct HealthzBody {
    status: &'static str,
    service: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct ReadyzBody {
    status: &'static str,
    provider: String,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    message: String,
}

/// Serve the `dais-crypt` HTTP API on an already-bound [`TcpListener`] until shutdown.
pub async fn serve(listener: TcpListener, state: HttpState) -> std::io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let st = state.clone();
        tokio::spawn(async move {
            handle_connection(stream, st).await;
        });
    }
}

/// Handle a single HTTP/1.1 connection.
pub async fn handle_connection(mut stream: TcpStream, state: HttpState) {
    let req = match read_http_request(&mut stream).await {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(msg) => {
            let resp = json_error(400, "Bad Request", "bad_request", &msg);
            let _ = write_http_response(&mut stream, resp).await;
            return;
        }
    };

    let resp = route_request(req, &state);
    let _ = write_http_response(&mut stream, resp).await;
}

fn route_request(req: ParsedRequest, state: &HttpState) -> HttpResponse {
    let path = req.path.split('?').next().unwrap_or(&req.path);

    if req.method == "GET" && path == "/healthz" {
        return json_ok(
            200,
            "OK",
            &HealthzBody {
                status: "ok",
                service: "dais-crypt",
                version: env!("CARGO_PKG_VERSION"),
            },
        );
    }

    if req.method == "GET" && path == "/readyz" {
        let provider = state.engine.provider_kind().as_str().to_string();
        if state.engine.is_ready() {
            return json_ok(
                200,
                "OK",
                &ReadyzBody {
                    status: "ready",
                    provider,
                },
            );
        }
        return json_ok(
            503,
            "Service Unavailable",
            &ReadyzBody {
                status: "not_ready",
                provider,
            },
        );
    }

    if let Some(expected_token) = &state.auth_token {
        if !check_bearer_auth(&req.headers, expected_token) {
            return json_error(
                401,
                "Unauthorized",
                "unauthorized",
                "missing or invalid bearer token",
            );
        }
    }

    let issue_receipt = wants_receipt(&req.headers);

    if let Some(rest) = path.strip_prefix("/v1/keys/") {
        if let Some(name) = rest.strip_suffix("/encrypt") {
            if req.method != "POST" {
                return method_not_allowed();
            }
            return handle_encrypt(state, name, &req.body, issue_receipt);
        }
        if let Some(name) = rest.strip_suffix("/decrypt") {
            if req.method != "POST" {
                return method_not_allowed();
            }
            return handle_decrypt(state, name, &req.body, issue_receipt);
        }
        if let Some(name) = rest.strip_suffix("/rotate") {
            if req.method != "POST" {
                return method_not_allowed();
            }
            return handle_rotate(state, name, issue_receipt);
        }
        if !rest.contains('/') {
            if req.method != "GET" {
                return method_not_allowed();
            }
            return handle_metadata(state, rest);
        }
    }

    json_error(404, "Not Found", "not_found", "endpoint not found")
}

fn handle_encrypt(
    state: &HttpState,
    key_name: &str,
    body: &[u8],
    issue_receipt: bool,
) -> HttpResponse {
    let parsed: EncryptRequestBody = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            return json_error(
                400,
                "Bad Request",
                "invalid_json",
                "request body must be valid JSON with base64 'plaintext'",
            );
        }
    };

    let plaintext = match BASE64_STANDARD.decode(&parsed.plaintext) {
        Ok(b) => b,
        Err(_) => {
            return json_error(
                400,
                "Bad Request",
                "invalid_base64",
                "'plaintext' must be valid base64",
            );
        }
    };

    let aad = match parsed.aad.as_deref() {
        Some(a) => match BASE64_STANDARD.decode(a) {
            Ok(b) => Some(b),
            Err(_) => {
                return json_error(
                    400,
                    "Bad Request",
                    "invalid_base64",
                    "'aad' must be valid base64",
                );
            }
        },
        None => None,
    };

    match state
        .engine
        .encrypt(key_name, &plaintext, aad.as_deref(), issue_receipt)
    {
        Ok(res) => json_ok(
            200,
            "OK",
            &EncryptResponseBody {
                key_name: res.key_name,
                key_version: res.key_version,
                algorithm: res.algorithm,
                nonce: BASE64_STANDARD.encode(res.nonce),
                ciphertext: BASE64_STANDARD.encode(res.ciphertext),
                receipt: res.receipt,
            },
        ),
        Err(e) => crypt_error_response(&e),
    }
}

fn handle_decrypt(
    state: &HttpState,
    key_name: &str,
    body: &[u8],
    issue_receipt: bool,
) -> HttpResponse {
    let parsed: DecryptRequestBody = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            return json_error(
                400,
                "Bad Request",
                "invalid_json",
                "request body must be valid JSON with base64 'ciphertext' and 'nonce'",
            );
        }
    };

    let ciphertext = match BASE64_STANDARD.decode(&parsed.ciphertext) {
        Ok(b) => b,
        Err(_) => {
            return json_error(
                400,
                "Bad Request",
                "invalid_base64",
                "'ciphertext' must be valid base64",
            );
        }
    };

    let nonce = match BASE64_STANDARD.decode(&parsed.nonce) {
        Ok(b) => b,
        Err(_) => {
            return json_error(
                400,
                "Bad Request",
                "invalid_base64",
                "'nonce' must be valid base64",
            );
        }
    };

    let aad = match parsed.aad.as_deref() {
        Some(a) => match BASE64_STANDARD.decode(a) {
            Ok(b) => Some(b),
            Err(_) => {
                return json_error(
                    400,
                    "Bad Request",
                    "invalid_base64",
                    "'aad' must be valid base64",
                );
            }
        },
        None => None,
    };

    match state.engine.decrypt(
        key_name,
        &ciphertext,
        &nonce,
        parsed.key_version,
        aad.as_deref(),
        issue_receipt,
    ) {
        Ok(res) => json_ok(
            200,
            "OK",
            &DecryptResponseBody {
                key_name: res.key_name,
                key_version: res.key_version,
                plaintext: BASE64_STANDARD.encode(res.plaintext),
                receipt: res.receipt,
            },
        ),
        Err(e) => crypt_error_response(&e),
    }
}

fn handle_rotate(state: &HttpState, key_name: &str, issue_receipt: bool) -> HttpResponse {
    match state.engine.rotate(key_name, issue_receipt) {
        Ok(res) => json_ok(
            200,
            "OK",
            &RotateResponseBody {
                key_name: res.key_name,
                key_version: res.key_version,
                previous_version: res.previous_version,
                algorithm: res.algorithm,
                receipt: res.receipt,
            },
        ),
        Err(e) => crypt_error_response(&e),
    }
}

fn handle_metadata(state: &HttpState, key_name: &str) -> HttpResponse {
    match state.engine.key_metadata(key_name) {
        Ok(meta) => {
            let body: KeyMetadata = meta;
            json_ok(200, "OK", &body)
        }
        Err(e) => crypt_error_response(&e),
    }
}

fn crypt_error_response(err: &CryptError) -> HttpResponse {
    let status = err.http_status();
    let status_text = match status {
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    json_error(status, status_text, err.code(), &err.to_string())
}

fn method_not_allowed() -> HttpResponse {
    json_error(
        405,
        "Method Not Allowed",
        "method_not_allowed",
        "HTTP method not allowed for this endpoint",
    )
}

fn wants_receipt(headers: &HashMap<String, String>) -> bool {
    headers
        .get("x-dais-receipt")
        .map(|v| {
            let trimmed = v.trim();
            trimmed.eq_ignore_ascii_case("true") || trimmed == "1"
        })
        .unwrap_or(false)
}

fn check_bearer_auth(headers: &HashMap<String, String>, expected: &str) -> bool {
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let Some(token) = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
    else {
        return false;
    };
    constant_time_eq(token.trim().as_bytes(), expected.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn json_ok<T: Serialize>(status_code: u16, status_text: &'static str, payload: &T) -> HttpResponse {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| {
        br#"{"error":"serialization_error","message":"failed to encode response"}"#.to_vec()
    });
    HttpResponse {
        status_code,
        status_text,
        body,
    }
}

fn json_error(
    status_code: u16,
    status_text: &'static str,
    code: &'static str,
    message: &str,
) -> HttpResponse {
    json_ok(
        status_code,
        status_text,
        &ErrorBody {
            error: code,
            message: message.to_string(),
        },
    )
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
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| "missing HTTP path".to_string())?
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_length = headers
        .get("content-length")
        .map(|s| s.parse::<usize>())
        .transpose()
        .map_err(|_| "invalid Content-Length header".to_string())?
        .unwrap_or(0);

    if content_length > MAX_BODY_BYTES {
        return Err("request body exceeds maximum allowed size".to_string());
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if buf.len() > body_start {
        let take = (buf.len() - body_start).min(content_length);
        body.extend_from_slice(&buf[body_start..body_start + take]);
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let mut chunk = vec![0u8; remaining.min(8192)];
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| "failed to read request body".to_string())?;
        if n == 0 {
            return Err("unexpected EOF while reading request body".to_string());
        }
        body.extend_from_slice(&chunk[..n]);
    }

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

async fn write_http_response(stream: &mut TcpStream, resp: HttpResponse) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        resp.status_code,
        resp.status_text,
        resp.body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(&resp.body).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalKeyProvider;
    use serde_json::Value;

    async fn spawn_test_server(
        max_encryptions: u64,
        auth_token: Option<String>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let provider = Arc::new(LocalKeyProvider::from_bytes([0x55; 32]));
        let engine = Arc::new(
            CryptEngine::new(provider, max_encryptions)
                .with_ephemeral_receipt_signer()
                .expect("receipt signer"),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let state = HttpState { engine, auth_token };
        let handle = tokio::spawn(async move {
            let _ = serve(listener, state).await;
        });
        (addr, handle)
    }

    async fn send_http(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, Value) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let body_bytes = body.unwrap_or("").as_bytes();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body_bytes.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write header");
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await.expect("write body");
        }
        stream.flush().await.expect("flush");

        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read response");
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("http header separator");
        let head = std::str::from_utf8(&raw[..split]).expect("utf8 head");
        let status_line = head.lines().next().expect("status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("u16");
        let json: Value = serde_json::from_slice(&raw[split + 4..]).expect("json body");
        (status, json)
    }

    #[tokio::test]
    async fn t37_http_api_contract_endpoints_and_receipts() {
        let (addr, handle) = spawn_test_server(10, Some("secret-token".to_string())).await;

        // /healthz and /readyz are unauthenticated
        let (st, hz) = send_http(addr, "GET", "/healthz", &[], None).await;
        assert_eq!(st, 200);
        assert_eq!(hz["status"], "ok");
        assert_eq!(hz["service"], "dais-crypt");

        let (st, rz) = send_http(addr, "GET", "/readyz", &[], None).await;
        assert_eq!(st, 200);
        assert_eq!(rz["status"], "ready");
        assert_eq!(rz["provider"], "local");

        // /v1/* rejects missing/wrong bearer token
        let (st, _) = send_http(addr, "GET", "/v1/keys/orders", &[], None).await;
        assert_eq!(st, 401);

        let auth = [("Authorization", "Bearer secret-token")];

        // GET missing key -> 404
        let (st, err_body) = send_http(addr, "GET", "/v1/keys/orders", &auth, None).await;
        assert_eq!(st, 404);
        assert_eq!(err_body["error"], "key_not_found");

        // POST encrypt with X-Dais-Receipt: true
        let pt_b64 = BASE64_STANDARD.encode(b"sensitive-card-token");
        let aad_b64 = BASE64_STANDARD.encode(b"table:orders");
        let enc_req = serde_json::json!({
            "plaintext": pt_b64,
            "aad": aad_b64
        })
        .to_string();
        let (st, enc_resp) = send_http(
            addr,
            "POST",
            "/v1/keys/orders/encrypt",
            &[
                ("Authorization", "Bearer secret-token"),
                ("X-Dais-Receipt", "true"),
            ],
            Some(&enc_req),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(enc_resp["key_name"], "orders");
        assert_eq!(enc_resp["key_version"], 1);
        assert_eq!(enc_resp["algorithm"], "AES-256-GCM");
        assert!(enc_resp["receipt"]["sig"].is_string());
        assert_eq!(enc_resp["receipt"]["action"]["kind"], "ENCRYPT");

        // POST decrypt without receipt header omits receipt
        let dec_req = serde_json::json!({
            "ciphertext": enc_resp["ciphertext"],
            "nonce": enc_resp["nonce"],
            "key_version": 1,
            "aad": aad_b64
        })
        .to_string();
        let (st, dec_resp) = send_http(
            addr,
            "POST",
            "/v1/keys/orders/decrypt",
            &auth,
            Some(&dec_req),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(dec_resp["plaintext"], pt_b64);
        assert!(dec_resp.get("receipt").is_none());

        // POST rotate with receipt
        let (st, rot_resp) = send_http(
            addr,
            "POST",
            "/v1/keys/orders/rotate",
            &[
                ("Authorization", "Bearer secret-token"),
                ("X-Dais-Receipt", "true"),
            ],
            Some("{}"),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(rot_resp["key_version"], 2);
        assert_eq!(rot_resp["previous_version"], 1);
        assert_eq!(rot_resp["receipt"]["action"]["kind"], "ROTATE");

        // GET metadata returns versions without secrets
        let (st, meta_resp) = send_http(addr, "GET", "/v1/keys/orders", &auth, None).await;
        assert_eq!(st, 200);
        assert_eq!(meta_resp["current_version"], 2);
        assert_eq!(meta_resp["versions"].as_array().expect("arr").len(), 2);

        handle.abort();
    }
}
