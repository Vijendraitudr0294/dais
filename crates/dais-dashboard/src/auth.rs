//! Authentication, Role-Based Access Control (RBAC), and CSRF protection for the DAIS dashboard.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

static TOKEN_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Dashboard access role for RBAC enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Full access including approving/rejecting requests and viewing all data.
    Admin,
    /// Can view dashboard data and approve/reject pending approval requests.
    Approver,
    /// Read-only access to dashboard snapshots, CBOM, and pending approvals.
    Auditor,
}

impl Role {
    /// Returns `true` if this role is permitted to perform mutating approval actions.
    #[must_use]
    pub const fn can_mutate(self) -> bool {
        matches!(self, Self::Admin | Self::Approver)
    }

    /// Returns the canonical lowercase role name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Approver => "approver",
            Self::Auditor => "auditor",
        }
    }
}

/// Configured bearer token entry bound to a subject and RBAC [`Role`].
#[derive(Clone)]
pub struct TokenEntry {
    token: String,
    /// Human-readable actor/subject name recorded in approval audit trails.
    pub subject: String,
    /// RBAC role granted to holders of this token.
    pub role: Role,
}

impl TokenEntry {
    /// Creates a new token entry.
    #[must_use]
    pub fn new(token: impl Into<String>, subject: impl Into<String>, role: Role) -> Self {
        Self {
            token: token.into(),
            subject: subject.into(),
            role,
        }
    }

    /// Returns the subject name.
    #[must_use]
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns the role.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }
}

impl fmt::Debug for TokenEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenEntry")
            .field("token", &"[REDACTED]")
            .field("subject", &self.subject)
            .field("role", &self.role)
            .finish()
    }
}

/// Authenticated principal extracted from a bearer token or session cookie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    /// Subject/actor identifier.
    pub subject: String,
    /// Assigned RBAC role.
    pub role: Role,
}

/// Server-side authentication configuration.
#[derive(Debug, Clone)]
pub struct AuthConfig {
    tokens: Vec<TokenEntry>,
}

impl AuthConfig {
    /// Creates an [`AuthConfig`] from explicit token entries.
    ///
    /// Empty tokens are ignored so misconfigured empty values never grant access.
    #[must_use]
    pub fn with_tokens(tokens: Vec<TokenEntry>) -> Self {
        let filtered = tokens
            .into_iter()
            .filter(|t| !t.token.trim().is_empty())
            .collect();
        Self { tokens: filtered }
    }

    /// Loads tokens from environment variables (`DAIS_DASHBOARD_ADMIN_TOKEN`,
    /// `DAIS_DASHBOARD_APPROVER_TOKEN`, `DAIS_DASHBOARD_AUDITOR_TOKEN`).
    ///
    /// If no environment tokens are configured, generates an ephemeral random
    /// 256-bit `Admin` token so the dashboard always fails closed.
    #[must_use]
    pub fn from_env_or_random() -> Self {
        let mut entries = Vec::new();
        for (var, subject, role) in [
            ("DAIS_DASHBOARD_ADMIN_TOKEN", "dashboard-admin", Role::Admin),
            (
                "DAIS_DASHBOARD_APPROVER_TOKEN",
                "dashboard-approver",
                Role::Approver,
            ),
            (
                "DAIS_DASHBOARD_AUDITOR_TOKEN",
                "dashboard-auditor",
                Role::Auditor,
            ),
        ] {
            if let Ok(val) = std::env::var(var) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    entries.push(TokenEntry::new(trimmed.to_string(), subject, role));
                }
            }
        }

        if entries.is_empty() {
            entries.push(TokenEntry::new(
                generate_random_hex(32),
                "dashboard-admin",
                Role::Admin,
            ));
        }

        Self { tokens: entries }
    }

    /// Verifies a bearer token in constant time and returns the matching [`Principal`].
    #[must_use]
    pub fn authenticate_token(&self, candidate: &str) -> Option<Principal> {
        let candidate_bytes = candidate.as_bytes();
        let mut matched: Option<Principal> = None;
        for entry in &self.tokens {
            if constant_time_eq(entry.token.as_bytes(), candidate_bytes) {
                matched = Some(Principal {
                    subject: entry.subject.clone(),
                    role: entry.role,
                });
            }
        }
        matched
    }

    /// Returns `true` if at least one non-empty token is configured.
    #[must_use]
    pub fn has_tokens(&self) -> bool {
        !self.tokens.is_empty()
    }
}

/// Active authenticated session with bound CSRF token.
#[derive(Clone)]
pub struct Session {
    /// Random session identifier stored in `HttpOnly` cookie.
    pub id: String,
    /// Authenticated principal.
    pub principal: Principal,
    /// Per-session CSRF token required on all mutating `POST` requests.
    pub csrf_token: String,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &"[REDACTED]")
            .field("principal", &self.principal)
            .field("csrf_token", &"[REDACTED]")
            .finish()
    }
}

/// Thread-safe store of active dashboard sessions and bearer-bound CSRF tokens.
#[derive(Debug, Clone)]
pub struct SessionStore {
    inner: Arc<Mutex<SessionState>>,
}

#[derive(Debug, Default)]
struct SessionState {
    by_session_id: HashMap<String, Session>,
    bearer_csrf: HashMap<String, String>,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    /// Creates an empty [`SessionStore`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(SessionState::default())),
        }
    }

    /// Creates a new authenticated session for `principal` with a fresh CSRF token.
    pub async fn create_session(&self, principal: Principal) -> Session {
        let session = Session {
            id: generate_random_hex(32),
            principal,
            csrf_token: generate_random_hex(32),
        };
        self.inner
            .lock()
            .await
            .by_session_id
            .insert(session.id.clone(), session.clone());
        session
    }

    /// Looks up an active session by its cookie ID in constant time.
    pub async fn get_session(&self, session_id: &str) -> Option<Session> {
        let state = self.inner.lock().await;
        let candidate = session_id.as_bytes();
        let mut found: Option<Session> = None;
        for (k, v) in &state.by_session_id {
            if constant_time_eq(k.as_bytes(), candidate) {
                found = Some(v.clone());
            }
        }
        found
    }

    /// Removes a session by ID.
    pub async fn remove_session(&self, session_id: &str) {
        let mut state = self.inner.lock().await;
        let key = state
            .by_session_id
            .keys()
            .find(|k| constant_time_eq(k.as_bytes(), session_id.as_bytes()))
            .cloned();
        if let Some(k) = key {
            state.by_session_id.remove(&k);
        }
    }

    /// Returns or creates a CSRF token bound to a bearer-authenticated subject+role key.
    pub async fn get_or_create_bearer_csrf(&self, principal: &Principal) -> String {
        let key = format!("{}:{}", principal.role.as_str(), principal.subject);
        let mut state = self.inner.lock().await;
        if let Some(existing) = state.bearer_csrf.get(&key) {
            return existing.clone();
        }
        let csrf = generate_random_hex(32);
        state.bearer_csrf.insert(key, csrf.clone());
        csrf
    }

    /// Validates a submitted CSRF token against a bearer-authenticated principal's bound CSRF token.
    pub async fn validate_bearer_csrf(&self, principal: &Principal, candidate: &str) -> bool {
        let key = format!("{}:{}", principal.role.as_str(), principal.subject);
        let state = self.inner.lock().await;
        state
            .bearer_csrf
            .get(&key)
            .is_some_and(|expected| constant_time_eq(expected.as_bytes(), candidate.as_bytes()))
    }
}

/// Constant-time byte slice equality comparison.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generates `num_bytes` of random data encoded as lowercase hexadecimal.
#[must_use]
pub fn generate_random_hex(num_bytes: usize) -> String {
    let bytes = generate_random_bytes(num_bytes);
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn generate_random_bytes(num_bytes: usize) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::io::Read as _;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut buf = vec![0u8; num_bytes];
            if f.read_exact(&mut buf).is_ok() {
                return buf;
            }
        }
    }

    // Fallback mixing OS-seeded RandomState, high-res clock, and atomic counter.
    let mut out = Vec::with_capacity(num_bytes);
    while out.len() < num_bytes {
        let state = RandomState::new();
        let mut hasher = state.build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        hasher.write_u128(nanos);
        hasher.write_u64(TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed));
        hasher.write_u32(std::process::id());
        let word = hasher.finish().to_le_bytes();
        let take = (num_bytes - out.len()).min(word.len());
        out.extend_from_slice(&word[..take]);
    }
    out
}
