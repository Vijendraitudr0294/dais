//! Pending approval queue and terminal/webhook approval resolution (`F-17`, `T-033`).

pub mod binding;
pub mod containment;
pub mod slack;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::{oneshot, Mutex};

/// Errors produced by the approval queue.
#[derive(Debug, Error)]
pub enum ApprovalError {
    /// Approval request ID was not found.
    #[error("approval request '{0}' not found")]
    NotFound(String),

    /// Approval request was already resolved or expired.
    #[error("approval request '{0}' is already resolved ({1})")]
    AlreadyResolved(String, String),

    /// Queue persistence I/O failed.
    #[error("approval queue I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Queue JSON serialisation failed.
    #[error("approval queue JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Resolution status of a held statement's approval request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ApprovalStatus {
    /// Waiting for a human decision.
    Pending,
    /// Approved by a human operator.
    Approved {
        /// Approver identity.
        approver: String,
        /// RFC 3339 resolution timestamp.
        resolved_at: String,
    },
    /// Explicitly rejected by a human operator.
    Rejected {
        /// Rejector identity.
        actor: String,
        /// Human-readable rejection reason.
        reason: String,
        /// RFC 3339 resolution timestamp.
        resolved_at: String,
    },
    /// Timed out waiting for a decision (fails closed as rejected).
    TimedOut {
        /// RFC 3339 timeout timestamp.
        resolved_at: String,
    },
}

/// Outcome returned to a held proxy statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// Proceed with statement execution.
    Approved {
        /// Approver identity.
        approver: String,
    },
    /// Deny statement execution with reason.
    Rejected {
        /// Rejector or `"timeout"`.
        actor: String,
        /// Explanation shown to the caller/agent.
        reason: String,
    },
}

/// Input needed to enqueue a new approval request.
#[derive(Debug, Clone)]
pub struct NewApprovalRequest {
    /// Actor / agent identifier.
    pub actor_id: String,
    /// Target environment name.
    pub env_name: String,
    /// Policy rule ID that held the statement.
    pub rule: String,
    /// Deterministic plain-English summary from `dais-classify` (never raw agent text).
    pub summary: String,
    /// Estimated row count, if known.
    pub estimated_rows: Option<u64>,
    /// Affected table names.
    pub tables: Vec<String>,
    /// Normalised SQL SHA-256 hash.
    pub sql_hash: String,
}

/// Stored approval request record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    /// Unique approval ID (`apr_...`).
    pub id: String,
    /// RFC 3339 creation timestamp.
    pub created_at: String,
    /// Unix timestamp after which the request expires.
    pub expires_at_unix: i64,
    /// Actor / agent identifier.
    pub actor_id: String,
    /// Environment name.
    pub env_name: String,
    /// Rule ID that triggered the hold.
    pub rule: String,
    /// Deterministic plain-English summary.
    pub summary: String,
    /// Estimated row count, if known.
    pub estimated_rows: Option<u64>,
    /// Affected tables.
    pub tables: Vec<String>,
    /// Normalised SQL hash.
    pub sql_hash: String,
    /// Current status.
    pub status: ApprovalStatus,
}

/// Pending approval queue supporting in-process waiters and optional disk persistence for CLI commands.
pub struct ApprovalQueue {
    requests: Mutex<BTreeMap<String, ApprovalRequest>>,
    waiters: Mutex<HashMap<String, oneshot::Sender<ApprovalOutcome>>>,
    queue_dir: Option<PathBuf>,
    next_seq: AtomicU64,
}

impl std::fmt::Debug for ApprovalQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalQueue")
            .field("queue_dir", &self.queue_dir)
            .finish_non_exhaustive()
    }
}

impl Default for ApprovalQueue {
    fn default() -> Self {
        Self::new(None)
    }
}

impl ApprovalQueue {
    /// Creates an in-memory approval queue, optionally backed by `queue_dir` for cross-process CLI use.
    #[must_use]
    pub fn new(queue_dir: Option<PathBuf>) -> Self {
        Self {
            requests: Mutex::new(BTreeMap::new()),
            waiters: Mutex::new(HashMap::new()),
            queue_dir,
            next_seq: AtomicU64::new(1),
        }
    }

    /// Enqueues a new pending approval request and returns the created record.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if disk persistence fails.
    pub async fn submit(
        &self,
        input: NewApprovalRequest,
        timeout: Duration,
    ) -> Result<ApprovalRequest, ApprovalError> {
        let now = OffsetDateTime::now_utc();
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let id = format!("apr_{:08}_{seq:04}", now.unix_timestamp());
        let created_at = now
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let timeout_secs = i64::try_from(timeout.as_secs().max(1)).unwrap_or(300);

        let req = ApprovalRequest {
            id: id.clone(),
            created_at,
            expires_at_unix: now.unix_timestamp() + timeout_secs,
            actor_id: input.actor_id,
            env_name: input.env_name,
            rule: input.rule,
            summary: input.summary,
            estimated_rows: input.estimated_rows,
            tables: input.tables,
            sql_hash: input.sql_hash,
            status: ApprovalStatus::Pending,
        };

        self.requests.lock().await.insert(id, req.clone());
        self.persist_request(&req)?;
        Ok(req)
    }

    /// Waits for `id` to be approved or rejected, failing closed as rejected if `timeout` elapses.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if `id` does not exist or disk persistence fails.
    pub async fn wait_for_resolution(
        &self,
        id: &str,
        timeout: Duration,
    ) -> Result<ApprovalOutcome, ApprovalError> {
        {
            let requests = self.requests.lock().await;
            let req = requests
                .get(id)
                .ok_or_else(|| ApprovalError::NotFound(id.to_string()))?;
            if let Some(outcome) = outcome_from_status(&req.status) {
                return Ok(outcome);
            }
        }

        let (tx, rx) = oneshot::channel();
        self.waiters.lock().await.insert(id.to_string(), tx);

        // Re-check in case resolution raced with waiter registration.
        {
            let requests = self.requests.lock().await;
            if let Some(req) = requests.get(id) {
                if let Some(outcome) = outcome_from_status(&req.status) {
                    self.waiters.lock().await.remove(id);
                    return Ok(outcome);
                }
            }
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(outcome)) => Ok(outcome),
            Ok(Err(_)) | Err(_) => {
                self.waiters.lock().await.remove(id);
                let resolved_at = now_rfc3339();
                let mut requests = self.requests.lock().await;
                if let Some(req) = requests.get_mut(id) {
                    if let Some(existing) = outcome_from_status(&req.status) {
                        return Ok(existing);
                    }
                    req.status = ApprovalStatus::TimedOut { resolved_at };
                    let snapshot = req.clone();
                    drop(requests);
                    self.persist_request(&snapshot)?;
                }
                Ok(ApprovalOutcome::Rejected {
                    actor: "timeout".to_string(),
                    reason: format!(
                        "approval request '{id}' timed out after {}s without human approval",
                        timeout.as_secs()
                    ),
                })
            }
        }
    }

    /// Approves a pending request and wakes any waiting proxy connection.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if the request is missing or already resolved.
    pub async fn approve(
        &self,
        id: &str,
        approver: &str,
    ) -> Result<ApprovalRequest, ApprovalError> {
        let resolved_at = now_rfc3339();
        let snapshot = {
            let mut requests = self.requests.lock().await;
            let req = requests
                .get_mut(id)
                .ok_or_else(|| ApprovalError::NotFound(id.to_string()))?;
            if !matches!(req.status, ApprovalStatus::Pending) {
                return Err(ApprovalError::AlreadyResolved(
                    id.to_string(),
                    status_label(&req.status).to_string(),
                ));
            }
            req.status = ApprovalStatus::Approved {
                approver: approver.to_string(),
                resolved_at,
            };
            req.clone()
        };

        self.persist_request(&snapshot)?;
        if let Some(tx) = self.waiters.lock().await.remove(id) {
            let _ = tx.send(ApprovalOutcome::Approved {
                approver: approver.to_string(),
            });
        }
        Ok(snapshot)
    }

    /// Rejects a pending request with a reason and wakes any waiting proxy connection.
    ///
    /// # Errors
    /// Returns [`ApprovalError`] if the request is missing or already resolved.
    pub async fn reject(
        &self,
        id: &str,
        actor: &str,
        reason: &str,
    ) -> Result<ApprovalRequest, ApprovalError> {
        let resolved_at = now_rfc3339();
        let snapshot = {
            let mut requests = self.requests.lock().await;
            let req = requests
                .get_mut(id)
                .ok_or_else(|| ApprovalError::NotFound(id.to_string()))?;
            if !matches!(req.status, ApprovalStatus::Pending) {
                return Err(ApprovalError::AlreadyResolved(
                    id.to_string(),
                    status_label(&req.status).to_string(),
                ));
            }
            req.status = ApprovalStatus::Rejected {
                actor: actor.to_string(),
                reason: reason.to_string(),
                resolved_at,
            };
            req.clone()
        };

        self.persist_request(&snapshot)?;
        if let Some(tx) = self.waiters.lock().await.remove(id) {
            let _ = tx.send(ApprovalOutcome::Rejected {
                actor: actor.to_string(),
                reason: reason.to_string(),
            });
        }
        Ok(snapshot)
    }

    /// Lists all currently pending approval requests.
    pub async fn list_pending(&self) -> Vec<ApprovalRequest> {
        self.requests
            .lock()
            .await
            .values()
            .filter(|r| matches!(r.status, ApprovalStatus::Pending))
            .cloned()
            .collect()
    }

    /// Fetches a single approval request by ID.
    pub async fn get(&self, id: &str) -> Option<ApprovalRequest> {
        self.requests.lock().await.get(id).cloned()
    }

    fn persist_request(&self, req: &ApprovalRequest) -> Result<(), ApprovalError> {
        let Some(dir) = &self.queue_dir else {
            return Ok(());
        };
        persist_request_to_dir(dir, req)
    }
}

/// Persists an [`ApprovalRequest`] as `<queue_dir>/<id>.json` for CLI inspection/resolution.
///
/// # Errors
/// Returns [`ApprovalError`] if directory creation, JSON serialisation, or file write fails.
pub fn persist_request_to_dir(dir: &Path, req: &ApprovalRequest) -> Result<(), ApprovalError> {
    fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}.json", req.id));
    let body = serde_json::to_vec_pretty(req)?;
    fs::write(path, body)?;
    Ok(())
}

/// Loads an [`ApprovalRequest`] from `<queue_dir>/<id>.json`.
///
/// # Errors
/// Returns [`ApprovalError`] if the file does not exist or cannot be parsed.
pub fn load_request_from_dir(dir: &Path, id: &str) -> Result<ApprovalRequest, ApprovalError> {
    let path = dir.join(format!("{id}.json"));
    if !path.exists() {
        return Err(ApprovalError::NotFound(id.to_string()));
    }
    let bytes = fs::read(path)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Resolves a disk-backed approval request by ID (`approve` or `reject`), used by `dais approve` / `dais reject`.
///
/// # Errors
/// Returns [`ApprovalError`] if the request is missing, already resolved, or cannot be written.
pub fn resolve_request_in_dir(
    dir: &Path,
    id: &str,
    approve: bool,
    actor: &str,
    reason: Option<&str>,
) -> Result<ApprovalRequest, ApprovalError> {
    let mut req = load_request_from_dir(dir, id)?;
    if !matches!(req.status, ApprovalStatus::Pending) {
        return Err(ApprovalError::AlreadyResolved(
            id.to_string(),
            status_label(&req.status).to_string(),
        ));
    }
    let resolved_at = now_rfc3339();
    req.status = if approve {
        ApprovalStatus::Approved {
            approver: actor.to_string(),
            resolved_at,
        }
    } else {
        ApprovalStatus::Rejected {
            actor: actor.to_string(),
            reason: reason.unwrap_or("rejected by operator").to_string(),
            resolved_at,
        }
    };
    persist_request_to_dir(dir, &req)?;
    Ok(req)
}

fn outcome_from_status(status: &ApprovalStatus) -> Option<ApprovalOutcome> {
    match status {
        ApprovalStatus::Pending => None,
        ApprovalStatus::Approved { approver, .. } => Some(ApprovalOutcome::Approved {
            approver: approver.clone(),
        }),
        ApprovalStatus::Rejected { actor, reason, .. } => Some(ApprovalOutcome::Rejected {
            actor: actor.clone(),
            reason: reason.clone(),
        }),
        ApprovalStatus::TimedOut { .. } => Some(ApprovalOutcome::Rejected {
            actor: "timeout".to_string(),
            reason: "approval request timed out".to_string(),
        }),
    }
}

fn status_label(status: &ApprovalStatus) -> &'static str {
    match status {
        ApprovalStatus::Pending => "pending",
        ApprovalStatus::Approved { .. } => "approved",
        ApprovalStatus::Rejected { .. } => "rejected",
        ApprovalStatus::TimedOut { .. } => "timed_out",
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    fn sample_new_request() -> NewApprovalRequest {
        NewApprovalRequest {
            actor_id: "cursor-42".into(),
            env_name: "production".into(),
            rule: "mass_write".into(),
            summary: "Deletes 12,403 rows from `customers` where `city = 'Pune'`".into(),
            estimated_rows: Some(12_403),
            tables: vec!["customers".into()],
            sql_hash: "sha256:abc".into(),
        }
    }

    #[tokio::test]
    async fn held_request_proceeds_only_after_approval() {
        let queue = Arc::new(ApprovalQueue::default());
        let req = queue
            .submit(sample_new_request(), Duration::from_secs(30))
            .await
            .unwrap();

        assert_eq!(queue.list_pending().await.len(), 1);

        let q2 = Arc::clone(&queue);
        let id = req.id.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            q2.approve(&id, "alice@example.com").await.unwrap();
        });

        let outcome = queue
            .wait_for_resolution(&req.id, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            outcome,
            ApprovalOutcome::Approved {
                approver: "alice@example.com".into()
            }
        );
        assert!(queue.list_pending().await.is_empty());
    }

    #[tokio::test]
    async fn rejected_request_returns_reason_and_timeout_rejects() {
        let queue = Arc::new(ApprovalQueue::default());
        let req1 = queue
            .submit(sample_new_request(), Duration::from_secs(30))
            .await
            .unwrap();
        queue
            .reject(&req1.id, "bob@example.com", "too many rows")
            .await
            .unwrap();

        let out1 = queue
            .wait_for_resolution(&req1.id, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(
            out1,
            ApprovalOutcome::Rejected {
                actor: "bob@example.com".into(),
                reason: "too many rows".into(),
            }
        );

        let req2 = queue
            .submit(sample_new_request(), Duration::from_millis(30))
            .await
            .unwrap();
        let out2 = queue
            .wait_for_resolution(&req2.id, Duration::from_millis(30))
            .await
            .unwrap();
        assert!(matches!(
            out2,
            ApprovalOutcome::Rejected { actor, .. } if actor == "timeout"
        ));
    }

    #[test]
    fn disk_backed_resolve_approve_and_reject() {
        let dir = std::env::temp_dir().join(format!("dais-apr-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let req = ApprovalRequest {
            id: "apr_test_01".into(),
            created_at: "2026-12-06T00:00:00Z".into(),
            expires_at_unix: 9_999_999_999,
            actor_id: "claude".into(),
            env_name: "production".into(),
            rule: "mass_write".into(),
            summary: "Deletes 500 rows from `orders`".into(),
            estimated_rows: Some(500),
            tables: vec!["orders".into()],
            sql_hash: "sha256:123".into(),
            status: ApprovalStatus::Pending,
        };
        persist_request_to_dir(&dir, &req).unwrap();

        let approved = resolve_request_in_dir(&dir, "apr_test_01", true, "alice", None).unwrap();
        assert!(matches!(approved.status, ApprovalStatus::Approved { .. }));

        let second = resolve_request_in_dir(&dir, "apr_test_01", false, "bob", Some("late"));
        assert!(matches!(second, Err(ApprovalError::AlreadyResolved(_, _))));

        let _ = fs::remove_dir_all(&dir);
    }
}
