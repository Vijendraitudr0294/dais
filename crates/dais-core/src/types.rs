//! Shared domain types for DAIS (`Decision`, `ChangeRecord`, `Receipt`).

use serde::{Deserialize, Serialize};

/// Enforcement mode for an environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Log what would be blocked or held, but allow statements through.
    #[default]
    Shadow,
    /// Enforce block, hold, and quarantine rules.
    Enforce,
}

/// Action decided by the policy engine for a statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionAction {
    /// Allow the statement to execute.
    Allow,
    /// Hold the statement pending human approval.
    Hold,
    /// Block the statement and return an error.
    Block,
    /// Rewrite `DROP TABLE` into `dais_quarantine`.
    Quarantine,
}

/// Policy decision for a single SQL statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    /// Resulting action.
    pub action: DecisionAction,
    /// Whether this decision was evaluated in shadow mode.
    pub shadow: bool,
    /// Rule identifier that triggered the decision, if any.
    pub rule: Option<String>,
    /// Human-readable explanation (never contains raw row values or secrets).
    pub reason: String,
}

/// Row operation captured in `dais_capture.changes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChangeOp {
    /// Row inserted (`I`).
    #[serde(rename = "I")]
    Insert,
    /// Row updated (`U`).
    #[serde(rename = "U")]
    Update,
    /// Row deleted (`D`).
    #[serde(rename = "D")]
    Delete,
}

/// Row change record matching `dais_capture.changes` (ARCHITECTURE §4.1).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChangeRecord {
    /// Monotonic sequence ID within the database.
    pub id: i64,
    /// PostgreSQL transaction ID (`txid_current()`).
    pub txid: i64,
    /// RFC 3339 timestamp of the capture.
    pub ts: String,
    /// Schema-qualified table name (e.g. `public.customers`).
    pub table_name: String,
    /// Operation kind (`I`, `U`, or `D`).
    pub op: ChangeOp,
    /// Primary key values (or full row if the table has no primary key).
    pub pk: serde_json::Value,
    /// Row image before the change (`None` for inserts).
    pub before: Option<serde_json::Value>,
    /// Row image after the change (`None` for deletes).
    pub after: Option<serde_json::Value>,
    /// Session ID from `SET LOCAL dais.session`.
    pub session_id: Option<String>,
    /// Agent ID from `SET LOCAL dais.agent`.
    pub agent_id: Option<String>,
    /// Decision ID from `SET LOCAL dais.decision`.
    pub decision_id: Option<String>,
}

/// Actor metadata inside a signed receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptActor {
    /// Agent identifier (e.g. `cursor-42`).
    pub agent: String,
    /// Human approver or operator, if applicable.
    pub human: Option<String>,
    /// Session identifier.
    pub session: String,
}

/// Action summary inside a signed receipt (hashes and counts only, never row values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptAction {
    /// Statement kind (e.g. `DELETE`, `UPDATE`, `DROP TABLE`).
    pub kind: String,
    /// Affected schema-qualified table names.
    pub tables: Vec<String>,
    /// Affected row count.
    pub rows: u64,
    /// SHA-256 hash of the normalised SQL statement (`sha256:...`).
    pub sql_hash: String,
}

/// Decision metadata inside a signed receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptDecision {
    /// Outcome string (e.g. `approved`, `rejected`, `blocked`, `allowed`).
    pub result: String,
    /// Rule identifier that matched.
    pub rule: String,
    /// Approver identity, if approved by a human.
    pub approver: Option<String>,
    /// Mode active when the decision was made.
    pub mode: Mode,
}

/// Recovery pointers inside a signed receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptRecovery {
    /// Vault batch IDs holding the captured before-images.
    pub batch_ids: Vec<String>,
    /// Handle used for selective undo (typically the session ID).
    pub undo_handle: String,
}

/// Signed, hash-chained decision or undo receipt (ARCHITECTURE §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    /// Receipt schema version (`1`).
    pub v: u32,
    /// Unique receipt ID (`rcpt_...`).
    pub id: String,
    /// RFC 3339 timestamp.
    pub ts: String,
    /// Project name.
    pub project: String,
    /// Environment name.
    pub env: String,
    /// Actor details.
    pub actor: ReceiptActor,
    /// Action summary (no row values or raw SQL literals).
    pub action: ReceiptAction,
    /// Policy decision details.
    pub decision: ReceiptDecision,
    /// Recovery vault references.
    pub recovery: ReceiptRecovery,
    /// SHA-256 hash of the previous receipt in the chain.
    pub prev: String,
    /// Signature algorithm (`Ed25519`).
    pub alg: String,
    /// Signing key identifier (`rk_...`).
    pub key_id: String,
    /// Base64-encoded signature.
    pub sig: String,
}
