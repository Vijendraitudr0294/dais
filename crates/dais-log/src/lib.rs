//! Structured decision log (`F-27`, `ARCHITECTURE` §4.4) and weekly/history reporting (`F-26`).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::PathBuf;

use dais_core::Receipt;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::Mutex;

/// Errors returned by `dais-log`.
#[derive(Debug, Error)]
pub enum LogError {
    /// I/O error writing or reading log lines.
    #[error("decision log I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON error.
    #[error("decision log JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Single JSONL decision log record per `ARCHITECTURE.md` §4.4 (`F-27`).
///
/// Never contains row values, raw SQL literals, or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionLogEntry {
    /// RFC 3339 timestamp.
    pub ts: String,
    /// Actor / agent identifier.
    pub agent: String,
    /// Environment name (e.g. `production`).
    pub env: String,
    /// Statement kind (e.g. `DELETE`, `UPDATE`, `TRUNCATE`).
    pub kind: String,
    /// Number of tables touched.
    pub tables: usize,
    /// Whether `WHERE` was present.
    pub has_where: bool,
    /// Estimated row count (`EXPLAIN` / dry-run), if known.
    pub est_rows: Option<u64>,
    /// UTC hour (`0..=23`) when decision occurred.
    pub hour: u8,
    /// Rolling 24h write count for this agent.
    pub agent_writes_24h: u64,
    /// Rule identifier that matched (or `default_allow`).
    pub rule: String,
    /// Policy decision (`allow`, `hold`, `block`, `quarantine`).
    pub decision: String,
    /// Final outcome (`allowed`, `approved`, `rejected`, `blocked`, `would_block`, `would_hold`).
    pub outcome: String,
    /// Whether this change was later undone.
    pub undone_later: bool,
}

/// Appends one JSONL line per decision without storing row values or secrets.
#[derive(Debug)]
pub struct DecisionLogger {
    path: Option<PathBuf>,
    memory: Mutex<Vec<DecisionLogEntry>>,
}

impl Default for DecisionLogger {
    fn default() -> Self {
        Self::new(None)
    }
}

impl DecisionLogger {
    /// Creates a new [`DecisionLogger`] optionally persisting to `path`.
    #[must_use]
    pub fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            memory: Mutex::new(Vec::new()),
        }
    }

    /// Appends a single [`DecisionLogEntry`] as one JSON line.
    ///
    /// # Errors
    /// Returns [`LogError`] if file creation, serialisation, or writing fails.
    pub async fn log(&self, entry: DecisionLogEntry) -> Result<(), LogError> {
        let line = serde_json::to_string(&entry)?;
        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(file, "{line}")?;
        }
        self.memory.lock().await.push(entry);
        Ok(())
    }

    /// Returns all entries recorded in memory in this logger instance.
    pub async fn entries(&self) -> Vec<DecisionLogEntry> {
        self.memory.lock().await.clone()
    }
}

/// Builds a [`DecisionLogEntry`] stamped with current UTC time and hour.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn new_decision_entry(
    agent: impl Into<String>,
    env: impl Into<String>,
    kind: impl Into<String>,
    tables: usize,
    has_where: bool,
    est_rows: Option<u64>,
    agent_writes_24h: u64,
    rule: impl Into<String>,
    decision: impl Into<String>,
    outcome: impl Into<String>,
) -> DecisionLogEntry {
    let now = OffsetDateTime::now_utc();
    DecisionLogEntry {
        ts: now
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string()),
        agent: agent.into(),
        env: env.into(),
        kind: kind.into(),
        tables,
        has_where,
        est_rows,
        hour: now.hour(),
        agent_writes_24h,
        rule: rule.into(),
        decision: decision.into(),
        outcome: outcome.into(),
        undone_later: false,
    }
}

/// Parses JSONL decision log lines from disk (`F-27`).
///
/// # Errors
/// Returns [`LogError::Json`] if any non-empty line fails to parse.
pub fn parse_decision_log_jsonl(contents: &str) -> Result<Vec<DecisionLogEntry>, LogError> {
    let mut out = Vec::new();
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(serde_json::from_str::<DecisionLogEntry>(trimmed)?);
    }
    Ok(out)
}

/// Weekly summary counts (`F-26`, `T-043`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeeklyReport {
    /// Total decisions/receipts observed.
    pub total: u64,
    /// Blocked statements (enforce mode).
    pub blocked: u64,
    /// Held statements awaiting or resolved via approval.
    pub held: u64,
    /// Approved held statements.
    pub approved: u64,
    /// Rejected held statements.
    pub rejected: u64,
    /// Selective undo operations applied.
    pub undone: u64,
    /// Shadow-mode near misses (`would_block` / `would_hold`).
    pub near_misses: u64,
}

/// Aggregates a [`WeeklyReport`] from signed receipts (`F-26`).
#[must_use]
pub fn summarize_weekly_from_receipts(receipts: &[Receipt]) -> WeeklyReport {
    let mut report = WeeklyReport::default();
    for r in receipts {
        report.total += 1;
        match r.decision.result.as_str() {
            "blocked" => report.blocked += 1,
            "held" | "quarantined" => report.held += 1,
            "approved" => {
                report.held += 1;
                report.approved += 1;
            }
            "rejected" => {
                report.held += 1;
                report.rejected += 1;
            }
            "undone" => report.undone += 1,
            "would_block" | "would_hold" => report.near_misses += 1,
            _ => {}
        }
    }
    report
}

/// Aggregates a [`WeeklyReport`] from decision log entries (`F-26`).
#[must_use]
pub fn summarize_weekly_from_log(entries: &[DecisionLogEntry]) -> WeeklyReport {
    let mut report = WeeklyReport::default();
    for e in entries {
        report.total += 1;
        if e.undone_later {
            report.undone += 1;
        }
        match e.outcome.as_str() {
            "blocked" => report.blocked += 1,
            "approved" => {
                report.held += 1;
                report.approved += 1;
            }
            "rejected" => {
                report.held += 1;
                report.rejected += 1;
            }
            "held" => report.held += 1,
            "undone" => report.undone += 1,
            "would_block" | "would_hold" => report.near_misses += 1,
            _ => {}
        }
    }
    report
}

/// Formats a [`WeeklyReport`] for `dais report --weekly`.
#[must_use]
pub fn format_weekly_report(report: &WeeklyReport) -> String {
    format!(
        "DAIS Weekly Report\n\
         ------------------\n\
         Total events : {}\n\
         Blocked      : {}\n\
         Held         : {} (approved: {}, rejected: {})\n\
         Undone       : {}\n\
         Near-misses  : {}",
        report.total,
        report.blocked,
        report.held,
        report.approved,
        report.rejected,
        report.undone,
        report.near_misses
    )
}

/// Formats recent receipt history for `dais history`.
#[must_use]
pub fn format_history_from_receipts(receipts: &[Receipt], limit: usize) -> String {
    if receipts.is_empty() {
        return "No DAIS history recorded yet.".to_string();
    }
    let mut lines = Vec::new();
    for r in receipts.iter().rev().take(limit) {
        let tables = if r.action.tables.is_empty() {
            "-".to_string()
        } else {
            r.action.tables.join(",")
        };
        lines.push(format!(
            "{}  {}  agent={}  session={}  kind={}  tables={}  rows={}  result={}  rule={}",
            r.ts,
            r.id,
            r.actor.agent,
            r.actor.session,
            r.action.kind,
            tables,
            r.action.rows,
            r.decision.result,
            r.decision.rule
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use dais_core::{Mode, ReceiptAction, ReceiptActor, ReceiptDecision, ReceiptRecovery};

    use super::*;

    fn mk_receipt(id: &str, result: &str) -> Receipt {
        Receipt {
            v: 1,
            id: id.into(),
            ts: "2026-12-06T00:00:00Z".into(),
            project: "demo".into(),
            env: "production".into(),
            actor: ReceiptActor {
                agent: "cursor-42".into(),
                human: None,
                session: "S1".into(),
            },
            action: ReceiptAction {
                kind: "DELETE".into(),
                tables: vec!["orders".into()],
                rows: 10,
                sql_hash: "sha256:abc".into(),
            },
            decision: ReceiptDecision {
                result: result.into(),
                rule: "mass_write".into(),
                approver: None,
                mode: Mode::Enforce,
            },
            recovery: ReceiptRecovery {
                batch_ids: vec![],
                undo_handle: "S1".into(),
            },
            prev: "sha256:0".into(),
            alg: "Ed25519".into(),
            key_id: "rk_1".into(),
            sig: "sig".into(),
        }
    }

    #[tokio::test]
    async fn decision_logger_writes_one_jsonl_line_without_row_values() {
        let path = std::env::temp_dir().join(format!("dais-log-test-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&path);

        let logger = DecisionLogger::new(Some(path.clone()));
        let entry = new_decision_entry(
            "claude-code",
            "production",
            "DELETE",
            1,
            true,
            Some(12_403),
            3,
            "mass_write",
            "hold",
            "approved",
        );
        logger.log(entry).await.unwrap();

        let contents = fs::read_to_string(&path).unwrap();
        assert_eq!(contents.lines().count(), 1);
        let parsed = parse_decision_log_jsonl(&contents).unwrap();
        assert_eq!(parsed[0].est_rows, Some(12_403));
        assert_eq!(parsed[0].outcome, "approved");

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn weekly_report_counts_blocked_held_approved_undone_and_near_misses() {
        let receipts = vec![
            mk_receipt("r1", "blocked"),
            mk_receipt("r2", "approved"),
            mk_receipt("r3", "rejected"),
            mk_receipt("r4", "undone"),
            mk_receipt("r5", "would_block"),
        ];
        let report = summarize_weekly_from_receipts(&receipts);
        assert_eq!(report.total, 5);
        assert_eq!(report.blocked, 1);
        assert_eq!(report.held, 2);
        assert_eq!(report.approved, 1);
        assert_eq!(report.rejected, 1);
        assert_eq!(report.undone, 1);
        assert_eq!(report.near_misses, 1);

        let rendered = format_weekly_report(&report);
        assert!(rendered.contains("Blocked      : 1"));
        assert!(rendered.contains("Undone       : 1"));
        assert!(format_history_from_receipts(&receipts, 2).contains("r5"));
    }
}
