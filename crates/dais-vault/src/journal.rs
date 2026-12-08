//! Durable crash-consistency operation journal and AES-GCM KEK usage guard (`V2-007`).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::VaultError;

/// Lifecycle phase of a protected vault + PostgreSQL operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalPhase {
    Prepared,
    Committed,
    Aborted,
    Reconciled,
}

/// Single operation journal record (contains only references/hashes, never row values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    pub tx_ref: String,
    pub batch_id: String,
    pub vault_key: String,
    pub phase: JournalPhase,
    pub updated_at_unix: u64,
}

/// Durable JSONL-backed journal for reconciling Postgres commits vs. vault writes after crash.
pub struct OperationJournal {
    path: Option<PathBuf>,
    entries: HashMap<String, JournalEntry>,
}

impl OperationJournal {
    /// Create an in-memory operation journal.
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            path: None,
            entries: HashMap::new(),
        }
    }

    /// Open or create a file-backed JSONL operation journal, replaying existing entries.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, VaultError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut entries = HashMap::new();
        if path.exists() {
            let file = fs::File::open(&path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: JournalEntry = serde_json::from_str(&line)?;
                entries.insert(entry.tx_ref.clone(), entry);
            }
        }
        Ok(Self {
            path: Some(path),
            entries,
        })
    }

    /// Record or advance an operation phase durably.
    pub fn record(&mut self, entry: JournalEntry) -> Result<(), VaultError> {
        if let Some(path) = &self.path {
            let mut file = OpenOptions::new().create(true).append(true).open(path)?;
            let line = serde_json::to_string(&entry)?;
            writeln!(file, "{line}")?;
            file.sync_data()?;
        }
        self.entries.insert(entry.tx_ref.clone(), entry);
        Ok(())
    }

    /// Return all operations left in `Prepared` (uncertain) state after an unclean shutdown.
    #[must_use]
    pub fn pending_uncertain(&self) -> Vec<JournalEntry> {
        let mut out: Vec<JournalEntry> = self
            .entries
            .values()
            .filter(|e| e.phase == JournalPhase::Prepared)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.tx_ref.cmp(&b.tx_ref));
        out
    }

    /// Look up the latest state of `tx_ref`.
    #[must_use]
    pub fn get(&self, tx_ref: &str) -> Option<&JournalEntry> {
        self.entries.get(tx_ref)
    }
}

/// Tracks AES-256-GCM random-nonce encryption counts per KEK and fails closed at rotation limit.
#[derive(Debug, Clone)]
pub struct KekUsageTracker {
    max_invocations_per_kek: u64,
    counts: HashMap<String, u64>,
}

impl Default for KekUsageTracker {
    fn default() -> Self {
        // NIST SP 800-38D recommends <= 2^32 random-nonce invocations per key.
        Self::new(1u64 << 32)
    }
}

impl KekUsageTracker {
    /// Create a tracker with an explicit per-KEK invocation limit.
    #[must_use]
    pub fn new(max_invocations_per_kek: u64) -> Self {
        Self {
            max_invocations_per_kek,
            counts: HashMap::new(),
        }
    }

    /// Record one encryption under `kek_id`, failing closed if the rotation limit is reached.
    pub fn record_encryption(&mut self, kek_id: &str) -> Result<u64, VaultError> {
        let count = self.counts.entry(kek_id.to_string()).or_insert(0);
        if *count >= self.max_invocations_per_kek {
            return Err(VaultError::KeyManagement(format!(
                "KEK '{kek_id}' reached AES-GCM invocation limit ({}); rotate key before encrypting",
                self.max_invocations_per_kek
            )));
        }
        *count += 1;
        Ok(*count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn journal_persists_and_surfaces_uncertain_prepared_ops() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("vault-journal.jsonl");

        {
            let mut j = OperationJournal::open(&path).unwrap();
            j.record(JournalEntry {
                tx_ref: "tx-1".into(),
                batch_id: "b-1".into(),
                vault_key: "batches/b-1.enc".into(),
                phase: JournalPhase::Prepared,
                updated_at_unix: 100,
            })
            .unwrap();
            j.record(JournalEntry {
                tx_ref: "tx-1".into(),
                batch_id: "b-1".into(),
                vault_key: "batches/b-1.enc".into(),
                phase: JournalPhase::Committed,
                updated_at_unix: 101,
            })
            .unwrap();
            j.record(JournalEntry {
                tx_ref: "tx-2".into(),
                batch_id: "b-2".into(),
                vault_key: "batches/b-2.enc".into(),
                phase: JournalPhase::Prepared,
                updated_at_unix: 102,
            })
            .unwrap();
        }

        let reopened = OperationJournal::open(&path).unwrap();
        let pending = reopened.pending_uncertain();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].tx_ref, "tx-2");
        assert_eq!(reopened.get("tx-1").unwrap().phase, JournalPhase::Committed);
    }

    #[test]
    fn kek_usage_tracker_fails_closed_at_limit() {
        let mut tracker = KekUsageTracker::new(2);
        assert_eq!(tracker.record_encryption("kek-1").unwrap(), 1);
        assert_eq!(tracker.record_encryption("kek-1").unwrap(), 2);
        assert!(tracker.record_encryption("kek-1").is_err());
        assert_eq!(tracker.record_encryption("kek-2").unwrap(), 1);
    }
}
