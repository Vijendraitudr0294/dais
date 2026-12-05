//! Undo scoping by session, table, time window, and primary-key rows (F-14).

use dais_core::ChangeRecord;
use serde_json::Value;

/// Scope filter for selecting which [`ChangeRecord`]s to undo.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndoScope {
    /// Restrict to changes tagged with this session ID.
    pub session_id: Option<String>,
    /// Restrict to changes on this schema-qualified table name (e.g. `public.customers`).
    pub table_name: Option<String>,
    /// Inclusive lower bound timestamp (RFC 3339).
    pub from_ts: Option<String>,
    /// Inclusive upper bound timestamp (RFC 3339).
    pub to_ts: Option<String>,
    /// Restrict to rows whose `pk` matches one of these JSON objects.
    pub rows: Option<Vec<Value>>,
}

impl UndoScope {
    /// Returns `true` if `record` falls within this scope.
    pub fn matches(&self, record: &ChangeRecord) -> bool {
        if let Some(sid) = &self.session_id {
            if record.session_id.as_deref() != Some(sid.as_str()) {
                return false;
            }
        }
        if let Some(tbl) = &self.table_name {
            if &record.table_name != tbl {
                return false;
            }
        }
        if let Some(from) = &self.from_ts {
            if &record.ts < from {
                return false;
            }
        }
        if let Some(to) = &self.to_ts {
            if &record.ts > to {
                return false;
            }
        }
        if let Some(pks) = &self.rows {
            if !pks.iter().any(|pk| pk == &record.pk) {
                return false;
            }
        }
        true
    }
}

/// Filter `records` by `scope` and return them ordered by `(txid, id)` ascending.
pub fn filter_in_commit_order(records: &[ChangeRecord], scope: &UndoScope) -> Vec<ChangeRecord> {
    let mut matched: Vec<ChangeRecord> = records
        .iter()
        .filter(|r| scope.matches(r))
        .cloned()
        .collect();
    matched.sort_by_key(|r| (r.txid, r.id));
    matched
}
