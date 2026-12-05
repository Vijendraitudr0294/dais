//! Conflict detection, column-level merge, per-row decisions, and preview (ARCHITECTURE §3.3, F-15).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use dais_core::{ChangeOp, ChangeRecord};
use serde_json::{Map, Value};

use crate::error::UndoError;
use crate::inverse::InverseOp;
use crate::scope::{filter_in_commit_order, UndoScope};

/// User decision for a conflicting row during undo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictChoice {
    /// Keep the later human edit and skip undoing this row.
    KeepCurrent,
    /// Overwrite with the agent's pre-change value.
    RestoreAgentBefore,
    /// Skip this row.
    Skip,
}

/// Resolution status for a single row in an undo plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowResolution {
    /// Current row matches the agent's after-image (or absence for DELETE).
    Safe(InverseOp),
    /// Later human edits touched disjoint columns; only the agent's columns are restored.
    ColumnMerged {
        op: InverseOp,
        preserved_human_columns: Vec<String>,
    },
    /// Later human edits touched the same column(s) as the agent; requires user choice.
    Conflict {
        table_name: String,
        pk: Map<String, Value>,
        conflicting_columns: Vec<String>,
        agent_op: InverseOp,
        current_row: Option<Map<String, Value>>,
    },
    /// Row is missing/re-created or schema changed; refused safely.
    Refused {
        table_name: String,
        pk: Map<String, Value>,
        reason: String,
    },
}

/// Complete conflict-aware undo preview plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoPlan {
    /// Per-row resolutions in execution order.
    pub items: Vec<RowResolution>,
}

impl UndoPlan {
    /// Count of safe (unconflicted) operations.
    pub fn safe_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, RowResolution::Safe(_)))
            .count()
    }

    /// Count of column-level merged operations.
    pub fn merged_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, RowResolution::ColumnMerged { .. }))
            .count()
    }

    /// Count of conflicting rows requiring user choice.
    pub fn conflict_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, RowResolution::Conflict { .. }))
            .count()
    }

    /// Count of refused rows.
    pub fn refused_count(&self) -> usize {
        self.items
            .iter()
            .filter(|i| matches!(i, RowResolution::Refused { .. }))
            .count()
    }

    /// Render a plain-English preview of the undo plan.
    pub fn format_preview(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Undo preview: {} safe, {} column-merged, {} conflicts, {} refused",
            self.safe_count(),
            self.merged_count(),
            self.conflict_count(),
            self.refused_count()
        );
        for (idx, item) in self.items.iter().enumerate() {
            match item {
                RowResolution::Safe(op) => {
                    let _ = writeln!(out, "  [{idx}] SAFE   {}", op.table_name());
                }
                RowResolution::ColumnMerged {
                    op,
                    preserved_human_columns,
                } => {
                    let _ = writeln!(
                        out,
                        "  [{idx}] MERGE  {} (preserving human columns: {})",
                        op.table_name(),
                        preserved_human_columns.join(", ")
                    );
                }
                RowResolution::Conflict {
                    table_name,
                    conflicting_columns,
                    ..
                } => {
                    let _ = writeln!(
                        out,
                        "  [{idx}] CONFLICT {table_name} (columns: {})",
                        conflicting_columns.join(", ")
                    );
                }
                RowResolution::Refused {
                    table_name, reason, ..
                } => {
                    let _ = writeln!(out, "  [{idx}] REFUSED  {table_name}: {reason}");
                }
            }
        }
        out
    }

    /// Materialize the executable [`InverseOp`] list given per-index [`ConflictChoice`]s.
    /// Conflicts without an explicit `RestoreAgentBefore` choice default to `KeepCurrent`.
    pub fn resolve(&self, choices: &BTreeMap<usize, ConflictChoice>) -> Vec<InverseOp> {
        let mut ops = Vec::new();
        for (idx, item) in self.items.iter().enumerate() {
            match item {
                RowResolution::Safe(op) | RowResolution::ColumnMerged { op, .. } => {
                    ops.push(op.clone());
                }
                RowResolution::Conflict { agent_op, .. } => {
                    if choices.get(&idx) == Some(&ConflictChoice::RestoreAgentBefore) {
                        ops.push(agent_op.clone());
                    }
                }
                RowResolution::Refused { .. } => {}
            }
        }
        ops
    }
}

/// Build a conflict-aware [`UndoPlan`] by comparing each scoped agent change against
/// the current database row returned by `fetch_current(table_name, pk)`.
pub fn plan_undo<F>(
    records: &[ChangeRecord],
    scope: &UndoScope,
    mut fetch_current: F,
) -> Result<UndoPlan, UndoError>
where
    F: FnMut(&str, &Map<String, Value>) -> Option<Map<String, Value>>,
{
    let ordered = filter_in_commit_order(records, scope);
    let mut items = Vec::with_capacity(ordered.len());

    // Track rows already seen in reverse order when multiple records touch the same (table, pk)
    // in the same undo scope: only the earliest `before` and latest `after` matter for conflict
    // detection against current state. For simplicity and exactness, collapse per (table, pk).
    let mut grouped: BTreeMap<(String, String), Vec<ChangeRecord>> = BTreeMap::new();
    for rec in ordered {
        let pk_key = serde_json::to_string(&rec.pk).unwrap_or_default();
        grouped
            .entry((rec.table_name.clone(), pk_key))
            .or_default()
            .push(rec);
    }

    // Order groups by their latest commit order descending.
    let mut groups: Vec<Vec<ChangeRecord>> = grouped.into_values().collect();
    groups.sort_by_key(|g| {
        let key = g.last().map(|r| (r.txid, r.id)).unwrap_or((0, 0));
        std::cmp::Reverse(key)
    });

    for group in groups {
        let (Some(first), Some(last)) = (group.first(), group.last()) else {
            continue;
        };
        let pk_map = first
            .pk
            .as_object()
            .filter(|m| !m.is_empty())
            .cloned()
            .ok_or_else(|| UndoError::InvalidRecord {
                record_id: first.id,
                reason: "'pk' must be a non-empty JSON object".into(),
            })?;

        let current = fetch_current(&first.table_name, &pk_map);

        // Net agent effect:
        // - first.before is the pre-agent state (None if agent inserted the row)
        // - last.after is the post-agent state (None if agent deleted the row)
        match (&first.before, &last.after) {
            (None, None) => {
                // Agent inserted and later deleted the same row: net no-op.
                continue;
            }
            (None, Some(after_val)) => {
                // Net agent INSERT -> inverse is DELETE.
                let Some(after_map) = after_val.as_object() else {
                    return Err(UndoError::InvalidRecord {
                        record_id: last.id,
                        reason: "'after' must be a JSON object".into(),
                    });
                };
                let inv = InverseOp::Delete {
                    table_name: first.table_name.clone(),
                    pk: pk_map.clone(),
                };
                match current {
                    None => items.push(RowResolution::Refused {
                        table_name: first.table_name.clone(),
                        pk: pk_map,
                        reason: "row no longer exists (deleted after agent insert)".into(),
                    }),
                    Some(cur_map) => {
                        if !schema_compatible(after_map, &cur_map) {
                            items.push(RowResolution::Refused {
                                table_name: first.table_name.clone(),
                                pk: pk_map,
                                reason: "schema changed since capture".into(),
                            });
                        } else {
                            let human_cols = diff_columns(after_map, &cur_map);
                            if human_cols.is_empty() {
                                items.push(RowResolution::Safe(inv));
                            } else {
                                items.push(RowResolution::Conflict {
                                    table_name: first.table_name.clone(),
                                    pk: pk_map,
                                    conflicting_columns: human_cols,
                                    agent_op: inv,
                                    current_row: Some(cur_map),
                                });
                            }
                        }
                    }
                }
            }
            (Some(before_val), None) => {
                // Net agent DELETE -> inverse is INSERT.
                let Some(before_map) = before_val.as_object() else {
                    return Err(UndoError::InvalidRecord {
                        record_id: first.id,
                        reason: "'before' must be a JSON object".into(),
                    });
                };
                let inv = InverseOp::Insert {
                    table_name: first.table_name.clone(),
                    row: before_map.clone(),
                };
                match current {
                    None => items.push(RowResolution::Safe(inv)),
                    Some(_) => items.push(RowResolution::Refused {
                        table_name: first.table_name.clone(),
                        pk: pk_map,
                        reason: "row was re-inserted after agent delete".into(),
                    }),
                }
            }
            (Some(before_val), Some(after_val)) => {
                // Net agent UPDATE -> inverse is UPDATE of agent-changed columns.
                let Some(before_map) = before_val.as_object() else {
                    return Err(UndoError::InvalidRecord {
                        record_id: first.id,
                        reason: "'before' must be a JSON object".into(),
                    });
                };
                let Some(after_map) = after_val.as_object() else {
                    return Err(UndoError::InvalidRecord {
                        record_id: last.id,
                        reason: "'after' must be a JSON object".into(),
                    });
                };

                let mut agent_set = Map::new();
                for (col, old_v) in before_map {
                    if after_map.get(col) != Some(old_v) {
                        agent_set.insert(col.clone(), old_v.clone());
                    }
                }
                if agent_set.is_empty() {
                    continue;
                }

                let inv = InverseOp::Update {
                    table_name: first.table_name.clone(),
                    pk: pk_map.clone(),
                    set_columns: agent_set.clone(),
                };

                match current {
                    None => items.push(RowResolution::Refused {
                        table_name: first.table_name.clone(),
                        pk: pk_map,
                        reason: "row missing (deleted after agent update)".into(),
                    }),
                    Some(cur_map) => {
                        if !schema_compatible(after_map, &cur_map) {
                            items.push(RowResolution::Refused {
                                table_name: first.table_name.clone(),
                                pk: pk_map,
                                reason: "schema changed since capture".into(),
                            });
                            continue;
                        }

                        let human_cols = diff_columns(after_map, &cur_map);
                        if human_cols.is_empty() {
                            items.push(RowResolution::Safe(inv));
                        } else {
                            let agent_col_set: BTreeSet<&str> =
                                agent_set.keys().map(String::as_str).collect();
                            let conflicts: Vec<String> = human_cols
                                .iter()
                                .filter(|c| agent_col_set.contains(c.as_str()))
                                .cloned()
                                .collect();
                            if conflicts.is_empty() {
                                items.push(RowResolution::ColumnMerged {
                                    op: inv,
                                    preserved_human_columns: human_cols,
                                });
                            } else {
                                items.push(RowResolution::Conflict {
                                    table_name: first.table_name.clone(),
                                    pk: pk_map,
                                    conflicting_columns: conflicts,
                                    agent_op: inv,
                                    current_row: Some(cur_map),
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = ChangeOp::Insert; // keep ChangeOp imported if needed for future extensions
    Ok(UndoPlan { items })
}

fn schema_compatible(captured: &Map<String, Value>, current: &Map<String, Value>) -> bool {
    captured.keys().all(|k| current.contains_key(k))
        && current.keys().all(|k| captured.contains_key(k))
}

fn diff_columns(after: &Map<String, Value>, current: &Map<String, Value>) -> Vec<String> {
    after
        .iter()
        .filter_map(|(k, v)| {
            if current.get(k) != Some(v) {
                Some(k.clone())
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn column_level_merge_preserves_human_edit_and_reports_conflict() {
        let records = vec![
            ChangeRecord {
                id: 1,
                txid: 10,
                ts: "2026-12-05T10:00:00Z".into(),
                table_name: "public.customers".into(),
                op: ChangeOp::Update,
                pk: json!({"id": 3}),
                before: Some(json!({"id": 3, "plan": "pro", "notes": "ok"})),
                after: Some(json!({"id": 3, "plan": "free", "notes": "ok"})),
                session_id: Some("S1".into()),
                agent_id: None,
                decision_id: None,
            },
            ChangeRecord {
                id: 2,
                txid: 10,
                ts: "2026-12-05T10:00:00Z".into(),
                table_name: "public.customers".into(),
                op: ChangeOp::Update,
                pk: json!({"id": 4}),
                before: Some(json!({"id": 4, "plan": "pro", "notes": "ok"})),
                after: Some(json!({"id": 4, "plan": "free", "notes": "ok"})),
                session_id: Some("S1".into()),
                agent_id: None,
                decision_id: None,
            },
        ];

        // Row 3: human edited `notes` (disjoint from `plan`) -> MERGE
        // Row 4: human edited `plan` (same column as agent) -> CONFLICT
        let mut live: BTreeMap<i64, Map<String, Value>> = BTreeMap::new();
        live.insert(
            3,
            json!({"id": 3, "plan": "free", "notes": "vip-call-completed"})
                .as_object()
                .unwrap()
                .clone(),
        );
        live.insert(
            4,
            json!({"id": 4, "plan": "enterprise", "notes": "ok"})
                .as_object()
                .unwrap()
                .clone(),
        );

        let plan = plan_undo(
            &records,
            &UndoScope {
                session_id: Some("S1".into()),
                ..Default::default()
            },
            |_, pk| {
                let id = pk.get("id").and_then(Value::as_i64)?;
                live.get(&id).cloned()
            },
        )
        .unwrap();

        assert_eq!(plan.merged_count(), 1);
        assert_eq!(plan.conflict_count(), 1);
        let preview = plan.format_preview();
        assert!(preview.contains("MERGE"));
        assert!(preview.contains("CONFLICT"));

        // Default resolution preserves human edits on both rows!
        let ops = plan.resolve(&BTreeMap::new());
        assert_eq!(ops.len(), 1);
        assert_eq!(
            ops[0].to_sql().unwrap(),
            "UPDATE \"public\".\"customers\" SET \"plan\" = 'pro' WHERE \"id\" = 3;"
        );
    }

    proptest! {
        #[test]
        fn interleaved_human_changes_are_always_preserved(
            agent_updates in prop::collection::vec((1i64..=8, "[a-z]{1,6}"), 1..15),
            human_edits in prop::collection::vec((1i64..=8, prop::bool::ANY, "[A-Z]{1,6}"), 1..15),
        ) {
            let mut db: BTreeMap<i64, Map<String, Value>> = BTreeMap::new();
            for id in 1i64..=8 {
                let mut m = Map::new();
                m.insert("id".into(), json!(id));
                m.insert("plan".into(), json!("pro"));
                m.insert("notes".into(), json!("init"));
                db.insert(id, m);
            }

            let mut records = Vec::new();
            for (idx, (id, new_plan)) in agent_updates.into_iter().enumerate() {
                let before = db.get(&id).unwrap().clone();
                let mut after = before.clone();
                after.insert("plan".into(), json!(new_plan));
                db.insert(id, after.clone());
                records.push(ChangeRecord {
                    id: (idx + 1) as i64,
                    txid: 100 + idx as i64,
                    ts: "2026-12-05T10:00:00Z".into(),
                    table_name: "public.customers".into(),
                    op: ChangeOp::Update,
                    pk: json!({"id": id}),
                    before: Some(Value::Object(before)),
                    after: Some(Value::Object(after)),
                    session_id: Some("S1".into()),
                    agent_id: Some("cursor-42".into()),
                    decision_id: Some("dec_1".into()),
                });
            }

            // Interleaved human edits on either `plan` (conflicts) or `notes` (disjoint -> merge).
            let mut human_touched: BTreeMap<(i64, String), Value> = BTreeMap::new();
            for (id, edit_plan, val) in human_edits {
                let col = if edit_plan { "plan" } else { "notes" };
                let row = db.get_mut(&id).unwrap();
                row.insert(col.into(), json!(val));
                human_touched.insert((id, col.into()), json!(val));
            }

            let plan = plan_undo(
                &records,
                &UndoScope {
                    session_id: Some("S1".into()),
                    ..Default::default()
                },
                |_, pk| {
                    let id = pk.get("id").and_then(Value::as_i64)?;
                    db.get(&id).cloned()
                },
            )
            .unwrap();

            // Apply with default KeepCurrent for any conflicts.
            let ops = plan.resolve(&BTreeMap::new());
            for op in ops {
                if let InverseOp::Update { pk, set_columns, .. } = op {
                    let id = pk.get("id").and_then(Value::as_i64).unwrap();
                    let row = db.get_mut(&id).unwrap();
                    for (k, v) in set_columns {
                        row.insert(k, v);
                    }
                }
            }

            // Every single human-edited column MUST be preserved in final db!
            for ((id, col), expected_val) in human_touched {
                prop_assert_eq!(db.get(&id).unwrap().get(&col), Some(&expected_val));
            }
        }
    }
}
