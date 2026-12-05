//! Inverse SQL operation builder for selective undo (ARCHITECTURE §3.3, F-14).

use dais_core::{ChangeOp, ChangeRecord};
use serde_json::{Map, Value};

use crate::error::UndoError;
use crate::scope::{filter_in_commit_order, UndoScope};

/// A single inverse database operation derived from a [`ChangeRecord`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InverseOp {
    /// Inverse of `INSERT`: delete the inserted row by primary key.
    Delete {
        table_name: String,
        pk: Map<String, Value>,
    },
    /// Inverse of `DELETE`: re-insert the full `before` row image.
    Insert {
        table_name: String,
        row: Map<String, Value>,
    },
    /// Inverse of `UPDATE`: restore only the columns changed by the agent.
    Update {
        table_name: String,
        pk: Map<String, Value>,
        set_columns: Map<String, Value>,
    },
}

impl InverseOp {
    /// Target schema-qualified table name.
    pub fn table_name(&self) -> &str {
        match self {
            Self::Delete { table_name, .. }
            | Self::Insert { table_name, .. }
            | Self::Update { table_name, .. } => table_name,
        }
    }

    /// Render this inverse operation as a PostgreSQL statement.
    pub fn to_sql(&self) -> Result<String, UndoError> {
        match self {
            Self::Delete { table_name, pk } => {
                let tbl = quote_table_name(table_name)?;
                let where_clause = render_where_clause(pk)?;
                Ok(format!("DELETE FROM {tbl} WHERE {where_clause};"))
            }
            Self::Insert { table_name, row } => {
                if row.is_empty() {
                    return Err(UndoError::InvalidRecord {
                        record_id: 0,
                        reason: "cannot render INSERT for empty row".into(),
                    });
                }
                let tbl = quote_table_name(table_name)?;
                let cols: Vec<String> = row.keys().map(|k| quote_ident(k)).collect();
                let vals: Vec<String> = row.values().map(render_sql_value).collect();
                Ok(format!(
                    "INSERT INTO {tbl} ({}) VALUES ({});",
                    cols.join(", "),
                    vals.join(", ")
                ))
            }
            Self::Update {
                table_name,
                pk,
                set_columns,
            } => {
                let tbl = quote_table_name(table_name)?;
                let sets: Vec<String> = set_columns
                    .iter()
                    .map(|(k, v)| format!("{} = {}", quote_ident(k), render_sql_value(v)))
                    .collect();
                let where_clause = render_where_clause(pk)?;
                Ok(format!(
                    "UPDATE {tbl} SET {} WHERE {where_clause};",
                    sets.join(", ")
                ))
            }
        }
    }
}

/// Build inverse operations in reverse commit order `(txid, id) DESC` for all records
/// matching `scope` (ARCHITECTURE §3.3).
pub fn build_inverse_ops(
    records: &[ChangeRecord],
    scope: &UndoScope,
) -> Result<Vec<InverseOp>, UndoError> {
    let ordered = filter_in_commit_order(records, scope);
    let mut ops = Vec::with_capacity(ordered.len());

    for rec in ordered.into_iter().rev() {
        let pk_map = as_non_empty_object(&rec.pk, rec.id, "pk")?;

        match rec.op {
            ChangeOp::Insert => {
                ops.push(InverseOp::Delete {
                    table_name: rec.table_name,
                    pk: pk_map,
                });
            }
            ChangeOp::Delete => {
                let before_val = rec
                    .before
                    .as_ref()
                    .ok_or_else(|| UndoError::InvalidRecord {
                        record_id: rec.id,
                        reason: "DELETE record missing 'before' image".into(),
                    })?;
                let row = as_non_empty_object(before_val, rec.id, "before")?;
                ops.push(InverseOp::Insert {
                    table_name: rec.table_name,
                    row,
                });
            }
            ChangeOp::Update => {
                let before_val = rec
                    .before
                    .as_ref()
                    .ok_or_else(|| UndoError::InvalidRecord {
                        record_id: rec.id,
                        reason: "UPDATE record missing 'before' image".into(),
                    })?;
                let after_val = rec.after.as_ref().ok_or_else(|| UndoError::InvalidRecord {
                    record_id: rec.id,
                    reason: "UPDATE record missing 'after' image".into(),
                })?;
                let before_map = as_non_empty_object(before_val, rec.id, "before")?;
                let after_map = as_non_empty_object(after_val, rec.id, "after")?;

                let mut set_columns = Map::new();
                for (col, old_v) in &before_map {
                    if after_map.get(col) != Some(old_v) {
                        set_columns.insert(col.clone(), old_v.clone());
                    }
                }
                if !set_columns.is_empty() {
                    ops.push(InverseOp::Update {
                        table_name: rec.table_name,
                        pk: pk_map,
                        set_columns,
                    });
                }
            }
        }
    }

    Ok(ops)
}

fn as_non_empty_object(
    val: &Value,
    record_id: i64,
    field: &str,
) -> Result<Map<String, Value>, UndoError> {
    let obj = val.as_object().ok_or_else(|| UndoError::InvalidRecord {
        record_id,
        reason: format!("'{field}' must be a JSON object"),
    })?;
    if obj.is_empty() {
        return Err(UndoError::InvalidRecord {
            record_id,
            reason: format!("'{field}' must not be empty"),
        });
    }
    Ok(obj.clone())
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn quote_table_name(table_name: &str) -> Result<String, UndoError> {
    let trimmed = table_name.trim();
    if trimmed.is_empty() {
        return Err(UndoError::InvalidTableName(table_name.to_string()));
    }
    if let Some((schema, table)) = trimmed.split_once('.') {
        if schema.is_empty() || table.is_empty() {
            return Err(UndoError::InvalidTableName(table_name.to_string()));
        }
        Ok(format!("{}.{}", quote_ident(schema), quote_ident(table)))
    } else {
        Ok(quote_ident(trimmed))
    }
}

fn render_where_clause(pk: &Map<String, Value>) -> Result<String, UndoError> {
    if pk.is_empty() {
        return Err(UndoError::InvalidRecord {
            record_id: 0,
            reason: "empty primary key in WHERE clause".into(),
        });
    }
    let parts: Vec<String> = pk
        .iter()
        .map(|(k, v)| {
            if v.is_null() {
                format!("{} IS NULL", quote_ident(k))
            } else {
                format!("{} = {}", quote_ident(k), render_sql_value(v))
            }
        })
        .collect();
    Ok(parts.join(" AND "))
}

fn render_sql_value(v: &Value) -> String {
    match v {
        Value::Null => "NULL".to_string(),
        Value::Bool(b) => {
            if *b {
                "TRUE".to_string()
            } else {
                "FALSE".to_string()
            }
        }
        Value::Number(n) => n.to_string(),
        Value::String(s) => format!("'{}'", s.replace('\'', "''")),
        Value::Array(_) | Value::Object(_) => {
            let json = v.to_string().replace('\'', "''");
            format!("'{json}'::jsonb")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[derive(Debug, Clone)]
    enum SimAction {
        Insert(i64, String, i64),
        Update(i64, String, i64),
        Delete(i64),
    }

    fn apply_inverse_in_memory(table: &mut BTreeMap<i64, Map<String, Value>>, ops: &[InverseOp]) {
        for op in ops {
            match op {
                InverseOp::Delete { pk, .. } => {
                    let id = pk.get("id").and_then(Value::as_i64).unwrap();
                    table.remove(&id);
                }
                InverseOp::Insert { row, .. } => {
                    let id = row.get("id").and_then(Value::as_i64).unwrap();
                    table.insert(id, row.clone());
                }
                InverseOp::Update {
                    pk, set_columns, ..
                } => {
                    let id = pk.get("id").and_then(Value::as_i64).unwrap();
                    let row = table.get_mut(&id).unwrap();
                    for (k, v) in set_columns {
                        row.insert(k.clone(), v.clone());
                    }
                }
            }
        }
    }

    fn action_strategy() -> impl Strategy<Value = SimAction> {
        prop_oneof![
            (1i64..=12, "[a-z]{1,8}", 0i64..=500)
                .prop_map(|(id, name, score)| SimAction::Insert(id, name, score)),
            (1i64..=12, "[a-z]{1,8}", 0i64..=500)
                .prop_map(|(id, name, score)| SimAction::Update(id, name, score)),
            (1i64..=12).prop_map(SimAction::Delete),
        ]
    }

    proptest! {
        #[test]
        fn random_agent_changes_undone_match_pre_agent_state(
            init_rows in prop::collection::vec((1i64..=12, "[a-z]{1,8}", 0i64..=500), 0..8),
            actions in prop::collection::vec(action_strategy(), 1..40),
        ) {
            let mut db: BTreeMap<i64, Map<String, Value>> = BTreeMap::new();
            for (id, name, score) in init_rows {
                let mut m = Map::new();
                m.insert("id".into(), json!(id));
                m.insert("name".into(), json!(name));
                m.insert("score".into(), json!(score));
                db.insert(id, m);
            }
            let pre_agent = db.clone();

            let mut records = Vec::new();
            let mut next_id = 1i64;
            for (step, act) in actions.into_iter().enumerate() {
                let txid = 1000 + (step as i64 / 2);
                match act {
                    SimAction::Insert(id, name, score) => {
                        if db.contains_key(&id) {
                            continue;
                        }
                        let mut m = Map::new();
                        m.insert("id".into(), json!(id));
                        m.insert("name".into(), json!(name));
                        m.insert("score".into(), json!(score));
                        db.insert(id, m.clone());
                        records.push(ChangeRecord {
                            id: next_id,
                            txid,
                            ts: "2026-12-05T10:00:00Z".into(),
                            table_name: "public.items".into(),
                            op: ChangeOp::Insert,
                            pk: json!({"id": id}),
                            before: None,
                            after: Some(Value::Object(m)),
                            session_id: Some("S1".into()),
                            agent_id: Some("cursor-42".into()),
                            decision_id: Some("dec_1".into()),
                        });
                        next_id += 1;
                    }
                    SimAction::Update(id, name, score) => {
                        let Some(before) = db.get(&id).cloned() else {
                            continue;
                        };
                        let mut after = before.clone();
                        after.insert("name".into(), json!(name));
                        after.insert("score".into(), json!(score));
                        db.insert(id, after.clone());
                        records.push(ChangeRecord {
                            id: next_id,
                            txid,
                            ts: "2026-12-05T10:00:01Z".into(),
                            table_name: "public.items".into(),
                            op: ChangeOp::Update,
                            pk: json!({"id": id}),
                            before: Some(Value::Object(before)),
                            after: Some(Value::Object(after)),
                            session_id: Some("S1".into()),
                            agent_id: Some("cursor-42".into()),
                            decision_id: Some("dec_1".into()),
                        });
                        next_id += 1;
                    }
                    SimAction::Delete(id) => {
                        let Some(before) = db.remove(&id) else {
                            continue;
                        };
                        records.push(ChangeRecord {
                            id: next_id,
                            txid,
                            ts: "2026-12-05T10:00:02Z".into(),
                            table_name: "public.items".into(),
                            op: ChangeOp::Delete,
                            pk: json!({"id": id}),
                            before: Some(Value::Object(before)),
                            after: None,
                            session_id: Some("S1".into()),
                            agent_id: Some("cursor-42".into()),
                            decision_id: Some("dec_1".into()),
                        });
                        next_id += 1;
                    }
                }
            }

            let scope = UndoScope {
                session_id: Some("S1".into()),
                ..Default::default()
            };
            let inverse_ops = build_inverse_ops(&records, &scope).unwrap();
            apply_inverse_in_memory(&mut db, &inverse_ops);
            prop_assert_eq!(db, pre_agent);
        }
    }

    #[test]
    fn renders_inverse_sql_for_insert_update_delete() {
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
                txid: 11,
                ts: "2026-12-05T10:00:05Z".into(),
                table_name: "public.customers".into(),
                op: ChangeOp::Delete,
                pk: json!({"id": 4}),
                before: Some(json!({"id": 4, "plan": "pro", "notes": "O'Brien"})),
                after: None,
                session_id: Some("S1".into()),
                agent_id: None,
                decision_id: None,
            },
        ];

        let ops = build_inverse_ops(
            &records,
            &UndoScope {
                session_id: Some("S1".into()),
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(ops.len(), 2);
        let sql0 = ops[0].to_sql().unwrap();
        assert!(sql0.starts_with("INSERT INTO \"public\".\"customers\""));
        assert!(sql0.contains("'O''Brien'"));

        let sql1 = ops[1].to_sql().unwrap();
        assert_eq!(
            sql1,
            "UPDATE \"public\".\"customers\" SET \"plan\" = 'pro' WHERE \"id\" = 3;"
        );
    }
}
