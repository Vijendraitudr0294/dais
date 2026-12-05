//! Transactional undo executor with FK ordering, batching, and checksum verification (F-14).

use std::collections::BTreeMap;

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio_postgres::Client;

use crate::error::UndoError;
use crate::inverse::InverseOp;

/// Configuration for [`apply_undo_in_tx`].
#[derive(Debug, Clone)]
pub struct ApplyConfig {
    /// Maximum statements executed per batch inside the transaction.
    pub batch_size: usize,
    /// Whether to verify row existence/values before `COMMIT`.
    pub verify_checksum: bool,
}

impl Default for ApplyConfig {
    fn default() -> Self {
        Self {
            batch_size: 500,
            verify_checksum: true,
        }
    }
}

/// Summary of an applied undo transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyResult {
    /// Total inverse operations executed.
    pub applied_ops: usize,
    /// Number of batches executed inside the transaction.
    pub batches: usize,
    /// Whether post-apply verification succeeded before commit.
    pub verified: bool,
}

/// Compute a deterministic SHA-256 checksum over a JSON row map (sorted keys).
pub fn row_checksum(row: &Map<String, Value>) -> String {
    let canonical: BTreeMap<&String, &Value> = row.iter().collect();
    let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Order inverse operations respecting foreign-key dependencies (`fk_edges`: `(child, parent)`):
/// - `Insert` restores **parents before children** (ascending FK depth).
/// - `Delete` removes **children before parents** (descending FK depth).
/// - `Update` runs in the middle preserving original order.
pub fn order_ops_for_fk(ops: &[InverseOp], fk_edges: &[(String, String)]) -> Vec<InverseOp> {
    let mut depth: BTreeMap<String, usize> = BTreeMap::new();
    for op in ops {
        depth.entry(op.table_name().to_string()).or_insert(0);
    }
    for (child, parent) in fk_edges {
        depth.entry(child.clone()).or_insert(0);
        depth.entry(parent.clone()).or_insert(0);
    }

    // Relax topological depths up to |V| times (gracefully handles cycles).
    let max_iters = depth.len().max(1);
    for _ in 0..max_iters {
        let mut changed = false;
        for (child, parent) in fk_edges {
            if child == parent {
                continue;
            }
            let p_depth = depth.get(parent).copied().unwrap_or(0);
            let c_depth = depth.get(child).copied().unwrap_or(0);
            if c_depth <= p_depth {
                depth.insert(child.clone(), (p_depth + 1).min(max_iters));
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut indexed: Vec<(usize, &InverseOp)> = ops.iter().enumerate().collect();
    indexed.sort_by_key(|(orig_idx, op)| {
        let d = depth.get(op.table_name()).copied().unwrap_or(0);
        match op {
            // 0: Inserts (parents before children -> ascending depth)
            InverseOp::Insert { .. } => (0u8, d, *orig_idx),
            // 1: Updates (original reverse order)
            InverseOp::Update { .. } => (1u8, 0, *orig_idx),
            // 2: Deletes (children before parents -> descending depth)
            InverseOp::Delete { .. } => (2u8, usize::MAX - d, *orig_idx),
        }
    });

    indexed.into_iter().map(|(_, op)| op.clone()).collect()
}

/// Query `(child_table, parent_table)` foreign-key edges from `pg_constraint`.
pub async fn query_fk_edges(client: &Client) -> Result<Vec<(String, String)>, UndoError> {
    let rows = client
        .query(
            "SELECT
                cn.nspname || '.' || c.relname AS child_table,
                pn.nspname || '.' || p.relname AS parent_table
             FROM pg_constraint fk
             JOIN pg_class c ON c.oid = fk.conrelid
             JOIN pg_namespace cn ON cn.oid = c.relnamespace
             JOIN pg_class p ON p.oid = fk.confrelid
             JOIN pg_namespace pn ON pn.oid = p.relnamespace
             WHERE fk.contype = 'f';",
            &[],
        )
        .await?;

    Ok(rows
        .into_iter()
        .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
        .collect())
}

/// Apply `ops` in a single PostgreSQL transaction with FK ordering, batching,
/// and optional post-apply verification before `COMMIT`.
pub async fn apply_undo_in_tx(
    client: &Client,
    ops: &[InverseOp],
    fk_edges: &[(String, String)],
    cfg: &ApplyConfig,
) -> Result<ApplyResult, UndoError> {
    if ops.is_empty() {
        return Ok(ApplyResult {
            applied_ops: 0,
            batches: 0,
            verified: true,
        });
    }

    let ordered = order_ops_for_fk(ops, fk_edges);
    let batch_size = cfg.batch_size.max(1);

    client
        .batch_execute("BEGIN; SET CONSTRAINTS ALL DEFERRED;")
        .await?;

    let exec_res = async {
        let mut batches = 0usize;
        for chunk in ordered.chunks(batch_size) {
            let mut sql_batch = String::new();
            for op in chunk {
                sql_batch.push_str(&op.to_sql()?);
                sql_batch.push('\n');
            }
            client.batch_execute(&sql_batch).await?;
            batches += 1;
        }

        if cfg.verify_checksum {
            for op in &ordered {
                verify_op_in_tx(client, op).await?;
            }
        }

        Ok::<ApplyResult, UndoError>(ApplyResult {
            applied_ops: ordered.len(),
            batches,
            verified: cfg.verify_checksum,
        })
    }
    .await;

    match exec_res {
        Ok(res) => {
            client.batch_execute("COMMIT;").await?;
            Ok(res)
        }
        Err(err) => {
            let _ = client.batch_execute("ROLLBACK;").await;
            Err(err)
        }
    }
}

async fn verify_op_in_tx(client: &Client, op: &InverseOp) -> Result<(), UndoError> {
    match op {
        InverseOp::Insert { table_name, row } => {
            let tbl = quote_table_name(table_name)?;
            let where_clause = render_where(row)?;
            let check_sql = format!("SELECT count(*)::bigint FROM {tbl} WHERE {where_clause};");
            let count: i64 = client.query_one(&check_sql, &[]).await?.get(0);
            if count < 1 {
                return Err(UndoError::VerificationFailed(format!(
                    "restored row not found in {table_name}"
                )));
            }
        }
        InverseOp::Update {
            table_name,
            pk,
            set_columns,
        } => {
            let tbl = quote_table_name(table_name)?;
            let mut combined = pk.clone();
            for (k, v) in set_columns {
                combined.insert(k.clone(), v.clone());
            }
            let where_clause = render_where(&combined)?;
            let check_sql = format!("SELECT count(*)::bigint FROM {tbl} WHERE {where_clause};");
            let count: i64 = client.query_one(&check_sql, &[]).await?.get(0);
            if count < 1 {
                return Err(UndoError::VerificationFailed(format!(
                    "updated row values mismatch in {table_name}"
                )));
            }
        }
        InverseOp::Delete { table_name, pk } => {
            let tbl = quote_table_name(table_name)?;
            let where_clause = render_where(pk)?;
            let check_sql = format!("SELECT count(*)::bigint FROM {tbl} WHERE {where_clause};");
            let count: i64 = client.query_one(&check_sql, &[]).await?.get(0);
            if count != 0 {
                return Err(UndoError::VerificationFailed(format!(
                    "deleted row still present in {table_name}"
                )));
            }
        }
    }
    Ok(())
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

fn quote_table_name(table_name: &str) -> Result<String, UndoError> {
    let trimmed = table_name.trim();
    if let Some((schema, table)) = trimmed.split_once('.') {
        if schema.is_empty() || table.is_empty() {
            return Err(UndoError::InvalidTableName(table_name.to_string()));
        }
        Ok(format!("{}.{}", quote_ident(schema), quote_ident(table)))
    } else if trimmed.is_empty() {
        Err(UndoError::InvalidTableName(table_name.to_string()))
    } else {
        Ok(quote_ident(trimmed))
    }
}

fn render_where(map: &Map<String, Value>) -> Result<String, UndoError> {
    if map.is_empty() {
        return Err(UndoError::InvalidRecord {
            record_id: 0,
            reason: "empty verification predicate".into(),
        });
    }
    let parts: Vec<String> = map
        .iter()
        .map(|(k, v)| match v {
            Value::Null => format!("{} IS NULL", quote_ident(k)),
            Value::Bool(b) => format!("{} = {}", quote_ident(k), if *b { "TRUE" } else { "FALSE" }),
            Value::Number(n) => format!("{} = {n}", quote_ident(k)),
            Value::String(s) => format!("{} = '{}'", quote_ident(k), s.replace('\'', "''")),
            Value::Array(_) | Value::Object(_) => {
                let j = v.to_string().replace('\'', "''");
                format!("{} = '{j}'::jsonb", quote_ident(k))
            }
        })
        .collect();
    Ok(parts.join(" AND "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_inverse_ops, plan_undo, UndoScope};
    use dais_core::{ChangeOp, ChangeRecord};
    use serde_json::json;

    #[test]
    fn orders_inserts_parents_before_children_and_deletes_children_before_parents() {
        let edges = vec![
            ("public.projects".into(), "public.organizations".into()),
            ("public.api_keys".into(), "public.projects".into()),
        ];

        let mut ins_key = Map::new();
        ins_key.insert("id".into(), json!(1));
        let mut ins_proj = Map::new();
        ins_proj.insert("id".into(), json!(1));
        let mut ins_org = Map::new();
        ins_org.insert("id".into(), json!(1));

        let ops = vec![
            InverseOp::Insert {
                table_name: "public.api_keys".into(),
                row: ins_key.clone(),
            },
            InverseOp::Insert {
                table_name: "public.projects".into(),
                row: ins_proj.clone(),
            },
            InverseOp::Insert {
                table_name: "public.organizations".into(),
                row: ins_org.clone(),
            },
            InverseOp::Delete {
                table_name: "public.organizations".into(),
                pk: ins_org,
            },
            InverseOp::Delete {
                table_name: "public.api_keys".into(),
                pk: ins_key,
            },
        ];

        let ordered = order_ops_for_fk(&ops, &edges);
        assert_eq!(ordered[0].table_name(), "public.organizations");
        assert_eq!(ordered[1].table_name(), "public.projects");
        assert_eq!(ordered[2].table_name(), "public.api_keys");
        // Deletes: child (api_keys) before parent (organizations)
        assert_eq!(ordered[3].table_name(), "public.api_keys");
        assert_eq!(ordered[4].table_name(), "public.organizations");
    }

    #[test]
    fn recovers_replit_and_pocketos_style_scenarios_with_checksums() {
        // Replit-style: agent deletes all customers; PocketOS-style: FK cascade deletes org->projects->keys
        // + human edits customer 1's notes on an updated row.
        let org_row = json!({"id": 1, "name": "Acme"});
        let proj_row = json!({"id": 10, "org_id": 1, "name": "Web"});
        let key_row = json!({"id": 100, "project_id": 10, "key_prefix": "pk_1"});

        let records = vec![
            ChangeRecord {
                id: 1,
                txid: 50,
                ts: "2026-12-05T10:00:00Z".into(),
                table_name: "public.api_keys".into(),
                op: ChangeOp::Delete,
                pk: json!({"id": 100}),
                before: Some(key_row.clone()),
                after: None,
                session_id: Some("S_INCIDENT".into()),
                agent_id: Some("replit-agent".into()),
                decision_id: Some("dec_1".into()),
            },
            ChangeRecord {
                id: 2,
                txid: 50,
                ts: "2026-12-05T10:00:00Z".into(),
                table_name: "public.projects".into(),
                op: ChangeOp::Delete,
                pk: json!({"id": 10}),
                before: Some(proj_row.clone()),
                after: None,
                session_id: Some("S_INCIDENT".into()),
                agent_id: Some("replit-agent".into()),
                decision_id: Some("dec_1".into()),
            },
            ChangeRecord {
                id: 3,
                txid: 50,
                ts: "2026-12-05T10:00:00Z".into(),
                table_name: "public.organizations".into(),
                op: ChangeOp::Delete,
                pk: json!({"id": 1}),
                before: Some(org_row.clone()),
                after: None,
                session_id: Some("S_INCIDENT".into()),
                agent_id: Some("replit-agent".into()),
                decision_id: Some("dec_1".into()),
            },
            ChangeRecord {
                id: 4,
                txid: 51,
                ts: "2026-12-05T10:00:02Z".into(),
                table_name: "public.customers".into(),
                op: ChangeOp::Update,
                pk: json!({"id": 5}),
                before: Some(json!({"id": 5, "plan": "pro", "notes": "ok"})),
                after: Some(json!({"id": 5, "plan": "free", "notes": "ok"})),
                session_id: Some("S_INCIDENT".into()),
                agent_id: Some("replit-agent".into()),
                decision_id: Some("dec_2".into()),
            },
        ];

        let scope = UndoScope {
            session_id: Some("S_INCIDENT".into()),
            ..Default::default()
        };
        // Verify inverse ops & conflict-aware plan with interleaved human edit on customer 5.
        let inv = build_inverse_ops(&records, &scope).unwrap();
        assert_eq!(inv.len(), 4);

        let plan = plan_undo(&records, &scope, |tbl, pk| {
            if tbl == "public.customers" && pk.get("id") == Some(&json!(5)) {
                Some(
                    json!({"id": 5, "plan": "free", "notes": "human-note"})
                        .as_object()
                        .unwrap()
                        .clone(),
                )
            } else {
                None
            }
        })
        .unwrap();

        assert_eq!(plan.safe_count(), 3);
        assert_eq!(plan.merged_count(), 1);
        assert_eq!(plan.conflict_count(), 0);

        let resolved = plan.resolve(&BTreeMap::new());
        let edges = vec![
            ("public.projects".into(), "public.organizations".into()),
            ("public.api_keys".into(), "public.projects".into()),
        ];
        let ordered = order_ops_for_fk(&resolved, &edges);

        // Parents must be restored before children: organizations -> projects -> api_keys -> update customers
        assert_eq!(ordered[0].table_name(), "public.organizations");
        assert_eq!(ordered[1].table_name(), "public.projects");
        assert_eq!(ordered[2].table_name(), "public.api_keys");
        assert_eq!(ordered[3].table_name(), "public.customers");

        // Checksum determinism check
        let cs1 = row_checksum(org_row.as_object().unwrap());
        let cs2 = row_checksum(org_row.as_object().unwrap());
        assert_eq!(cs1, cs2);
        assert!(cs1.starts_with("sha256:"));
    }
}
