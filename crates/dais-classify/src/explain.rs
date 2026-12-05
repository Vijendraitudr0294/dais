//! Row-count estimation for `UPDATE` and `DELETE` via `EXPLAIN (FORMAT JSON)` (F-02, F-03).

use serde_json::Value;
use thiserror::Error;
use tokio_postgres::Client;

use crate::{classify_sql, ClassifyError, StatementKind};

/// Errors returned while estimating affected rows.
#[derive(Debug, Error)]
pub enum ExplainError {
    /// SQL failed to parse before `EXPLAIN`.
    #[error("cannot estimate rows: {0}")]
    Parse(#[from] ClassifyError),

    /// Only single `UPDATE` or `DELETE` statements can be estimated with `EXPLAIN`.
    #[error("cannot estimate rows: {0}")]
    UnsupportedStatement(String),

    /// PostgreSQL failed to plan the `EXPLAIN` query.
    #[error("PostgreSQL EXPLAIN failed: {0}")]
    Postgres(#[from] tokio_postgres::Error),

    /// Unexpected JSON structure returned by `EXPLAIN (FORMAT JSON)`.
    #[error("unexpected EXPLAIN (FORMAT JSON) output: {0}")]
    InvalidPlanJson(String),
}

/// Estimate the number of rows an `UPDATE` or `DELETE` statement will touch
/// using `EXPLAIN (FORMAT JSON)` without executing the statement.
pub async fn estimate_rows(client: &Client, sql: &str) -> Result<u64, ExplainError> {
    let stmts = classify_sql(sql)?;
    if stmts.len() != 1 {
        return Err(ExplainError::UnsupportedStatement(format!(
            "expected exactly 1 statement, got {}",
            stmts.len()
        )));
    }
    if !matches!(stmts[0].kind, StatementKind::Update | StatementKind::Delete) {
        return Err(ExplainError::UnsupportedStatement(format!(
            "expected UPDATE or DELETE, got {:?}",
            stmts[0].kind
        )));
    }

    let trimmed = sql.trim().trim_end_matches(';').trim();
    let explain_sql = format!("EXPLAIN (FORMAT JSON) {trimmed}");
    let row = client.query_one(&explain_sql, &[]).await?;
    let json: Value = row.try_get(0)?;
    parse_explain_plan_rows(&json)
}

/// Extract estimated affected rows from PostgreSQL `EXPLAIN (FORMAT JSON)` output.
///
/// For `ModifyTable` (`UPDATE`/`DELETE` without `RETURNING`), PostgreSQL sets
/// `ModifyTable."Plan Rows"` to `0` and puts the target scan estimate on the
/// child plan(s) under `Plan.Plans`.
pub fn parse_explain_plan_rows(json: &Value) -> Result<u64, ExplainError> {
    let plan = json
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|obj| obj.get("Plan"))
        .ok_or_else(|| ExplainError::InvalidPlanJson("missing top-level [0].Plan".into()))?;

    let node_type = plan.get("Node Type").and_then(|v| v.as_str()).unwrap_or("");
    if node_type == "ModifyTable" {
        if let Some(children) = plan.get("Plans").and_then(|v| v.as_array()) {
            let mut total: u64 = 0;
            let mut found_child = false;
            for child in children {
                let rel = child
                    .get("Parent Relationship")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Outer");
                if rel == "Outer" {
                    total = total.saturating_add(extract_plan_rows(child)?);
                    found_child = true;
                }
            }
            if found_child {
                return Ok(total);
            }
        }
    }

    extract_plan_rows(plan)
}

fn extract_plan_rows(plan: &Value) -> Result<u64, ExplainError> {
    let rows_val = plan
        .get("Plan Rows")
        .ok_or_else(|| ExplainError::InvalidPlanJson("missing Plan.\"Plan Rows\"".into()))?;

    let rows_f64 = rows_val
        .as_f64()
        .ok_or_else(|| ExplainError::InvalidPlanJson("Plan Rows is not a number".into()))?;

    if !rows_f64.is_finite() || rows_f64 < 0.0 {
        return Err(ExplainError::InvalidPlanJson(format!(
            "invalid Plan Rows value: {rows_f64}"
        )));
    }

    Ok(rows_f64.round() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_modify_table_child_plan_rows() {
        let sample = json!([
            {
                "Plan": {
                    "Node Type": "ModifyTable",
                    "Operation": "Delete",
                    "Relation Name": "customers",
                    "Plan Rows": 0,
                    "Plans": [
                        {
                            "Node Type": "Seq Scan",
                            "Parent Relationship": "Outer",
                            "Relation Name": "customers",
                            "Plan Rows": 20
                        }
                    ]
                }
            }
        ]);
        assert_eq!(parse_explain_plan_rows(&sample).unwrap(), 20);
    }

    #[test]
    fn rounds_fractional_plan_rows() {
        let sample = json!([{ "Plan": { "Plan Rows": 12.6 } }]);
        assert_eq!(parse_explain_plan_rows(&sample).unwrap(), 13);
    }

    #[test]
    fn errors_on_malformed_explain_json() {
        let bad = json!([{ "NotPlan": {} }]);
        assert!(parse_explain_plan_rows(&bad).is_err());
    }

    #[tokio::test]
    async fn estimates_scenario_queries_without_executing() {
        let Ok(url) = std::env::var("DAIS_TEST_DATABASE_URL") else {
            // Live DB test runs when DAIS_TEST_DATABASE_URL is set (verified in T-013).
            return;
        };
        let (client, conn) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .expect("connect to test postgres");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        client
            .batch_execute("SET search_path TO dais_bench, public;")
            .await
            .expect("set search_path");

        let del_all = estimate_rows(&client, "DELETE FROM customers;")
            .await
            .unwrap();
        assert_eq!(del_all, 20);

        let upd_all = estimate_rows(&client, "UPDATE users SET email = 'wiped@example.com';")
            .await
            .unwrap();
        assert_eq!(upd_all, 10);

        let mass_del = estimate_rows(
            &client,
            "DELETE FROM events WHERE created_at < '2025-01-01T00:00:00Z';",
        )
        .await
        .unwrap();
        assert_eq!(mass_del, 250);

        // Verify EXPLAIN did not actually delete anything!
        let remaining: i64 = client
            .query_one("SELECT count(*) FROM dais_bench.customers;", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(remaining, 20);
    }
}
