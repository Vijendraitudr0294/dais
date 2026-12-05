//! Transactional dry-run preview for held writes and DDL (F-04).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio_postgres::Client;

use crate::CaptureError;

static NEXT_DRY_RUN_ID: AtomicU64 = AtomicU64::new(1);

/// Per-table affected row counts collected during a dry-run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TableDryRunCount {
    /// Schema-qualified table name.
    pub table_name: String,
    /// Rows inserted.
    pub inserts: u64,
    /// Rows updated.
    pub updates: u64,
    /// Rows deleted (including FK cascades).
    pub deletes: u64,
}

impl TableDryRunCount {
    /// Total rows touched on this table.
    pub fn total(&self) -> u64 {
        self.inserts + self.updates + self.deletes
    }
}

/// Summary of a transactional dry-run preview.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunReport {
    /// Per-table row counts sorted by table name.
    pub tables: Vec<TableDryRunCount>,
    /// Total affected rows across all tables.
    pub total_rows: u64,
}

/// Aggregate raw `(table_name, op, count)` rows from `dais_capture.changes` into a [`DryRunReport`].
pub fn aggregate_counts(rows: &[(String, String, i64)]) -> DryRunReport {
    let mut by_table: BTreeMap<String, TableDryRunCount> = BTreeMap::new();
    let mut total_rows = 0u64;

    for (table_name, op, count) in rows {
        let count_u64 = u64::try_from(*count).unwrap_or(0);
        let entry = by_table
            .entry(table_name.clone())
            .or_insert_with(|| TableDryRunCount {
                table_name: table_name.clone(),
                ..Default::default()
            });
        match op.as_str() {
            "I" => entry.inserts += count_u64,
            "U" => entry.updates += count_u64,
            "D" => entry.deletes += count_u64,
            _ => {}
        }
        total_rows += count_u64;
    }

    DryRunReport {
        tables: by_table.into_values().collect(),
        total_rows,
    }
}

/// Execute `sql` inside a transaction (`BEGIN; SET LOCAL ...; <sql>; ...; ROLLBACK;`),
/// collect per-table row counts from `dais_capture.changes`, and roll back so nothing persists.
pub async fn dry_run_preview(client: &Client, sql: &str) -> Result<DryRunReport, CaptureError> {
    let dry_id = format!("dryrun_{}", NEXT_DRY_RUN_ID.fetch_add(1, Ordering::Relaxed));

    client.batch_execute("BEGIN;").await?;
    let exec_res = async {
        let set_sql = format!("SET LOCAL dais.session = '{dry_id}';");
        client.batch_execute(&set_sql).await?;
        client.batch_execute(sql).await?;

        let rows = client
            .query(
                "SELECT table_name, op::text, count(*)::bigint
                 FROM dais_capture.changes
                 WHERE session_id = $1
                 GROUP BY table_name, op
                 ORDER BY table_name, op;",
                &[&dry_id],
            )
            .await?;

        let raw: Vec<(String, String, i64)> = rows
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect();
        Ok::<DryRunReport, CaptureError>(aggregate_counts(&raw))
    }
    .await;

    // Always roll back, even if the held statement errored.
    let _ = client.batch_execute("ROLLBACK;").await;
    exec_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ensure_capture_schema, install_triggers, TableTarget};

    #[test]
    fn aggregates_per_table_counts() {
        let raw = vec![
            ("public.orders".into(), "D".into(), 12),
            ("public.customers".into(), "U".into(), 3),
            ("public.customers".into(), "D".into(), 1),
        ];
        let report = aggregate_counts(&raw);
        assert_eq!(report.total_rows, 16);
        assert_eq!(report.tables.len(), 2);
        assert_eq!(report.tables[0].table_name, "public.customers");
        assert_eq!(report.tables[0].updates, 3);
        assert_eq!(report.tables[0].deletes, 1);
        assert_eq!(report.tables[0].total(), 4);
        assert_eq!(report.tables[1].table_name, "public.orders");
        assert_eq!(report.tables[1].deletes, 12);
    }

    #[tokio::test]
    async fn dry_run_collects_cascade_counts_and_rolls_back_cleanly() {
        let Ok(url) = std::env::var("DAIS_TEST_DATABASE_URL") else {
            return;
        };
        let (client, conn) = tokio_postgres::connect(&url, tokio_postgres::NoTls)
            .await
            .expect("connect to test postgres");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        ensure_capture_schema(&client).await.unwrap();
        client
            .batch_execute(
                "DROP SCHEMA IF EXISTS dais_dry_test CASCADE;
                 CREATE SCHEMA dais_dry_test;
                 CREATE TABLE dais_dry_test.orgs (id int PRIMARY KEY, name text);
                 CREATE TABLE dais_dry_test.projects (
                     id int PRIMARY KEY,
                     org_id int REFERENCES dais_dry_test.orgs(id) ON DELETE CASCADE
                 );
                 INSERT INTO dais_dry_test.orgs VALUES (1, 'Acme'), (2, 'Beta');
                 INSERT INTO dais_dry_test.projects VALUES (10, 1), (11, 1), (12, 2);",
            )
            .await
            .unwrap();

        let targets = vec![
            TableTarget {
                schema: "dais_dry_test".into(),
                table: "orgs".into(),
                pk_columns: vec!["id".into()],
            },
            TableTarget {
                schema: "dais_dry_test".into(),
                table: "projects".into(),
                pk_columns: vec!["id".into()],
            },
        ];
        install_triggers(&client, &targets).await.unwrap();

        let report = dry_run_preview(&client, "DELETE FROM dais_dry_test.orgs WHERE id = 1;")
            .await
            .unwrap();
        assert_eq!(report.total_rows, 3);
        assert_eq!(report.tables.len(), 2);
        assert_eq!(report.tables[0].table_name, "dais_dry_test.orgs");
        assert_eq!(report.tables[0].deletes, 1);
        assert_eq!(report.tables[1].table_name, "dais_dry_test.projects");
        assert_eq!(report.tables[1].deletes, 2);

        // Verify nothing persisted after rollback.
        let orgs_left: i64 = client
            .query_one("SELECT count(*) FROM dais_dry_test.orgs;", &[])
            .await
            .unwrap()
            .get(0);
        let projects_left: i64 = client
            .query_one("SELECT count(*) FROM dais_dry_test.projects;", &[])
            .await
            .unwrap()
            .get(0);
        assert_eq!(orgs_left, 2);
        assert_eq!(projects_left, 3);

        client
            .batch_execute("DROP SCHEMA dais_dry_test CASCADE;")
            .await
            .unwrap();
    }
}
