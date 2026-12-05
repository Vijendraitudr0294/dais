//! Row-level capture schema and trigger management for DAIS (F-11).

pub mod dry_run;
pub mod shipper;

use std::collections::BTreeMap;

use thiserror::Error;
use tokio_postgres::Client;

pub use dry_run::{aggregate_counts, dry_run_preview, DryRunReport, TableDryRunCount};
pub use shipper::{ship_pending_batch, ship_records_with_retry, ShippedBatch, ShipperConfig};

/// Trigger name installed by DAIS on protected tables.
pub const CAPTURE_TRIGGER_NAME: &str = "dais_capture_trg";

/// Errors returned by `dais-capture`.
#[derive(Debug, Error)]
pub enum CaptureError {
    /// PostgreSQL execution failed.
    #[error("capture database error: {0}")]
    Postgres(#[from] tokio_postgres::Error),

    /// Invalid table identifier.
    #[error("invalid table target '{0}'")]
    InvalidTable(String),
}

/// A schema-qualified table and its primary key columns (empty if no PK).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableTarget {
    /// Schema name (e.g. `public`).
    pub schema: String,
    /// Table name (e.g. `customers`).
    pub table: String,
    /// Ordered primary key column names (empty if table has no primary key).
    pub pk_columns: Vec<String>,
}

/// SQL to create `dais_capture` schema, `dais_capture.changes` table (ARCHITECTURE §4.1),
/// and the `dais_capture.capture_row_change()` trigger function.
pub const SCHEMA_AND_FUNCTION_SQL: &str = r#"
CREATE SCHEMA IF NOT EXISTS dais_capture;

CREATE TABLE IF NOT EXISTS dais_capture.changes (
    id          bigserial PRIMARY KEY,
    txid        bigint NOT NULL DEFAULT txid_current(),
    ts          timestamptz NOT NULL DEFAULT now(),
    table_name  text NOT NULL,
    op          char(1) NOT NULL CHECK (op IN ('I', 'U', 'D')),
    pk          jsonb NOT NULL,
    before      jsonb,
    after       jsonb,
    session_id  text,
    agent_id    text,
    decision_id text
);

CREATE INDEX IF NOT EXISTS idx_dais_capture_changes_session
    ON dais_capture.changes (session_id, id);

CREATE INDEX IF NOT EXISTS idx_dais_capture_changes_txid
    ON dais_capture.changes (txid, id);

CREATE OR REPLACE FUNCTION dais_capture.capture_row_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
    v_op          char(1);
    v_before      jsonb;
    v_after       jsonb;
    v_source      jsonb;
    v_pk          jsonb := '{}'::jsonb;
    v_pk_cols     text[];
    v_col         text;
    v_session     text;
    v_agent       text;
    v_decision    text;
BEGIN
    IF TG_OP = 'INSERT' THEN
        v_op := 'I';
        v_before := NULL;
        v_after := to_jsonb(NEW);
        v_source := v_after;
    ELSIF TG_OP = 'UPDATE' THEN
        v_op := 'U';
        v_before := to_jsonb(OLD);
        v_after := to_jsonb(NEW);
        v_source := v_after;
    ELSIF TG_OP = 'DELETE' THEN
        v_op := 'D';
        v_before := to_jsonb(OLD);
        v_after := NULL;
        v_source := v_before;
    ELSE
        RETURN NULL;
    END IF;

    IF TG_NARGS > 0 AND TG_ARGV[0] <> '' THEN
        v_pk_cols := string_to_array(TG_ARGV[0], ',');
        FOREACH v_col IN ARRAY v_pk_cols LOOP
            v_pk := v_pk || jsonb_build_object(v_col, v_source -> v_col);
        END LOOP;
    ELSE
        -- No primary key: store full row image as pk per ARCHITECTURE §4.1.
        v_pk := v_source;
    END IF;

    v_session := NULLIF(current_setting('dais.session', true), '');
    v_agent := NULLIF(current_setting('dais.agent', true), '');
    v_decision := NULLIF(current_setting('dais.decision', true), '');

    INSERT INTO dais_capture.changes (
        table_name, op, pk, before, after, session_id, agent_id, decision_id
    ) VALUES (
        TG_TABLE_SCHEMA || '.' || TG_TABLE_NAME,
        v_op,
        v_pk,
        v_before,
        v_after,
        v_session,
        v_agent,
        v_decision
    );

    RETURN COALESCE(NEW, OLD);
END;
$$;
"#;

/// Escape a PostgreSQL identifier (`"` -> `""`).
pub fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Build idempotent SQL to install the DAIS capture trigger on `target`.
pub fn install_trigger_sql(target: &TableTarget) -> String {
    let qualified = format!(
        "{}.{}",
        quote_ident(&target.schema),
        quote_ident(&target.table)
    );
    let pk_arg = target.pk_columns.join(",").replace('\'', "''");
    format!(
        "DROP TRIGGER IF EXISTS {CAPTURE_TRIGGER_NAME} ON {qualified};\n\
         CREATE TRIGGER {CAPTURE_TRIGGER_NAME}\n\
         AFTER INSERT OR UPDATE OR DELETE ON {qualified}\n\
         FOR EACH ROW EXECUTE FUNCTION dais_capture.capture_row_change('{pk_arg}');"
    )
}

/// Build idempotent SQL to remove the DAIS capture trigger from `target`.
pub fn uninstall_trigger_sql(target: &TableTarget) -> String {
    let qualified = format!(
        "{}.{}",
        quote_ident(&target.schema),
        quote_ident(&target.table)
    );
    format!("DROP TRIGGER IF EXISTS {CAPTURE_TRIGGER_NAME} ON {qualified};")
}

/// Ensure `dais_capture.changes` and `dais_capture.capture_row_change()` exist.
pub async fn ensure_capture_schema(client: &Client) -> Result<(), CaptureError> {
    client.batch_execute(SCHEMA_AND_FUNCTION_SQL).await?;
    Ok(())
}

/// Install capture triggers on all `tables`.
pub async fn install_triggers(client: &Client, tables: &[TableTarget]) -> Result<(), CaptureError> {
    ensure_capture_schema(client).await?;
    for t in tables {
        client.batch_execute(&install_trigger_sql(t)).await?;
    }
    Ok(())
}

/// Uninstall capture triggers from all `tables`.
pub async fn uninstall_triggers(
    client: &Client,
    tables: &[TableTarget],
) -> Result<(), CaptureError> {
    for t in tables {
        client.batch_execute(&uninstall_trigger_sql(t)).await?;
    }
    Ok(())
}

/// Discover user tables matching `patterns` (e.g. `["*"]` or `["public.customers"]`)
/// along with their primary key columns, excluding internal DAIS and system schemas.
pub async fn discover_protected_tables(
    client: &Client,
    patterns: &[String],
) -> Result<Vec<TableTarget>, CaptureError> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                c.relname AS table_name,
                COALESCE(
                    array_agg(a.attname ORDER BY k.ord) FILTER (WHERE a.attname IS NOT NULL),
                    ARRAY[]::text[]
                ) AS pk_cols
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            LEFT JOIN pg_index i ON i.indrelid = c.oid AND i.indisprimary
            LEFT JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord) ON true
            LEFT JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum AND NOT a.attisdropped
            WHERE c.relkind IN ('r', 'p')
              AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'dais_capture', 'dais_quarantine')
              AND n.nspname NOT LIKE 'pg_toast%'
            GROUP BY n.nspname, c.relname
            ORDER BY n.nspname, c.relname
            "#,
            &[],
        )
        .await?;

    let include_all = patterns.iter().any(|p| p == "*");
    let mut out = Vec::new();
    let mut seen: BTreeMap<(String, String), TableTarget> = BTreeMap::new();

    for row in rows {
        let schema: String = row.get(0);
        let table: String = row.get(1);
        let pk_columns: Vec<String> = row.get(2);
        let fq = format!("{schema}.{table}");

        let matched = include_all
            || patterns
                .iter()
                .any(|p| p == &fq || (!p.contains('.') && p == &table));
        if matched {
            seen.entry((schema.clone(), table.clone()))
                .or_insert(TableTarget {
                    schema,
                    table,
                    pk_columns,
                });
        }
    }

    out.extend(seen.into_values());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_install_and_uninstall_trigger_sql() {
        let target = TableTarget {
            schema: "public".into(),
            table: "customers".into(),
            pk_columns: vec!["id".into()],
        };
        let install = install_trigger_sql(&target);
        assert!(install
            .contains("DROP TRIGGER IF EXISTS dais_capture_trg ON \"public\".\"customers\";"));
        assert!(install.contains("AFTER INSERT OR UPDATE OR DELETE ON \"public\".\"customers\""));
        assert!(install.contains("dais_capture.capture_row_change('id')"));

        let uninstall = uninstall_trigger_sql(&target);
        assert_eq!(
            uninstall,
            "DROP TRIGGER IF EXISTS dais_capture_trg ON \"public\".\"customers\";"
        );
    }

    #[test]
    fn quotes_identifiers_with_embedded_quotes() {
        assert_eq!(quote_ident("my\"table"), "\"my\"\"table\"");
    }

    #[tokio::test]
    async fn captures_insert_update_delete_and_cascade_with_tags() {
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
                "DROP SCHEMA IF EXISTS dais_cap_test CASCADE;
                 CREATE SCHEMA dais_cap_test;
                 CREATE TABLE dais_cap_test.parents (id int PRIMARY KEY, name text);
                 CREATE TABLE dais_cap_test.children (
                     id int PRIMARY KEY,
                     parent_id int REFERENCES dais_cap_test.parents(id) ON DELETE CASCADE
                 );",
            )
            .await
            .unwrap();

        let targets = vec![
            TableTarget {
                schema: "dais_cap_test".into(),
                table: "parents".into(),
                pk_columns: vec!["id".into()],
            },
            TableTarget {
                schema: "dais_cap_test".into(),
                table: "children".into(),
                pk_columns: vec!["id".into()],
            },
        ];
        install_triggers(&client, &targets).await.unwrap();

        client
            .batch_execute(
                "DELETE FROM dais_capture.changes WHERE table_name LIKE 'dais_cap_test.%';
                 BEGIN;
                 SET LOCAL dais.session = 'S_CAP_1';
                 SET LOCAL dais.agent = 'cursor-42';
                 SET LOCAL dais.decision = 'dec_99';
                 INSERT INTO dais_cap_test.parents VALUES (1, 'Acme');
                 INSERT INTO dais_cap_test.children VALUES (10, 1);
                 UPDATE dais_cap_test.parents SET name = 'Acme2' WHERE id = 1;
                 DELETE FROM dais_cap_test.parents WHERE id = 1;
                 COMMIT;",
            )
            .await
            .unwrap();

        let rows = client
            .query(
                "SELECT table_name, op::text, session_id, agent_id, decision_id
                 FROM dais_capture.changes
                 WHERE table_name LIKE 'dais_cap_test.%'
                 ORDER BY id;",
                &[],
            )
            .await
            .unwrap();

        // 2 inserts + 1 update + 1 parent delete + 1 FK cascade child delete = 5 records!
        assert_eq!(rows.len(), 5);
        for r in &rows {
            assert_eq!(r.get::<_, Option<String>>(2).as_deref(), Some("S_CAP_1"));
            assert_eq!(r.get::<_, Option<String>>(3).as_deref(), Some("cursor-42"));
            assert_eq!(r.get::<_, Option<String>>(4).as_deref(), Some("dec_99"));
        }

        uninstall_triggers(&client, &targets).await.unwrap();
        client
            .batch_execute("DROP SCHEMA dais_cap_test CASCADE;")
            .await
            .unwrap();
    }
}
