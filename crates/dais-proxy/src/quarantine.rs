//! Soft `DROP TABLE` rewrite into `dais_quarantine` and restore helpers (F-05).

use std::time::{SystemTime, UNIX_EPOCH};

use dais_classify::extract_drop_table_targets;

use crate::error::ProxyError;

/// Schema where soft-dropped tables are quarantined.
pub const QUARANTINE_SCHEMA: &str = "dais_quarantine";

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Current UNIX timestamp in seconds.
pub fn current_unix_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Rewrite a `DROP TABLE` statement into `ALTER TABLE ... SET SCHEMA dais_quarantine`
/// with a timestamped name `<schema>__<table>__<unix_ts>`.
pub fn rewrite_drop_table_sql(sql: &str, unix_ts: u64) -> Result<String, ProxyError> {
    let targets = extract_drop_table_targets(sql)
        .map_err(|e| ProxyError::Protocol(format!("failed to parse DROP TABLE: {e}")))?;
    if targets.is_empty() {
        return Err(ProxyError::Protocol(
            "expected at least one table target in DROP TABLE".into(),
        ));
    }

    let mut out = format!(
        "CREATE SCHEMA IF NOT EXISTS {};\n",
        quote_ident(QUARANTINE_SCHEMA)
    );
    for (schema_opt, table) in targets {
        let schema = schema_opt.unwrap_or_else(|| "public".to_string());
        let q_schema = quote_ident(&schema);
        let q_table = quote_ident(&table);
        let q_quarantine = quote_ident(QUARANTINE_SCHEMA);
        let stamped = format!("{schema}__{table}__{unix_ts}");
        let q_stamped = quote_ident(&stamped);

        out.push_str(&format!(
            "ALTER TABLE {q_schema}.{q_table} SET SCHEMA {q_quarantine};\n\
             ALTER TABLE {q_quarantine}.{q_table} RENAME TO {q_stamped};\n"
        ));
    }
    Ok(out)
}

/// Parse `<schema>__<table>__<unix_ts>` into `(schema, table)`.
pub fn parse_quarantined_name(quarantined_name: &str) -> Result<(String, String), ProxyError> {
    let (prefix, ts_part) = quarantined_name.rsplit_once("__").ok_or_else(|| {
        ProxyError::Protocol(format!(
            "invalid quarantined table name '{quarantined_name}': expected <schema>__<table>__<ts>"
        ))
    })?;
    if ts_part.is_empty() || !ts_part.chars().all(|c| c.is_ascii_digit()) {
        return Err(ProxyError::Protocol(format!(
            "invalid quarantined table timestamp in '{quarantined_name}'"
        )));
    }
    let (schema, table) = prefix.split_once("__").ok_or_else(|| {
        ProxyError::Protocol(format!(
            "invalid quarantined table name '{quarantined_name}': expected <schema>__<table>__<ts>"
        ))
    })?;
    if schema.is_empty() || table.is_empty() {
        return Err(ProxyError::Protocol(format!(
            "empty schema or table in quarantined name '{quarantined_name}'"
        )));
    }
    Ok((schema.to_string(), table.to_string()))
}

/// Build SQL to restore a quarantined table back to its original (or overridden) schema and name.
pub fn restore_table_sql(
    quarantined_name: &str,
    target_schema: Option<&str>,
    target_table: Option<&str>,
) -> Result<String, ProxyError> {
    let (orig_schema, orig_table) = parse_quarantined_name(quarantined_name)?;
    let schema = target_schema.unwrap_or(&orig_schema);
    let table = target_table.unwrap_or(&orig_table);

    let q_quarantine = quote_ident(QUARANTINE_SCHEMA);
    let q_src = quote_ident(quarantined_name);
    let q_table = quote_ident(table);
    let q_schema = quote_ident(schema);

    Ok(format!(
        "ALTER TABLE {q_quarantine}.{q_src} RENAME TO {q_table};\n\
         ALTER TABLE {q_quarantine}.{q_table} SET SCHEMA {q_schema};"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_drop_table_to_quarantine_and_builds_restore() {
        let rewritten = rewrite_drop_table_sql("DROP TABLE invoices;", 1_765_000_000).unwrap();
        assert!(rewritten.contains("CREATE SCHEMA IF NOT EXISTS \"dais_quarantine\";"));
        assert!(rewritten
            .contains("ALTER TABLE \"public\".\"invoices\" SET SCHEMA \"dais_quarantine\";"));
        assert!(rewritten.contains("RENAME TO \"public__invoices__1765000000\";"));

        let restore = restore_table_sql("public__invoices__1765000000", None, None).unwrap();
        assert!(restore.contains("RENAME TO \"invoices\";"));
        assert!(restore.contains("SET SCHEMA \"public\";"));
    }

    #[test]
    fn parses_custom_schema_and_table_with_underscores() {
        let (schema, table) =
            parse_quarantined_name("dais_bench__user_orders__1765000000").unwrap();
        assert_eq!(schema, "dais_bench");
        assert_eq!(table, "user_orders");
    }
}
