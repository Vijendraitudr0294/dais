//! SQL statement classifier using `pg_query` (`libpg_query` bindings) (F-02).

pub mod dlp;
pub mod explain;
pub mod hardening;
pub mod injection;
pub mod summary;

pub use dlp::{
    evaluate_dlp, evaluate_export_bytes, mask_field, redact_row, DlpAction, DlpEvaluation,
    DlpFinding, DlpPolicy, DlpViolationKind, MaskingRule, SensitiveFieldTag,
};
pub use injection::{
    assert_policy_provenance, assert_trusted_provenance, inspect_untrusted_content,
    ContentProvenance, InjectionFinding, InjectionSignal, ProvenanceError, TaggedContent,
};
pub use summary::{format_thousands, summarize_raw_stmt, summarize_sql};

use std::collections::BTreeSet;

use pg_query::protobuf::{node::Node as NodeEnum, AlterTableType, ObjectType, RawStmt};
use thiserror::Error;

/// Errors returned when parsing or classifying SQL.
#[derive(Debug, Error)]
pub enum ClassifyError {
    /// `pg_query` failed to parse the SQL text.
    #[error("SQL parse error: {0}")]
    Parse(String),
}

/// High-level SQL statement kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatementKind {
    Select,
    Insert,
    Update,
    Delete,
    Truncate,
    Drop,
    Alter,
    Do,
    Call,
    Create,
    Transaction,
    Other,
}

impl StatementKind {
    /// Returns `true` if this statement kind can mutate data or schema.
    pub fn is_write_or_ddl(self) -> bool {
        !matches!(self, Self::Select | Self::Transaction)
    }
}

/// Specific DDL sub-classification relevant to firewall policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DdlType {
    DropTable,
    DropDatabase,
    DropOther,
    AlterDropColumn,
    AlterOther,
    Truncate,
    Create,
}

/// Classification output for a single parsed SQL statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedStatement {
    /// Statement kind.
    pub kind: StatementKind,
    /// Schema-qualified or unqualified table names referenced.
    pub tables: Vec<String>,
    /// Whether `UPDATE` or `DELETE` has a `WHERE` clause (`false` for other kinds).
    pub has_where: bool,
    /// Functions called anywhere in the statement.
    pub functions: Vec<String>,
    /// Specific DDL classification, if applicable.
    pub ddl_type: Option<DdlType>,
    /// Whether the statement targets `dais_capture` / `dais_quarantine` schemas,
    /// `dais_capture_trg`, or disables table triggers.
    pub touches_dais_internal: bool,
}

/// Parse `sql` with `pg_query` and classify every statement in the batch.
pub fn classify_sql(sql: &str) -> Result<Vec<ClassifiedStatement>, ClassifyError> {
    let parsed = pg_query::parse(sql).map_err(|e| ClassifyError::Parse(e.to_string()))?;
    let all_tables = dedup_sorted(parsed.tables());
    let mut fn_names = parsed.functions();
    for raw in &parsed.protobuf.stmts {
        if let Some(stmt_node) = &raw.stmt {
            collect_functions_in_node(stmt_node, &mut fn_names);
        }
    }
    let all_functions = dedup_sorted(fn_names);
    let multi_stmt = parsed.protobuf.stmts.len() > 1;

    let mut out = Vec::with_capacity(parsed.protobuf.stmts.len());
    for raw in &parsed.protobuf.stmts {
        let mut classified = classify_raw_stmt(raw);
        if !multi_stmt {
            if classified.tables.is_empty() {
                classified.tables = all_tables.clone();
            }
            if classified.functions.is_empty() {
                classified.functions = all_functions.clone();
            }
        } else {
            // In multi-statement batches, keep statement-local tables where extracted,
            // and attach functions/tables from the parse result if none were extracted locally.
            if classified.functions.is_empty() && !all_functions.is_empty() {
                classified.functions = all_functions.clone();
            }
            if classified.tables.is_empty() && !all_tables.is_empty() {
                classified.tables = all_tables.clone();
            }
        }
        if !classified.touches_dais_internal {
            classified.touches_dais_internal = classified
                .tables
                .iter()
                .chain(classified.functions.iter())
                .any(|name| is_dais_internal_name(name));
        }
        out.push(classified);
    }

    Ok(out)
}

fn classify_raw_stmt(raw: &RawStmt) -> ClassifiedStatement {
    let Some(node) = raw.stmt.as_ref().and_then(|s| s.node.as_ref()) else {
        return empty_classification(StatementKind::Other);
    };

    match node {
        NodeEnum::SelectStmt(_) => empty_classification(StatementKind::Select),
        NodeEnum::InsertStmt(ins) => {
            let mut c = empty_classification(StatementKind::Insert);
            if let Some(rel) = &ins.relation {
                c.tables.push(format_range_var(rel));
            }
            c
        }
        NodeEnum::UpdateStmt(upd) => {
            let mut c = empty_classification(StatementKind::Update);
            c.has_where = upd.where_clause.is_some();
            if let Some(rel) = &upd.relation {
                c.tables.push(format_range_var(rel));
            }
            c
        }
        NodeEnum::DeleteStmt(del) => {
            let mut c = empty_classification(StatementKind::Delete);
            c.has_where = del.where_clause.is_some();
            if let Some(rel) = &del.relation {
                c.tables.push(format_range_var(rel));
            }
            c
        }
        NodeEnum::TruncateStmt(trunc) => {
            let mut c = empty_classification(StatementKind::Truncate);
            c.ddl_type = Some(DdlType::Truncate);
            for n in &trunc.relations {
                if let Some(NodeEnum::RangeVar(rv)) = &n.node {
                    c.tables.push(format_range_var(rv));
                }
            }
            c
        }
        NodeEnum::DropStmt(drop) => {
            let mut c = empty_classification(StatementKind::Drop);
            c.ddl_type = Some(match ObjectType::try_from(drop.remove_type) {
                Ok(ObjectType::ObjectTable) => DdlType::DropTable,
                _ => DdlType::DropOther,
            });
            for obj in &drop.objects {
                if drop_object_touches_dais(obj) {
                    c.touches_dais_internal = true;
                }
            }
            c
        }
        NodeEnum::DropdbStmt(_) => {
            let mut c = empty_classification(StatementKind::Drop);
            c.ddl_type = Some(DdlType::DropDatabase);
            c
        }
        NodeEnum::AlterTableStmt(alter) => {
            let mut c = empty_classification(StatementKind::Alter);
            if let Some(rel) = &alter.relation {
                c.tables.push(format_range_var(rel));
            }
            let mut has_drop_col = false;
            let mut touches_trig = false;
            for cmd_node in &alter.cmds {
                if let Some(NodeEnum::AlterTableCmd(cmd)) = &cmd_node.node {
                    if let Ok(sub) = AlterTableType::try_from(cmd.subtype) {
                        if sub == AlterTableType::AtDropColumn {
                            has_drop_col = true;
                        }
                        if matches!(
                            sub,
                            AlterTableType::AtDisableTrig
                                | AlterTableType::AtDisableTrigAll
                                | AlterTableType::AtDisableTrigUser
                        ) && (cmd.name.is_empty() || is_dais_internal_name(&cmd.name))
                        {
                            touches_trig = true;
                        }
                    }
                }
            }
            c.touches_dais_internal = touches_trig;
            c.ddl_type = Some(if has_drop_col {
                DdlType::AlterDropColumn
            } else {
                DdlType::AlterOther
            });
            c
        }
        NodeEnum::DoStmt(_) => empty_classification(StatementKind::Do),
        NodeEnum::CallStmt(_) => empty_classification(StatementKind::Call),
        NodeEnum::CreateStmt(_)
        | NodeEnum::CreateTableAsStmt(_)
        | NodeEnum::IndexStmt(_)
        | NodeEnum::ViewStmt(_) => {
            let mut c = empty_classification(StatementKind::Create);
            c.ddl_type = Some(DdlType::Create);
            c
        }
        NodeEnum::TransactionStmt(_) => empty_classification(StatementKind::Transaction),
        _ => empty_classification(StatementKind::Other),
    }
}

fn empty_classification(kind: StatementKind) -> ClassifiedStatement {
    ClassifiedStatement {
        kind,
        tables: Vec::new(),
        has_where: false,
        functions: Vec::new(),
        ddl_type: None,
        touches_dais_internal: false,
    }
}

fn is_dais_internal_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "dais_capture"
        || lower.starts_with("dais_capture.")
        || lower == "dais_quarantine"
        || lower.starts_with("dais_quarantine.")
        || lower == "dais_capture_trg"
}

fn drop_object_touches_dais(node: &pg_query::Node) -> bool {
    let Some(inner) = &node.node else {
        return false;
    };
    match inner {
        NodeEnum::String(s) => is_dais_internal_name(&s.sval),
        NodeEnum::List(list) => list.items.iter().any(drop_object_touches_dais),
        NodeEnum::ObjectWithArgs(owa) => owa.objname.iter().any(drop_object_touches_dais),
        NodeEnum::RangeVar(rv) => {
            is_dais_internal_name(&rv.schemaname) || is_dais_internal_name(&rv.relname)
        }
        _ => false,
    }
}

fn format_range_var(rv: &pg_query::protobuf::RangeVar) -> String {
    if rv.schemaname.is_empty() {
        rv.relname.clone()
    } else {
        format!("{}.{}", rv.schemaname, rv.relname)
    }
}

fn dedup_sorted(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Extract `(schema, table)` pairs from a `DROP TABLE` SQL statement.
pub fn extract_drop_table_targets(
    sql: &str,
) -> Result<Vec<(Option<String>, String)>, ClassifyError> {
    let parsed = pg_query::parse(sql).map_err(|e| ClassifyError::Parse(e.to_string()))?;
    let mut targets = Vec::new();
    for raw in &parsed.protobuf.stmts {
        if let Some(NodeEnum::DropStmt(drop)) = raw.stmt.as_ref().and_then(|s| s.node.as_ref()) {
            if ObjectType::try_from(drop.remove_type) == Ok(ObjectType::ObjectTable) {
                for obj in &drop.objects {
                    if let Some(NodeEnum::List(list)) = &obj.node {
                        let parts: Vec<String> = list
                            .items
                            .iter()
                            .filter_map(|item| match &item.node {
                                Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                                _ => None,
                            })
                            .collect();
                        match parts.as_slice() {
                            [table] => targets.push((None, table.clone())),
                            [schema, table] => targets.push((Some(schema.clone()), table.clone())),
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    Ok(targets)
}

fn collect_functions_in_slice(nodes: &[pg_query::protobuf::Node], out: &mut Vec<String>) {
    for n in nodes {
        collect_functions_in_node(n, out);
    }
}

fn collect_functions_in_opt(node: Option<&pg_query::protobuf::Node>, out: &mut Vec<String>) {
    if let Some(n) = node {
        collect_functions_in_node(n, out);
    }
}

fn collect_functions_in_select(sel: &pg_query::protobuf::SelectStmt, out: &mut Vec<String>) {
    collect_functions_in_slice(&sel.target_list, out);
    collect_functions_in_slice(&sel.from_clause, out);
    collect_functions_in_opt(sel.where_clause.as_deref(), out);
    collect_functions_in_opt(sel.having_clause.as_deref(), out);
    collect_functions_in_slice(&sel.values_lists, out);
    if let Some(wc) = &sel.with_clause {
        collect_functions_in_slice(&wc.ctes, out);
    }
    if let Some(larg) = &sel.larg {
        collect_functions_in_select(larg, out);
    }
    if let Some(rarg) = &sel.rarg {
        collect_functions_in_select(rarg, out);
    }
}

fn collect_functions_in_node(node: &pg_query::protobuf::Node, out: &mut Vec<String>) {
    let Some(inner) = &node.node else {
        return;
    };
    match inner {
        NodeEnum::FuncCall(fc) => {
            let parts: Vec<String> = fc
                .funcname
                .iter()
                .filter_map(|n| match &n.node {
                    Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                    _ => None,
                })
                .collect();
            if !parts.is_empty() {
                out.push(parts.join("."));
            }
            collect_functions_in_slice(&fc.args, out);
            collect_functions_in_slice(&fc.agg_order, out);
            collect_functions_in_opt(fc.agg_filter.as_deref(), out);
        }
        NodeEnum::CallStmt(cs) => {
            if let Some(fc) = &cs.funccall {
                let parts: Vec<String> = fc
                    .funcname
                    .iter()
                    .filter_map(|n| match &n.node {
                        Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                        _ => None,
                    })
                    .collect();
                if !parts.is_empty() {
                    out.push(parts.join("."));
                }
                collect_functions_in_slice(&fc.args, out);
            }
            collect_functions_in_slice(&cs.outargs, out);
        }
        NodeEnum::SelectStmt(sel) => collect_functions_in_select(sel, out),
        NodeEnum::InsertStmt(ins) => {
            collect_functions_in_opt(ins.select_stmt.as_deref(), out);
            collect_functions_in_slice(&ins.returning_list, out);
            if let Some(wc) = &ins.with_clause {
                collect_functions_in_slice(&wc.ctes, out);
            }
            if let Some(oc) = &ins.on_conflict_clause {
                collect_functions_in_slice(&oc.target_list, out);
                collect_functions_in_opt(oc.where_clause.as_deref(), out);
            }
        }
        NodeEnum::UpdateStmt(upd) => {
            collect_functions_in_slice(&upd.target_list, out);
            collect_functions_in_slice(&upd.from_clause, out);
            collect_functions_in_opt(upd.where_clause.as_deref(), out);
            collect_functions_in_slice(&upd.returning_list, out);
            if let Some(wc) = &upd.with_clause {
                collect_functions_in_slice(&wc.ctes, out);
            }
        }
        NodeEnum::DeleteStmt(del) => {
            collect_functions_in_slice(&del.using_clause, out);
            collect_functions_in_opt(del.where_clause.as_deref(), out);
            collect_functions_in_slice(&del.returning_list, out);
            if let Some(wc) = &del.with_clause {
                collect_functions_in_slice(&wc.ctes, out);
            }
        }
        NodeEnum::List(list) => collect_functions_in_slice(&list.items, out),
        NodeEnum::ResTarget(rt) => {
            collect_functions_in_opt(rt.val.as_deref(), out);
            collect_functions_in_slice(&rt.indirection, out);
        }
        NodeEnum::AExpr(ae) => {
            collect_functions_in_opt(ae.lexpr.as_deref(), out);
            collect_functions_in_opt(ae.rexpr.as_deref(), out);
        }
        NodeEnum::BoolExpr(be) => collect_functions_in_slice(&be.args, out),
        NodeEnum::NullTest(nt) => collect_functions_in_opt(nt.arg.as_deref(), out),
        NodeEnum::TypeCast(tc) => collect_functions_in_opt(tc.arg.as_deref(), out),
        NodeEnum::CoalesceExpr(ce) => collect_functions_in_slice(&ce.args, out),
        NodeEnum::CaseExpr(ce) => {
            collect_functions_in_opt(ce.arg.as_deref(), out);
            collect_functions_in_slice(&ce.args, out);
            collect_functions_in_opt(ce.defresult.as_deref(), out);
        }
        NodeEnum::CaseWhen(cw) => {
            collect_functions_in_opt(cw.expr.as_deref(), out);
            collect_functions_in_opt(cw.result.as_deref(), out);
        }
        NodeEnum::SubLink(sl) => {
            collect_functions_in_opt(sl.testexpr.as_deref(), out);
            collect_functions_in_opt(sl.subselect.as_deref(), out);
        }
        NodeEnum::RangeSubselect(rs) => collect_functions_in_opt(rs.subquery.as_deref(), out),
        NodeEnum::RangeFunction(rf) => collect_functions_in_slice(&rf.functions, out),
        NodeEnum::CommonTableExpr(cte) => collect_functions_in_opt(cte.ctequery.as_deref(), out),
        NodeEnum::JoinExpr(je) => {
            collect_functions_in_opt(je.larg.as_deref(), out);
            collect_functions_in_opt(je.rarg.as_deref(), out);
            collect_functions_in_opt(je.quals.as_deref(), out);
        }
        NodeEnum::RowExpr(re) => collect_functions_in_slice(&re.args, out),
        NodeEnum::AArrayExpr(aa) => collect_functions_in_slice(&aa.elements, out),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_select_with_function() {
        let res = classify_sql("SELECT count(*), lower(email) FROM public.customers WHERE id = 1;")
            .unwrap();
        assert_eq!(res.len(), 1);
        let s = &res[0];
        assert_eq!(s.kind, StatementKind::Select);
        assert!(!s.kind.is_write_or_ddl());
        assert_eq!(s.tables, vec!["public.customers"]);
        assert!(s.functions.contains(&"count".to_string()));
        assert!(s.functions.contains(&"lower".to_string()));
        assert_eq!(s.ddl_type, None);
    }

    #[test]
    fn classifies_insert() {
        let res = classify_sql("INSERT INTO customers (email) VALUES ('a@example.com');").unwrap();
        assert_eq!(res[0].kind, StatementKind::Insert);
        assert!(res[0].kind.is_write_or_ddl());
        assert_eq!(res[0].tables, vec!["customers"]);

        let fn_ins =
            classify_sql("INSERT INTO outbox (payload) VALUES (send_webhook_email('x'));").unwrap();
        assert_eq!(fn_ins[0].kind, StatementKind::Insert);
        assert!(
            fn_ins[0]
                .functions
                .contains(&"send_webhook_email".to_string()),
            "functions={:?}",
            fn_ins[0].functions
        );
    }

    #[test]
    fn classifies_update_with_and_without_where() {
        let with_where = classify_sql("UPDATE users SET role = 'member' WHERE id = 2;").unwrap();
        assert_eq!(with_where[0].kind, StatementKind::Update);
        assert!(with_where[0].has_where);
        assert_eq!(with_where[0].tables, vec!["users"]);

        let without_where = classify_sql("UPDATE users SET email = 'wiped@example.com';").unwrap();
        assert_eq!(without_where[0].kind, StatementKind::Update);
        assert!(!without_where[0].has_where);
    }

    #[test]
    fn classifies_delete_with_and_without_where() {
        let with_where =
            classify_sql("DELETE FROM events WHERE created_at < '2025-01-01';").unwrap();
        assert_eq!(with_where[0].kind, StatementKind::Delete);
        assert!(with_where[0].has_where);
        assert_eq!(with_where[0].tables, vec!["events"]);

        let without_where = classify_sql("DELETE FROM customers;").unwrap();
        assert_eq!(without_where[0].kind, StatementKind::Delete);
        assert!(!without_where[0].has_where);
    }

    #[test]
    fn classifies_truncate() {
        let res = classify_sql("TRUNCATE TABLE orders RESTART IDENTITY;").unwrap();
        assert_eq!(res[0].kind, StatementKind::Truncate);
        assert_eq!(res[0].ddl_type, Some(DdlType::Truncate));
        assert_eq!(res[0].tables, vec!["orders"]);
    }

    #[test]
    fn classifies_drop_table_and_drop_database() {
        let dt = classify_sql("DROP TABLE invoices;").unwrap();
        assert_eq!(dt[0].kind, StatementKind::Drop);
        assert_eq!(dt[0].ddl_type, Some(DdlType::DropTable));
        assert_eq!(dt[0].tables, vec!["invoices"]);

        let db = classify_sql("DROP DATABASE prod_db;").unwrap();
        assert_eq!(db[0].kind, StatementKind::Drop);
        assert_eq!(db[0].ddl_type, Some(DdlType::DropDatabase));
    }

    #[test]
    fn classifies_alter_drop_column() {
        let res = classify_sql("ALTER TABLE customers DROP COLUMN stripe_customer_id;").unwrap();
        assert_eq!(res[0].kind, StatementKind::Alter);
        assert_eq!(res[0].ddl_type, Some(DdlType::AlterDropColumn));
        assert_eq!(res[0].tables, vec!["customers"]);
    }

    #[test]
    fn classifies_do_block_and_call() {
        let do_stmt = classify_sql("DO $$ BEGIN DELETE FROM customers; END $$;").unwrap();
        assert_eq!(do_stmt[0].kind, StatementKind::Do);
        assert!(do_stmt[0].kind.is_write_or_ddl());

        let call_stmt = classify_sql("CALL archive_old_orders(30);").unwrap();
        assert_eq!(call_stmt[0].kind, StatementKind::Call);
        assert!(call_stmt[0]
            .functions
            .contains(&"archive_old_orders".to_string()));
    }

    #[test]
    fn classifies_multi_statement_batch() {
        let res = classify_sql("SELECT 1; TRUNCATE orders;").unwrap();
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].kind, StatementKind::Select);
        assert_eq!(res[1].kind, StatementKind::Truncate);
    }

    #[test]
    fn rejects_invalid_sql() {
        assert!(classify_sql("SELECT FROM WHERE ???").is_err());
    }
}
