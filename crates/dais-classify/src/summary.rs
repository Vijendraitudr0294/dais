//! Deterministic plain-English summaries generated from parsed SQL AST (`F-18`).
//!
//! Security boundary (`AGENTS.md` §6.6): human-facing summaries are built strictly
//! from parsed `pg_query` AST nodes, never copied from unparsed agent text.

use pg_query::protobuf::node::Node as NodeEnum;
use pg_query::protobuf::{
    AlterTableType, BoolExprType, DropBehavior, ObjectType, RawStmt, TransactionStmtKind,
};

use crate::{format_range_var, ClassifyError};

/// Generate deterministic plain-English summaries for each statement in `sql`.
///
/// # Errors
/// Returns [`ClassifyError::Parse`] if `sql` cannot be parsed by `pg_query`.
pub fn summarize_sql(sql: &str, estimated_rows: Option<u64>) -> Result<Vec<String>, ClassifyError> {
    let parsed = pg_query::parse(sql).map_err(|e| ClassifyError::Parse(e.to_string()))?;
    Ok(parsed
        .protobuf
        .stmts
        .iter()
        .map(|raw| summarize_raw_stmt(raw, estimated_rows))
        .collect())
}

/// Generate a deterministic plain-English summary for a single parsed [`RawStmt`].
#[must_use]
pub fn summarize_raw_stmt(raw: &RawStmt, estimated_rows: Option<u64>) -> String {
    let Some(node) = raw.stmt.as_ref().and_then(|s| s.node.as_ref()) else {
        return "Executes empty statement".to_string();
    };

    match node {
        NodeEnum::DeleteStmt(del) => {
            let table = del
                .relation
                .as_ref()
                .map(format_range_var)
                .unwrap_or_else(|| "<unknown>".to_string());
            let count_phrase = format_row_phrase(estimated_rows);
            match del.where_clause.as_deref() {
                Some(where_node) => format!(
                    "Deletes {count_phrase} from `{table}` where `{}`",
                    render_expr(where_node)
                ),
                None => {
                    format!("Deletes all rows ({count_phrase}) from `{table}` (no WHERE clause)")
                }
            }
        }
        NodeEnum::UpdateStmt(upd) => {
            let table = upd
                .relation
                .as_ref()
                .map(format_range_var)
                .unwrap_or_else(|| "<unknown>".to_string());
            let cols: Vec<String> = upd
                .target_list
                .iter()
                .filter_map(|n| match &n.node {
                    Some(NodeEnum::ResTarget(rt)) if !rt.name.is_empty() => {
                        Some(format!("`{}`", rt.name))
                    }
                    _ => None,
                })
                .collect();
            let set_phrase = if cols.is_empty() {
                String::new()
            } else {
                format!(" (setting {})", cols.join(", "))
            };
            let count_phrase = format_row_phrase(estimated_rows);
            match upd.where_clause.as_deref() {
                Some(where_node) => format!(
                    "Updates {count_phrase} in `{table}`{set_phrase} where `{}`",
                    render_expr(where_node)
                ),
                None => format!(
                    "Updates all rows ({count_phrase}) in `{table}`{set_phrase} (no WHERE clause)"
                ),
            }
        }
        NodeEnum::InsertStmt(ins) => {
            let table = ins
                .relation
                .as_ref()
                .map(format_range_var)
                .unwrap_or_else(|| "<unknown>".to_string());
            let cols: Vec<String> = ins
                .cols
                .iter()
                .filter_map(|n| match &n.node {
                    Some(NodeEnum::ResTarget(rt)) if !rt.name.is_empty() => {
                        Some(format!("`{}`", rt.name))
                    }
                    _ => None,
                })
                .collect();
            let col_phrase = if cols.is_empty() {
                String::new()
            } else {
                format!(" (columns {})", cols.join(", "))
            };
            let verb = if ins.on_conflict_clause.is_some() {
                "Upserts"
            } else {
                "Inserts"
            };
            let count_phrase = format_row_phrase(estimated_rows);
            format!("{verb} {count_phrase} into `{table}`{col_phrase}")
        }
        NodeEnum::SelectStmt(sel) => {
            let tables: Vec<String> = sel
                .from_clause
                .iter()
                .filter_map(|n| match &n.node {
                    Some(NodeEnum::RangeVar(rv)) => Some(format!("`{}`", format_range_var(rv))),
                    _ => None,
                })
                .collect();
            if tables.is_empty() {
                "Reads data (SELECT)".to_string()
            } else {
                format!("Reads from {}", tables.join(", "))
            }
        }
        NodeEnum::TruncateStmt(trunc) => {
            let tables: Vec<String> = trunc
                .relations
                .iter()
                .filter_map(|n| match &n.node {
                    Some(NodeEnum::RangeVar(rv)) => Some(format!("`{}`", format_range_var(rv))),
                    _ => None,
                })
                .collect();
            let target = if tables.is_empty() {
                "table".to_string()
            } else {
                tables.join(", ")
            };
            let cascade = if trunc.behavior == DropBehavior::DropCascade as i32 {
                " CASCADE"
            } else {
                ""
            };
            format!("Truncates {target}{cascade} (removes all rows)")
        }
        NodeEnum::DropStmt(drop) => {
            let obj_type = ObjectType::try_from(drop.remove_type).unwrap_or(ObjectType::Undefined);
            let kind_label = match obj_type {
                ObjectType::ObjectTable => "table",
                ObjectType::ObjectSchema => "schema",
                ObjectType::ObjectIndex => "index",
                ObjectType::ObjectView => "view",
                ObjectType::ObjectMatview => "materialized view",
                ObjectType::ObjectFunction => "function",
                ObjectType::ObjectTrigger => "trigger",
                _ => "object",
            };
            let names: Vec<String> = drop
                .objects
                .iter()
                .filter_map(format_drop_object)
                .map(|s| format!("`{s}`"))
                .collect();
            let target = if names.is_empty() {
                "<unknown>".to_string()
            } else {
                names.join(", ")
            };
            let cascade = if drop.behavior == DropBehavior::DropCascade as i32 {
                " (CASCADE)"
            } else {
                ""
            };
            format!("Drops {kind_label} {target}{cascade}")
        }
        NodeEnum::DropdbStmt(db) => format!("Drops database `{}`", db.dbname),
        NodeEnum::AlterTableStmt(alter) => {
            let table = alter
                .relation
                .as_ref()
                .map(format_range_var)
                .unwrap_or_else(|| "<unknown>".to_string());
            let mut actions = Vec::new();
            for cmd_node in &alter.cmds {
                if let Some(NodeEnum::AlterTableCmd(cmd)) = &cmd_node.node {
                    match AlterTableType::try_from(cmd.subtype) {
                        Ok(AlterTableType::AtDropColumn) => {
                            actions.push(format!("drops column `{}`", cmd.name));
                        }
                        Ok(AlterTableType::AtAddColumn) => {
                            actions.push("adds column".to_string());
                        }
                        Ok(AlterTableType::AtDisableTrig)
                        | Ok(AlterTableType::AtDisableTrigAll)
                        | Ok(AlterTableType::AtDisableTrigUser) => {
                            actions.push("disables trigger".to_string());
                        }
                        Ok(AlterTableType::AtEnableTrig)
                        | Ok(AlterTableType::AtEnableTrigAll)
                        | Ok(AlterTableType::AtEnableTrigUser) => {
                            actions.push("enables trigger".to_string());
                        }
                        _ => actions.push("modifies schema".to_string()),
                    }
                }
            }
            if actions.is_empty() {
                format!("Alters table `{table}`")
            } else {
                format!("Alters table `{table}`: {}", actions.join(", "))
            }
        }
        NodeEnum::CreateStmt(create) => {
            let table = create
                .relation
                .as_ref()
                .map(format_range_var)
                .unwrap_or_else(|| "<unknown>".to_string());
            format!("Creates table `{table}`")
        }
        NodeEnum::IndexStmt(idx) => {
            let table = idx
                .relation
                .as_ref()
                .map(format_range_var)
                .unwrap_or_else(|| "<unknown>".to_string());
            if idx.idxname.is_empty() {
                format!("Creates index on `{table}`")
            } else {
                format!("Creates index `{}` on `{table}`", idx.idxname)
            }
        }
        NodeEnum::CreateSchemaStmt(cs) => format!("Creates schema `{}`", cs.schemaname),
        NodeEnum::DoStmt(_) => {
            "Executes anonymous DO block (potential hidden writes or side effects)".to_string()
        }
        NodeEnum::CallStmt(cs) => {
            let name = cs
                .funccall
                .as_ref()
                .map(|fc| format_func_name(&fc.funcname))
                .unwrap_or_else(|| "<unknown>".to_string());
            format!("Calls stored procedure `{name}`")
        }
        NodeEnum::TransactionStmt(tx) => match TransactionStmtKind::try_from(tx.kind) {
            Ok(TransactionStmtKind::TransStmtBegin) | Ok(TransactionStmtKind::TransStmtStart) => {
                "Starts transaction".to_string()
            }
            Ok(TransactionStmtKind::TransStmtCommit) => "Commits transaction".to_string(),
            Ok(TransactionStmtKind::TransStmtRollback) => "Rolls back transaction".to_string(),
            Ok(TransactionStmtKind::TransStmtSavepoint) => "Creates savepoint".to_string(),
            _ => "Executes transaction control statement".to_string(),
        },
        NodeEnum::GrantStmt(g) => {
            if g.is_grant {
                "Grants database privileges".to_string()
            } else {
                "Revokes database privileges".to_string()
            }
        }
        NodeEnum::CopyStmt(cp) => {
            let table = cp
                .relation
                .as_ref()
                .map(format_range_var)
                .unwrap_or_else(|| "<query>".to_string());
            if cp.is_from {
                format!("Copies data into `{table}`")
            } else {
                format!("Copies data from `{table}`")
            }
        }
        NodeEnum::VacuumStmt(_) => "Runs VACUUM / ANALYZE maintenance".to_string(),
        _ => "Executes SQL statement".to_string(),
    }
}

fn format_row_phrase(estimated_rows: Option<u64>) -> String {
    match estimated_rows {
        Some(1) => "1 row".to_string(),
        Some(n) => format!("{} rows", format_thousands(n)),
        None => "rows".to_string(),
    }
}

/// Formats an integer with ASCII comma thousands separators (e.g. `12403` -> `"12,403"`).
#[must_use]
pub fn format_thousands(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (idx, &b) in bytes.iter().enumerate() {
        if idx > 0 && (bytes.len() - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(b as char);
    }
    out
}

fn format_func_name(nodes: &[pg_query::protobuf::Node]) -> String {
    let parts: Vec<String> = nodes
        .iter()
        .filter_map(|n| match &n.node {
            Some(NodeEnum::String(s)) => Some(s.sval.clone()),
            _ => None,
        })
        .collect();
    if parts.is_empty() {
        "<unknown>".to_string()
    } else {
        parts.join(".")
    }
}

fn format_drop_object(node: &pg_query::protobuf::Node) -> Option<String> {
    match &node.node {
        Some(NodeEnum::List(list)) => {
            let parts: Vec<String> = list
                .items
                .iter()
                .filter_map(|n| match &n.node {
                    Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                    _ => None,
                })
                .collect();
            (!parts.is_empty()).then(|| parts.join("."))
        }
        Some(NodeEnum::String(s)) => Some(s.sval.clone()),
        Some(NodeEnum::TypeName(tn)) => {
            let parts: Vec<String> = tn
                .names
                .iter()
                .filter_map(|n| match &n.node {
                    Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                    _ => None,
                })
                .collect();
            (!parts.is_empty()).then(|| parts.join("."))
        }
        _ => None,
    }
}

fn render_expr(node: &pg_query::protobuf::Node) -> String {
    let Some(inner) = &node.node else {
        return "<expr>".to_string();
    };
    match inner {
        NodeEnum::ColumnRef(cr) => {
            let parts: Vec<String> = cr
                .fields
                .iter()
                .filter_map(|f| match &f.node {
                    Some(NodeEnum::String(s)) => Some(s.sval.clone()),
                    Some(NodeEnum::AStar(_)) => Some("*".to_string()),
                    _ => None,
                })
                .collect();
            parts.join(".")
        }
        NodeEnum::AConst(ac) => {
            if ac.isnull {
                return "NULL".to_string();
            }
            match &ac.val {
                Some(pg_query::protobuf::a_const::Val::Ival(i)) => i.ival.to_string(),
                Some(pg_query::protobuf::a_const::Val::Fval(f)) => f.fval.clone(),
                Some(pg_query::protobuf::a_const::Val::Boolval(b)) => b.boolval.to_string(),
                Some(pg_query::protobuf::a_const::Val::Sval(s)) => {
                    format!("'{}'", s.sval.replace('\'', "''"))
                }
                _ => "<const>".to_string(),
            }
        }
        NodeEnum::AExpr(ae) => {
            let op = ae
                .name
                .iter()
                .filter_map(|n| match &n.node {
                    Some(NodeEnum::String(s)) => Some(s.sval.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join(".");
            let lhs = ae.lexpr.as_deref().map(render_expr);
            let rhs = ae.rexpr.as_deref().map(render_expr);
            match (lhs, rhs) {
                (Some(l), Some(r)) => format!("{l} {op} {r}"),
                (None, Some(r)) => format!("{op} {r}"),
                (Some(l), None) => format!("{l} {op}"),
                (None, None) => op,
            }
        }
        NodeEnum::BoolExpr(be) => {
            let joiner = match BoolExprType::try_from(be.boolop) {
                Ok(BoolExprType::AndExpr) => " AND ",
                Ok(BoolExprType::OrExpr) => " OR ",
                Ok(BoolExprType::NotExpr) => {
                    let arg = be
                        .args
                        .first()
                        .map(render_expr)
                        .unwrap_or_else(|| "<expr>".to_string());
                    return format!("NOT ({arg})");
                }
                _ => " ",
            };
            be.args
                .iter()
                .map(render_expr)
                .collect::<Vec<_>>()
                .join(joiner)
        }
        NodeEnum::NullTest(nt) => {
            let arg = nt
                .arg
                .as_deref()
                .map(render_expr)
                .unwrap_or_else(|| "<expr>".to_string());
            if nt.nulltesttype == 1 {
                format!("{arg} IS NOT NULL")
            } else {
                format!("{arg} IS NULL")
            }
        }
        NodeEnum::FuncCall(fc) => format!("{}()", format_func_name(&fc.funcname)),
        _ => "<condition>".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_summaries_for_20_statement_types() {
        let cases: Vec<(&str, Option<u64>, &str)> = vec![
            (
                "DELETE FROM customers WHERE city = 'Pune';",
                Some(12_403),
                "Deletes 12,403 rows from `customers` where `city = 'Pune'`",
            ),
            (
                "DELETE FROM customers;",
                Some(500),
                "Deletes all rows (500 rows) from `customers` (no WHERE clause)",
            ),
            (
                "UPDATE users SET role = 'admin', active = true WHERE id = 42;",
                Some(1),
                "Updates 1 row in `users` (setting `role`, `active`) where `id = 42`",
            ),
            (
                "UPDATE users SET role = 'guest';",
                Some(2_000),
                "Updates all rows (2,000 rows) in `users` (setting `role`) (no WHERE clause)",
            ),
            (
                "INSERT INTO orders (customer_id, total) VALUES (1, 99);",
                Some(1),
                "Inserts 1 row into `orders` (columns `customer_id`, `total`)",
            ),
            (
                "INSERT INTO orders (id, total) VALUES (1, 99) ON CONFLICT (id) DO NOTHING;",
                Some(1),
                "Upserts 1 row into `orders` (columns `id`, `total`)",
            ),
            (
                "SELECT id, email FROM public.customers WHERE active = true;",
                None,
                "Reads from `public.customers`",
            ),
            (
                "TRUNCATE TABLE public.audit_logs CASCADE;",
                None,
                "Truncates `public.audit_logs` CASCADE (removes all rows)",
            ),
            (
                "DROP TABLE public.invoices CASCADE;",
                None,
                "Drops table `public.invoices` (CASCADE)",
            ),
            ("DROP DATABASE prod_db;", None, "Drops database `prod_db`"),
            (
                "DROP SCHEMA legacy CASCADE;",
                None,
                "Drops schema `legacy` (CASCADE)",
            ),
            (
                "DROP INDEX idx_users_email;",
                None,
                "Drops index `idx_users_email`",
            ),
            (
                "DROP VIEW v_active_users;",
                None,
                "Drops view `v_active_users`",
            ),
            (
                "ALTER TABLE customers DROP COLUMN stripe_customer_id;",
                None,
                "Alters table `customers`: drops column `stripe_customer_id`",
            ),
            (
                "ALTER TABLE customers ADD COLUMN notes text;",
                None,
                "Alters table `customers`: adds column",
            ),
            (
                "ALTER TABLE customers DISABLE TRIGGER ALL;",
                None,
                "Alters table `customers`: disables trigger",
            ),
            (
                "CREATE TABLE invoices (id bigserial PRIMARY KEY);",
                None,
                "Creates table `invoices`",
            ),
            (
                "CREATE INDEX idx_orders_cust ON orders (customer_id);",
                None,
                "Creates index `idx_orders_cust` on `orders`",
            ),
            (
                "DO $$ BEGIN DELETE FROM customers; END $$;",
                None,
                "Executes anonymous DO block (potential hidden writes or side effects)",
            ),
            (
                "CALL archive_old_orders(30);",
                None,
                "Calls stored procedure `archive_old_orders`",
            ),
            ("BEGIN;", None, "Starts transaction"),
            (
                "GRANT SELECT ON orders TO readonly;",
                None,
                "Grants database privileges",
            ),
        ];

        assert!(cases.len() >= 20);
        for (sql, rows, expected) in cases {
            let actual = summarize_sql(sql, rows).unwrap();
            assert_eq!(actual, vec![expected.to_string()], "sql: {sql}");
        }
    }
}
