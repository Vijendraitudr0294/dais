//! Data Loss Prevention (DLP) and exfiltration controls for SQL queries and rows (WP17).
//!
//! Detects:
//! - Access to restricted tables and sensitive columns (`Pii`, `Secret`, `Financial`, `Restricted`)
//! - Wildcard projections (`SELECT *` / `RETURNING *`) on sensitive or restricted tables
//! - Bulk exports via `COPY ... TO STDOUT`, `COPY ... TO <file/program>`, excessive `LIMIT`, or
//!   unbounded `SELECT` statements
//! - Export byte-size threshold violations
//!
//! Also provides `mask_field` and `redact_row` helpers for redacting sensitive values before
//! returning data to agents or logs. Never includes row values or SQL literals in findings.

use std::collections::{BTreeMap, BTreeSet};

use pg_query::protobuf::{
    a_const::Val as AConstVal, node::Node as NodeEnum, CopyStmt, RangeVar, ResTarget, SelectStmt,
};
use serde_json::{Map, Value};

use crate::ClassifyError;

/// Sensitivity classification tag for a database column or field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SensitiveFieldTag {
    /// Personally identifiable information (e.g., email, SSN, phone, address).
    Pii,
    /// Credentials, API keys, tokens, password hashes.
    Secret,
    /// Payment card numbers, bank accounts, salaries, balances.
    Financial,
    /// Explicitly restricted or regulated fields.
    Restricted,
}

impl SensitiveFieldTag {
    /// Returns a stable lowercase label for this tag.
    pub fn label(self) -> &'static str {
        match self {
            Self::Pii => "pii",
            Self::Secret => "secret",
            Self::Financial => "financial",
            Self::Restricted => "restricted",
        }
    }
}

/// How a sensitive field value should be masked or redacted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaskingRule {
    /// Replace the entire value with `"[REDACTED]"`.
    FullRedact,
    /// Keep `prefix_chars` at the start and `suffix_chars` at the end, masking the middle with `*`.
    /// If the value is not longer than `prefix_chars + suffix_chars`, all characters are masked.
    Partial {
        prefix_chars: usize,
        suffix_chars: usize,
    },
    /// Mask an email local-part while preserving the first character and domain (e.g. `a***@example.com`).
    /// Falls back to `"[REDACTED]"` if the value is not a valid `local@domain` email.
    Email,
    /// Keep only the last 4 characters visible, masking preceding characters with `*`.
    /// If the value has 4 or fewer characters, all characters are masked with `*`.
    LastFour,
    /// Replace the value with `NULL` (or `"NULL"` in string-only contexts).
    NullOut,
}

/// Recommended enforcement action from DLP evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DlpAction {
    /// No DLP policy violation detected.
    Allow,
    /// Hold for human approval or apply masking before returning results.
    Hold,
    /// Block the statement immediately.
    Block,
}

/// Specific kind of DLP policy violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DlpViolationKind {
    RestrictedTableAccess,
    RestrictedColumnAccess,
    SelectStar,
    CopyToStdout,
    CopyToTarget,
    BulkExportRowLimitExceeded,
    BulkExportUnbounded,
    BulkExportByteLimitExceeded,
}

/// A single DLP finding. Never contains row values or SQL literals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlpFinding {
    /// Violation category.
    pub kind: DlpViolationKind,
    /// Recommended enforcement action for this finding.
    pub action: DlpAction,
    /// Stable rule identifier for audit receipts.
    pub rule: &'static str,
    /// Identifier of the affected table or column, if applicable.
    pub target: Option<String>,
    /// Sensitivity tag associated with the target, if applicable.
    pub tag: Option<SensitiveFieldTag>,
    /// Safe human-readable explanation (never contains row values or SQL literals).
    pub reason: String,
}

/// Overall DLP evaluation result for a SQL batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlpEvaluation {
    /// Highest-severity action across all findings (`Block` > `Hold` > `Allow`).
    pub action: DlpAction,
    /// All DLP findings detected in the SQL batch.
    pub findings: Vec<DlpFinding>,
}

/// Policy governing Data Loss Prevention (DLP) and bulk-export controls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DlpPolicy {
    /// Restricted table names (normalized lowercase, e.g. `"secrets"` or `"public.api_keys"`).
    pub restricted_tables: BTreeSet<String>,
    /// Restricted column names mapped to sensitivity tags.
    /// Keys may be `"column"`, `"table.column"`, or `"schema.table.column"` (case-insensitive).
    pub restricted_columns: BTreeMap<String, SensitiveFieldTag>,
    /// Explicit masking rules per column (`"column"`, `"table.column"`, or `"schema.table.column"`).
    pub column_masking_rules: BTreeMap<String, MaskingRule>,
    /// Default masking rules per `SensitiveFieldTag`.
    pub tag_masking_rules: BTreeMap<SensitiveFieldTag, MaskingRule>,
    /// Whether `SELECT *` / `RETURNING *` is flagged on tables with restricted columns or tables.
    pub block_select_star: bool,
    /// Whether `SELECT *` / `RETURNING *` is flagged on *all* tables regardless of restricted columns.
    pub block_select_star_globally: bool,
    /// Whether `COPY ... TO STDOUT` is blocked.
    pub block_copy_to_stdout: bool,
    /// Whether `COPY ... TO <file/program>` is blocked.
    pub block_copy_to_target: bool,
    /// Maximum allowed `LIMIT` row count on `SELECT` queries.
    pub max_export_rows: Option<u64>,
    /// Maximum allowed export byte size.
    pub max_export_bytes: Option<u64>,
    /// Whether `SELECT` queries from tables without a `LIMIT` clause are flagged as potential bulk exports.
    pub flag_unbounded_select: bool,
}

impl Default for DlpPolicy {
    fn default() -> Self {
        let mut tag_masking_rules = BTreeMap::new();
        tag_masking_rules.insert(SensitiveFieldTag::Pii, MaskingRule::Email);
        tag_masking_rules.insert(SensitiveFieldTag::Secret, MaskingRule::FullRedact);
        tag_masking_rules.insert(SensitiveFieldTag::Financial, MaskingRule::LastFour);
        tag_masking_rules.insert(SensitiveFieldTag::Restricted, MaskingRule::FullRedact);

        Self {
            restricted_tables: BTreeSet::new(),
            restricted_columns: BTreeMap::new(),
            column_masking_rules: BTreeMap::new(),
            tag_masking_rules,
            block_select_star: true,
            block_select_star_globally: false,
            block_copy_to_stdout: true,
            block_copy_to_target: true,
            max_export_rows: Some(10_000),
            max_export_bytes: Some(10 * 1024 * 1024),
            flag_unbounded_select: false,
        }
    }
}

impl DlpPolicy {
    /// Create a strict DLP policy that flags `SELECT *` globally and unbounded `SELECT`s,
    /// with tighter export caps (1,000 rows / 1 MiB).
    pub fn strict() -> Self {
        Self {
            block_select_star: true,
            block_select_star_globally: true,
            block_copy_to_stdout: true,
            block_copy_to_target: true,
            max_export_rows: Some(1_000),
            max_export_bytes: Some(1024 * 1024),
            flag_unbounded_select: true,
            ..Self::default()
        }
    }

    /// Add a restricted table name.
    pub fn with_restricted_table(mut self, table: impl Into<String>) -> Self {
        self.restricted_tables
            .insert(table.into().to_ascii_lowercase());
        self
    }

    /// Add a restricted column (`"col"`, `"table.col"`, or `"schema.table.col"`).
    pub fn with_restricted_column(
        mut self,
        column: impl Into<String>,
        tag: SensitiveFieldTag,
    ) -> Self {
        self.restricted_columns
            .insert(column.into().to_ascii_lowercase(), tag);
        self
    }

    /// Add an explicit masking rule for a column (`"col"`, `"table.col"`, or `"schema.table.col"`).
    pub fn with_masking_rule(mut self, column: impl Into<String>, rule: MaskingRule) -> Self {
        self.column_masking_rules
            .insert(column.into().to_ascii_lowercase(), rule);
        self
    }

    /// Set the default masking rule for a `SensitiveFieldTag`.
    pub fn with_tag_masking_rule(mut self, tag: SensitiveFieldTag, rule: MaskingRule) -> Self {
        self.tag_masking_rules.insert(tag, rule);
        self
    }

    /// Set the maximum allowed export row count.
    pub fn with_max_export_rows(mut self, max_rows: Option<u64>) -> Self {
        self.max_export_rows = max_rows;
        self
    }

    /// Set the maximum allowed export byte size.
    pub fn with_max_export_bytes(mut self, max_bytes: Option<u64>) -> Self {
        self.max_export_bytes = max_bytes;
        self
    }

    /// Resolve the masking rule for a given `(table, column)` pair, if any.
    pub fn masking_rule_for(&self, table: Option<&str>, column: &str) -> Option<MaskingRule> {
        let col_lower = column.to_ascii_lowercase();
        if let Some(tbl) = table {
            let tbl_lower = tbl.to_ascii_lowercase();
            let qualified = format!("{tbl_lower}.{col_lower}");
            if let Some(rule) = self.column_masking_rules.get(&qualified) {
                return Some(*rule);
            }
            if let Some(unqualified_tbl) = tbl_lower.rsplit('.').next() {
                let short_qualified = format!("{unqualified_tbl}.{col_lower}");
                if let Some(rule) = self.column_masking_rules.get(&short_qualified) {
                    return Some(*rule);
                }
            }
        }
        if let Some(rule) = self.column_masking_rules.get(&col_lower) {
            return Some(*rule);
        }

        self.tag_for(table, column)
            .and_then(|tag| self.tag_masking_rules.get(&tag).copied())
    }

    /// Resolve the `SensitiveFieldTag` for a given `(table, column)` pair, if restricted.
    pub fn tag_for(&self, table: Option<&str>, column: &str) -> Option<SensitiveFieldTag> {
        let col_lower = column.to_ascii_lowercase();
        if let Some(tbl) = table {
            let tbl_lower = tbl.to_ascii_lowercase();
            let qualified = format!("{tbl_lower}.{col_lower}");
            if let Some(tag) = self.restricted_columns.get(&qualified) {
                return Some(*tag);
            }
            if let Some(unqualified_tbl) = tbl_lower.rsplit('.').next() {
                let short_qualified = format!("{unqualified_tbl}.{col_lower}");
                if let Some(tag) = self.restricted_columns.get(&short_qualified) {
                    return Some(*tag);
                }
            }
        }
        self.restricted_columns.get(&col_lower).copied()
    }

    fn is_table_restricted(&self, table: &str) -> bool {
        let lower = table.to_ascii_lowercase();
        if self.restricted_tables.contains(&lower) {
            return true;
        }
        if let Some(unqualified) = lower.rsplit('.').next() {
            if self.restricted_tables.contains(unqualified) {
                return true;
            }
        }
        false
    }

    fn table_has_restricted_columns(&self, table: &str) -> bool {
        let lower = table.to_ascii_lowercase();
        let unqualified = lower.rsplit('.').next().unwrap_or(&lower);
        self.restricted_columns.keys().any(|k| {
            if let Some((prefix, _)) = k.rsplit_once('.') {
                prefix == lower || prefix == unqualified
            } else {
                false
            }
        })
    }
}

/// Mask a single field value according to `rule`.
pub fn mask_field(value: &str, rule: MaskingRule) -> String {
    match rule {
        MaskingRule::FullRedact => "[REDACTED]".to_string(),
        MaskingRule::NullOut => "NULL".to_string(),
        MaskingRule::LastFour => mask_partial_chars(value, 0, 4),
        MaskingRule::Partial {
            prefix_chars,
            suffix_chars,
        } => mask_partial_chars(value, prefix_chars, suffix_chars),
        MaskingRule::Email => mask_email(value),
    }
}

fn mask_partial_chars(value: &str, prefix_chars: usize, suffix_chars: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    let len = chars.len();
    if len == 0 {
        return String::new();
    }
    if len <= prefix_chars.saturating_add(suffix_chars) {
        return "*".repeat(len);
    }
    let prefix: String = chars[..prefix_chars].iter().collect();
    let suffix: String = chars[len - suffix_chars..].iter().collect();
    let masked_len = len - prefix_chars - suffix_chars;
    format!("{prefix}{}{suffix}", "*".repeat(masked_len))
}

fn mask_email(value: &str) -> String {
    let Some((local, domain)) = value.split_once('@') else {
        return "[REDACTED]".to_string();
    };
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return "[REDACTED]".to_string();
    }
    let first = local.chars().next().unwrap_or('*');
    format!("{first}***@{domain}")
}

/// Redact sensitive fields in a JSON row object in-place according to `policy`.
///
/// Returns the number of fields redacted.
pub fn redact_row(row: &mut Map<String, Value>, table: Option<&str>, policy: &DlpPolicy) -> usize {
    let mut redacted_count = 0usize;
    for (col, val) in row.iter_mut() {
        let Some(rule) = policy.masking_rule_for(table, col) else {
            continue;
        };
        if val.is_null() {
            continue;
        }
        match rule {
            MaskingRule::NullOut => {
                *val = Value::Null;
            }
            _ => {
                let raw = match &*val {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                *val = Value::String(mask_field(&raw, rule));
            }
        }
        redacted_count += 1;
    }
    redacted_count
}

/// Evaluate an estimated or actual export byte size against `policy.max_export_bytes`.
pub fn evaluate_export_bytes(bytes: u64, policy: &DlpPolicy) -> Option<DlpFinding> {
    let max_bytes = policy.max_export_bytes?;
    if bytes > max_bytes {
        Some(DlpFinding {
            kind: DlpViolationKind::BulkExportByteLimitExceeded,
            action: DlpAction::Block,
            rule: "dlp_export_bytes_exceeded",
            target: None,
            tag: None,
            reason: format!(
                "blocked: export size ({bytes} bytes) exceeds policy limit ({max_bytes} bytes)"
            ),
        })
    } else {
        None
    }
}

/// Parse `sql` with `pg_query` and evaluate it against `policy` for DLP / exfiltration risks.
pub fn evaluate_dlp(sql: &str, policy: &DlpPolicy) -> Result<DlpEvaluation, ClassifyError> {
    let parsed = pg_query::parse(sql).map_err(|e| ClassifyError::Parse(e.to_string()))?;
    let mut findings = Vec::new();

    for raw in &parsed.protobuf.stmts {
        let Some(node) = raw.stmt.as_ref().and_then(|s| s.node.as_ref()) else {
            continue;
        };
        inspect_stmt_node(node, policy, &mut findings);
    }

    let action = findings
        .iter()
        .map(|f| f.action)
        .fold(DlpAction::Allow, max_action);

    Ok(DlpEvaluation { action, findings })
}

fn max_action(a: DlpAction, b: DlpAction) -> DlpAction {
    match (a, b) {
        (DlpAction::Block, _) | (_, DlpAction::Block) => DlpAction::Block,
        (DlpAction::Hold, _) | (_, DlpAction::Hold) => DlpAction::Hold,
        _ => DlpAction::Allow,
    }
}

fn inspect_stmt_node(node: &NodeEnum, policy: &DlpPolicy, findings: &mut Vec<DlpFinding>) {
    match node {
        NodeEnum::SelectStmt(sel) => inspect_select_stmt(sel, policy, findings),
        NodeEnum::CopyStmt(copy) => inspect_copy_stmt(copy, policy, findings),
        NodeEnum::InsertStmt(ins) => {
            let mut tables = Vec::new();
            if let Some(rel) = &ins.relation {
                tables.push(format_range_var(rel));
            }
            check_tables_restricted(&tables, policy, findings);
            if let Some(sel_node) = &ins.select_stmt {
                if let Some(inner) = &sel_node.node {
                    inspect_stmt_node(inner, policy, findings);
                }
            }
            check_returning_list(&ins.returning_list, &tables, policy, findings);
            if let Some(wc) = &ins.with_clause {
                for cte_node in &wc.ctes {
                    inspect_generic_node(cte_node, &BTreeMap::new(), policy, findings);
                }
            }
        }
        NodeEnum::UpdateStmt(upd) => {
            let mut aliases = BTreeMap::new();
            let mut tables = Vec::new();
            if let Some(rel) = &upd.relation {
                let name = format_range_var(rel);
                record_alias(rel, &name, &mut aliases);
                tables.push(name);
            }
            for from_node in &upd.from_clause {
                collect_from_tables(from_node, &mut tables, &mut aliases, policy, findings);
            }
            check_tables_restricted(&tables, policy, findings);
            check_returning_list(&upd.returning_list, &tables, policy, findings);
            for target in &upd.target_list {
                inspect_generic_node(target, &aliases, policy, findings);
            }
            if let Some(w) = &upd.where_clause {
                inspect_generic_node(w, &aliases, policy, findings);
            }
        }
        NodeEnum::DeleteStmt(del) => {
            let mut aliases = BTreeMap::new();
            let mut tables = Vec::new();
            if let Some(rel) = &del.relation {
                let name = format_range_var(rel);
                record_alias(rel, &name, &mut aliases);
                tables.push(name);
            }
            for using_node in &del.using_clause {
                collect_from_tables(using_node, &mut tables, &mut aliases, policy, findings);
            }
            check_tables_restricted(&tables, policy, findings);
            check_returning_list(&del.returning_list, &tables, policy, findings);
            if let Some(w) = &del.where_clause {
                inspect_generic_node(w, &aliases, policy, findings);
            }
        }
        _ => {}
    }
}

fn inspect_copy_stmt(copy: &CopyStmt, policy: &DlpPolicy, findings: &mut Vec<DlpFinding>) {
    let mut table_name = None;
    if let Some(rel) = &copy.relation {
        let name = format_range_var(rel);
        check_tables_restricted(std::slice::from_ref(&name), policy, findings);
        for att_node in &copy.attlist {
            if let Some(NodeEnum::String(s)) = &att_node.node {
                if let Some(tag) = policy.tag_for(Some(&name), &s.sval) {
                    findings.push(restricted_col_finding(&name, &s.sval, tag));
                }
            }
        }
        table_name = Some(name);
    }

    if !copy.is_from {
        if copy.filename.is_empty() && !copy.is_program {
            if policy.block_copy_to_stdout {
                findings.push(DlpFinding {
                    kind: DlpViolationKind::CopyToStdout,
                    action: DlpAction::Block,
                    rule: "dlp_copy_to_stdout",
                    target: table_name,
                    tag: None,
                    reason:
                        "blocked: COPY ... TO STDOUT bulk export is not permitted by DLP policy"
                            .to_string(),
                });
            }
        } else if policy.block_copy_to_target {
            findings.push(DlpFinding {
                kind: DlpViolationKind::CopyToTarget,
                action: DlpAction::Block,
                rule: "dlp_copy_to_target",
                target: table_name,
                tag: None,
                reason: "blocked: COPY ... TO file/program export is not permitted by DLP policy"
                    .to_string(),
            });
        }
    }

    if let Some(query_node) = &copy.query {
        if let Some(inner) = &query_node.node {
            inspect_stmt_node(inner, policy, findings);
        }
    }
}

fn inspect_select_stmt(sel: &SelectStmt, policy: &DlpPolicy, findings: &mut Vec<DlpFinding>) {
    if let Some(wc) = &sel.with_clause {
        for cte_node in &wc.ctes {
            inspect_generic_node(cte_node, &BTreeMap::new(), policy, findings);
        }
    }

    let mut tables = Vec::new();
    let mut aliases = BTreeMap::new();
    for from_node in &sel.from_clause {
        collect_from_tables(from_node, &mut tables, &mut aliases, policy, findings);
    }
    check_tables_restricted(&tables, policy, findings);

    // Check target list for SELECT * and restricted columns.
    for target_node in &sel.target_list {
        if let Some(NodeEnum::ResTarget(rt)) = &target_node.node {
            if res_target_is_star(rt) {
                let star_table = star_target_table(rt, &aliases, &tables);
                let should_flag = policy.block_select_star_globally
                    || (policy.block_select_star
                        && (tables.iter().any(|t| {
                            policy.is_table_restricted(t) || policy.table_has_restricted_columns(t)
                        }) || !policy.restricted_columns.is_empty() && tables.is_empty()));
                if should_flag {
                    findings.push(DlpFinding {
                        kind: DlpViolationKind::SelectStar,
                        action: DlpAction::Hold,
                        rule: "dlp_select_star",
                        target: star_table,
                        tag: None,
                        reason: "held: SELECT * wildcard projection may expose sensitive columns"
                            .to_string(),
                    });
                }
            }
        }
        inspect_generic_node(target_node, &aliases, policy, findings);
    }

    if let Some(w) = &sel.where_clause {
        inspect_generic_node(w, &aliases, policy, findings);
    }
    if let Some(h) = &sel.having_clause {
        inspect_generic_node(h, &aliases, policy, findings);
    }

    // Check LIMIT / bulk export controls.
    if let Some(limit_node) = &sel.limit_count {
        if let Some(limit_val) = extract_int_const(limit_node) {
            if let Some(max_rows) = policy.max_export_rows {
                if limit_val > max_rows {
                    findings.push(DlpFinding {
                        kind: DlpViolationKind::BulkExportRowLimitExceeded,
                        action: DlpAction::Block,
                        rule: "dlp_bulk_export_limit",
                        target: tables.first().cloned(),
                        tag: None,
                        reason: format!(
                            "blocked: query LIMIT ({limit_val}) exceeds max export rows ({max_rows})"
                        ),
                    });
                }
            }
        }
    } else if policy.flag_unbounded_select && !tables.is_empty() {
        findings.push(DlpFinding {
            kind: DlpViolationKind::BulkExportUnbounded,
            action: DlpAction::Hold,
            rule: "dlp_unbounded_select",
            target: tables.first().cloned(),
            tag: None,
            reason: "held: unbounded SELECT without LIMIT may perform a bulk export".to_string(),
        });
    }

    if let Some(larg) = &sel.larg {
        inspect_select_stmt(larg, policy, findings);
    }
    if let Some(rarg) = &sel.rarg {
        inspect_select_stmt(rarg, policy, findings);
    }
}

fn check_returning_list(
    returning_list: &[pg_query::protobuf::Node],
    tables: &[String],
    policy: &DlpPolicy,
    findings: &mut Vec<DlpFinding>,
) {
    let aliases = BTreeMap::new();
    for node in returning_list {
        if let Some(NodeEnum::ResTarget(rt)) = &node.node {
            if res_target_is_star(rt)
                && (policy.block_select_star_globally
                    || (policy.block_select_star
                        && tables.iter().any(|t| {
                            policy.is_table_restricted(t) || policy.table_has_restricted_columns(t)
                        })))
            {
                findings.push(DlpFinding {
                    kind: DlpViolationKind::SelectStar,
                    action: DlpAction::Hold,
                    rule: "dlp_returning_star",
                    target: tables.first().cloned(),
                    tag: None,
                    reason: "held: RETURNING * may expose sensitive columns".to_string(),
                });
            }
        }
        inspect_generic_node(node, &aliases, policy, findings);
    }
}

fn collect_from_tables(
    node: &pg_query::protobuf::Node,
    tables: &mut Vec<String>,
    aliases: &mut BTreeMap<String, String>,
    policy: &DlpPolicy,
    findings: &mut Vec<DlpFinding>,
) {
    let Some(inner) = &node.node else {
        return;
    };
    match inner {
        NodeEnum::RangeVar(rv) => {
            let name = format_range_var(rv);
            record_alias(rv, &name, aliases);
            tables.push(name);
        }
        NodeEnum::JoinExpr(je) => {
            if let Some(l) = &je.larg {
                collect_from_tables(l, tables, aliases, policy, findings);
            }
            if let Some(r) = &je.rarg {
                collect_from_tables(r, tables, aliases, policy, findings);
            }
            if let Some(q) = &je.quals {
                inspect_generic_node(q, aliases, policy, findings);
            }
        }
        NodeEnum::RangeSubselect(rs) => {
            if let Some(sub) = &rs.subquery {
                if let Some(sub_inner) = &sub.node {
                    inspect_stmt_node(sub_inner, policy, findings);
                }
            }
        }
        _ => {}
    }
}

fn inspect_generic_node(
    node: &pg_query::protobuf::Node,
    aliases: &BTreeMap<String, String>,
    policy: &DlpPolicy,
    findings: &mut Vec<DlpFinding>,
) {
    let Some(inner) = &node.node else {
        return;
    };
    match inner {
        NodeEnum::ColumnRef(cr) => {
            let parts: Vec<&str> = cr
                .fields
                .iter()
                .filter_map(|f| match &f.node {
                    Some(NodeEnum::String(s)) => Some(s.sval.as_str()),
                    _ => None,
                })
                .collect();
            match parts.as_slice() {
                [col] => {
                    // Check if any single table in aliases has this column tagged, else unqualified.
                    let mut matched = None;
                    for tbl in aliases.values() {
                        if let Some(tag) = policy.tag_for(Some(tbl), col) {
                            matched = Some((tbl.as_str(), tag));
                            break;
                        }
                    }
                    if let Some((tbl, tag)) = matched {
                        findings.push(restricted_col_finding(tbl, col, tag));
                    } else if let Some(tag) = policy.tag_for(None, col) {
                        findings.push(restricted_col_finding("", col, tag));
                    }
                }
                [tbl_or_alias, col] => {
                    let resolved = aliases
                        .get(&tbl_or_alias.to_ascii_lowercase())
                        .map(String::as_str)
                        .unwrap_or(*tbl_or_alias);
                    if let Some(tag) = policy.tag_for(Some(resolved), col) {
                        findings.push(restricted_col_finding(resolved, col, tag));
                    }
                }
                [schema, tbl, col] => {
                    let qualified = format!("{schema}.{tbl}");
                    if let Some(tag) = policy.tag_for(Some(&qualified), col) {
                        findings.push(restricted_col_finding(&qualified, col, tag));
                    }
                }
                _ => {}
            }
        }
        NodeEnum::SelectStmt(sel) => inspect_select_stmt(sel, policy, findings),
        NodeEnum::CommonTableExpr(cte) => {
            if let Some(q) = &cte.ctequery {
                if let Some(q_inner) = &q.node {
                    inspect_stmt_node(q_inner, policy, findings);
                }
            }
        }
        NodeEnum::SubLink(sl) => {
            if let Some(te) = &sl.testexpr {
                inspect_generic_node(te, aliases, policy, findings);
            }
            if let Some(ss) = &sl.subselect {
                if let Some(ss_inner) = &ss.node {
                    inspect_stmt_node(ss_inner, policy, findings);
                }
            }
        }
        NodeEnum::ResTarget(rt) => {
            if let Some(val) = &rt.val {
                inspect_generic_node(val, aliases, policy, findings);
            }
        }
        NodeEnum::AExpr(ae) => {
            if let Some(l) = &ae.lexpr {
                inspect_generic_node(l, aliases, policy, findings);
            }
            if let Some(r) = &ae.rexpr {
                inspect_generic_node(r, aliases, policy, findings);
            }
        }
        NodeEnum::BoolExpr(be) => {
            for arg in &be.args {
                inspect_generic_node(arg, aliases, policy, findings);
            }
        }
        NodeEnum::FuncCall(fc) => {
            for arg in &fc.args {
                inspect_generic_node(arg, aliases, policy, findings);
            }
            if let Some(f) = &fc.agg_filter {
                inspect_generic_node(f, aliases, policy, findings);
            }
        }
        NodeEnum::TypeCast(tc) => {
            if let Some(arg) = &tc.arg {
                inspect_generic_node(arg, aliases, policy, findings);
            }
        }
        NodeEnum::CoalesceExpr(ce) => {
            for arg in &ce.args {
                inspect_generic_node(arg, aliases, policy, findings);
            }
        }
        NodeEnum::CaseExpr(ce) => {
            if let Some(arg) = &ce.arg {
                inspect_generic_node(arg, aliases, policy, findings);
            }
            for when in &ce.args {
                inspect_generic_node(when, aliases, policy, findings);
            }
            if let Some(def) = &ce.defresult {
                inspect_generic_node(def, aliases, policy, findings);
            }
        }
        NodeEnum::CaseWhen(cw) => {
            if let Some(expr) = &cw.expr {
                inspect_generic_node(expr, aliases, policy, findings);
            }
            if let Some(res) = &cw.result {
                inspect_generic_node(res, aliases, policy, findings);
            }
        }
        NodeEnum::List(list) => {
            for item in &list.items {
                inspect_generic_node(item, aliases, policy, findings);
            }
        }
        NodeEnum::NullTest(nt) => {
            if let Some(arg) = &nt.arg {
                inspect_generic_node(arg, aliases, policy, findings);
            }
        }
        _ => {}
    }
}

fn res_target_is_star(rt: &ResTarget) -> bool {
    let Some(val) = &rt.val else {
        return false;
    };
    let Some(NodeEnum::ColumnRef(cr)) = &val.node else {
        return false;
    };
    cr.fields
        .iter()
        .any(|f| matches!(&f.node, Some(NodeEnum::AStar(_))))
}

fn star_target_table(
    rt: &ResTarget,
    aliases: &BTreeMap<String, String>,
    tables: &[String],
) -> Option<String> {
    let val = rt.val.as_ref()?;
    let NodeEnum::ColumnRef(cr) = val.node.as_ref()? else {
        return None;
    };
    let parts: Vec<&str> = cr
        .fields
        .iter()
        .filter_map(|f| match &f.node {
            Some(NodeEnum::String(s)) => Some(s.sval.as_str()),
            _ => None,
        })
        .collect();
    match parts.as_slice() {
        [tbl_or_alias] => Some(
            aliases
                .get(&tbl_or_alias.to_ascii_lowercase())
                .cloned()
                .unwrap_or_else(|| (*tbl_or_alias).to_string()),
        ),
        [schema, tbl] => Some(format!("{schema}.{tbl}")),
        _ => tables.first().cloned(),
    }
}

fn check_tables_restricted(tables: &[String], policy: &DlpPolicy, findings: &mut Vec<DlpFinding>) {
    for table in tables {
        if policy.is_table_restricted(table) {
            findings.push(DlpFinding {
                kind: DlpViolationKind::RestrictedTableAccess,
                action: DlpAction::Block,
                rule: "dlp_restricted_table",
                target: Some(table.clone()),
                tag: Some(SensitiveFieldTag::Restricted),
                reason: format!("blocked: access to restricted table '{table}' is not permitted"),
            });
        }
    }
}

fn restricted_col_finding(table: &str, col: &str, tag: SensitiveFieldTag) -> DlpFinding {
    let target = if table.is_empty() {
        col.to_string()
    } else {
        format!("{table}.{col}")
    };
    let action = match tag {
        SensitiveFieldTag::Secret | SensitiveFieldTag::Restricted => DlpAction::Block,
        SensitiveFieldTag::Pii | SensitiveFieldTag::Financial => DlpAction::Hold,
    };
    DlpFinding {
        kind: DlpViolationKind::RestrictedColumnAccess,
        action,
        rule: "dlp_restricted_column",
        target: Some(target.clone()),
        tag: Some(tag),
        reason: format!(
            "access to {} column '{target}' requires DLP policy clearance",
            tag.label()
        ),
    }
}

fn extract_int_const(node: &pg_query::protobuf::Node) -> Option<u64> {
    let Some(NodeEnum::AConst(ac)) = &node.node else {
        return None;
    };
    match &ac.val {
        Some(AConstVal::Ival(iv)) if iv.ival >= 0 => Some(iv.ival as u64),
        _ => None,
    }
}

fn format_range_var(rv: &RangeVar) -> String {
    if rv.schemaname.is_empty() {
        rv.relname.clone()
    } else {
        format!("{}.{}", rv.schemaname, rv.relname)
    }
}

fn record_alias(rv: &RangeVar, full_name: &str, aliases: &mut BTreeMap<String, String>) {
    aliases.insert(rv.relname.to_ascii_lowercase(), full_name.to_string());
    if let Some(alias) = &rv.alias {
        if !alias.aliasname.is_empty() {
            aliases.insert(alias.aliasname.to_ascii_lowercase(), full_name.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sample_policy() -> DlpPolicy {
        DlpPolicy::default()
            .with_restricted_table("api_keys")
            .with_restricted_column("users.email", SensitiveFieldTag::Pii)
            .with_restricted_column("users.ssn", SensitiveFieldTag::Restricted)
            .with_restricted_column("password_hash", SensitiveFieldTag::Secret)
            .with_restricted_column("payments.card_number", SensitiveFieldTag::Financial)
            .with_masking_rule("users.ssn", MaskingRule::LastFour)
            .with_max_export_rows(Some(500))
            .with_max_export_bytes(Some(1024))
    }

    #[test]
    fn allows_safe_select_within_limit() {
        let policy = sample_policy();
        let eval = evaluate_dlp("SELECT id, display_name FROM users LIMIT 50;", &policy).unwrap();
        assert_eq!(eval.action, DlpAction::Allow);
        assert!(eval.findings.is_empty());
    }

    #[test]
    fn blocks_restricted_table_access() {
        let policy = sample_policy();
        let eval = evaluate_dlp("SELECT id FROM public.api_keys LIMIT 10;", &policy).unwrap();
        assert_eq!(eval.action, DlpAction::Block);
        assert!(eval
            .findings
            .iter()
            .any(|f| f.kind == DlpViolationKind::RestrictedTableAccess
                && f.target.as_deref() == Some("public.api_keys")));
    }

    #[test]
    fn detects_restricted_column_access_with_alias_and_unqualified() {
        let policy = sample_policy();

        let pii_eval = evaluate_dlp(
            "SELECT u.email FROM public.users u WHERE u.id = 1;",
            &policy,
        )
        .unwrap();
        assert_eq!(pii_eval.action, DlpAction::Hold);
        assert_eq!(pii_eval.findings.len(), 1);
        assert_eq!(
            pii_eval.findings[0].kind,
            DlpViolationKind::RestrictedColumnAccess
        );
        assert_eq!(pii_eval.findings[0].tag, Some(SensitiveFieldTag::Pii));

        let secret_eval =
            evaluate_dlp("SELECT password_hash FROM accounts WHERE id = 1;", &policy).unwrap();
        assert_eq!(secret_eval.action, DlpAction::Block);
        assert_eq!(secret_eval.findings[0].tag, Some(SensitiveFieldTag::Secret));
    }

    #[test]
    fn detects_restricted_column_in_where_clause() {
        let policy = sample_policy();
        let eval =
            evaluate_dlp("SELECT id FROM users WHERE ssn = '123-45-6789';", &policy).unwrap();
        assert_eq!(eval.action, DlpAction::Block);
        assert!(eval
            .findings
            .iter()
            .any(|f| f.kind == DlpViolationKind::RestrictedColumnAccess
                && f.tag == Some(SensitiveFieldTag::Restricted)));
        // Never leak SQL literals into finding reason.
        assert!(!eval.findings[0].reason.contains("123-45-6789"));
    }

    #[test]
    fn holds_select_star_on_sensitive_table_but_allows_count_star() {
        let policy = sample_policy();

        let star = evaluate_dlp("SELECT * FROM users LIMIT 10;", &policy).unwrap();
        assert_eq!(star.action, DlpAction::Hold);
        assert!(star
            .findings
            .iter()
            .any(|f| f.kind == DlpViolationKind::SelectStar));

        let count_star = evaluate_dlp("SELECT count(*) FROM users;", &policy).unwrap();
        assert_eq!(count_star.action, DlpAction::Allow);
        assert!(count_star.findings.is_empty());
    }

    #[test]
    fn strict_policy_flags_select_star_globally_and_unbounded_select() {
        let policy = DlpPolicy::strict();
        let eval = evaluate_dlp("SELECT * FROM audit_events;", &policy).unwrap();
        assert_eq!(eval.action, DlpAction::Hold);
        assert!(eval
            .findings
            .iter()
            .any(|f| f.kind == DlpViolationKind::SelectStar));
        assert!(eval
            .findings
            .iter()
            .any(|f| f.kind == DlpViolationKind::BulkExportUnbounded));
    }

    #[test]
    fn blocks_copy_to_stdout_and_copy_to_file() {
        let policy = sample_policy();

        let stdout_eval =
            evaluate_dlp("COPY users (id, email) TO STDOUT WITH CSV;", &policy).unwrap();
        assert_eq!(stdout_eval.action, DlpAction::Block);
        assert!(stdout_eval
            .findings
            .iter()
            .any(|f| f.kind == DlpViolationKind::CopyToStdout));
        assert!(stdout_eval
            .findings
            .iter()
            .any(|f| f.kind == DlpViolationKind::RestrictedColumnAccess));

        let file_eval =
            evaluate_dlp("COPY (SELECT id FROM users) TO '/tmp/out.csv';", &policy).unwrap();
        assert_eq!(file_eval.action, DlpAction::Block);
        assert!(file_eval
            .findings
            .iter()
            .any(|f| f.kind == DlpViolationKind::CopyToTarget));
    }

    #[test]
    fn blocks_bulk_export_exceeding_row_or_byte_limit() {
        let policy = sample_policy();

        let row_eval = evaluate_dlp("SELECT id FROM orders LIMIT 5000;", &policy).unwrap();
        assert_eq!(row_eval.action, DlpAction::Block);
        assert!(row_eval
            .findings
            .iter()
            .any(|f| f.kind == DlpViolationKind::BulkExportRowLimitExceeded));

        let byte_finding = evaluate_export_bytes(2048, &policy);
        assert!(byte_finding.is_some());
        assert_eq!(
            byte_finding.as_ref().map(|f| f.kind),
            Some(DlpViolationKind::BulkExportByteLimitExceeded)
        );
        assert!(evaluate_export_bytes(512, &policy).is_none());
    }

    #[test]
    fn mask_field_handles_all_rules_and_short_values() {
        assert_eq!(
            mask_field("super-secret", MaskingRule::FullRedact),
            "[REDACTED]"
        );
        assert_eq!(mask_field("anything", MaskingRule::NullOut), "NULL");
        assert_eq!(
            mask_field("alice@example.com", MaskingRule::Email),
            "a***@example.com"
        );
        assert_eq!(mask_field("not-an-email", MaskingRule::Email), "[REDACTED]");
        assert_eq!(
            mask_field("4111111111111234", MaskingRule::LastFour),
            "************1234"
        );
        assert_eq!(mask_field("1234", MaskingRule::LastFour), "****");
        assert_eq!(
            mask_field(
                "abcdefg",
                MaskingRule::Partial {
                    prefix_chars: 2,
                    suffix_chars: 2
                }
            ),
            "ab***fg"
        );
        assert_eq!(
            mask_field(
                "abcd",
                MaskingRule::Partial {
                    prefix_chars: 2,
                    suffix_chars: 2
                }
            ),
            "****"
        );
    }

    #[test]
    fn redact_row_masks_sensitive_columns_and_preserves_safe_ones() {
        let policy = sample_policy().with_masking_rule("temp_token", MaskingRule::NullOut);
        let mut row = match json!({
            "id": 42,
            "email": "bob@company.com",
            "ssn": "123-45-6789",
            "password_hash": "hash12345",
            "temp_token": "tok_abc",
            "nullable_email": null
        }) {
            Value::Object(map) => map,
            _ => panic!("expected object"),
        };

        let count = redact_row(&mut row, Some("public.users"), &policy);
        assert_eq!(count, 4);
        assert_eq!(row["id"], json!(42));
        assert_eq!(row["email"], json!("b***@company.com"));
        assert_eq!(row["ssn"], json!("*******6789"));
        assert_eq!(row["password_hash"], json!("[REDACTED]"));
        assert_eq!(row["temp_token"], Value::Null);
        assert_eq!(row["nullable_email"], Value::Null);
    }

    #[test]
    fn rejects_invalid_sql() {
        assert!(evaluate_dlp("SELECT FROM WHERE ???", &DlpPolicy::default()).is_err());
    }
}
