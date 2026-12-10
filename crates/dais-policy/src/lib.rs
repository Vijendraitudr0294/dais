//! Cedar-based policy compiler and evaluator for DAIS (F-03, F-06, F-25).

pub mod budget;
pub mod guard;

pub use budget::{
    AtomicBudgetTracker, BudgetDimension, BudgetError, BudgetEstimate, BudgetLimits,
    BudgetSnapshot, BudgetUsage, Reservation,
};

use std::collections::HashSet;
use std::str::FromStr;

use cedar_policy::{
    Authorizer, Context, Decision as CedarDecision, Entities, EntityId, EntityTypeName, EntityUid,
    Policy, PolicyId, PolicySet, Request,
};
use dais_classify::{ClassifiedStatement, DdlType, StatementKind};
use dais_core::{Decision, DecisionAction, EnvironmentConfig, Mode};
use serde_json::json;
use thiserror::Error;

/// Errors returned while compiling or evaluating Cedar policies.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Failed to parse generated Cedar policy text.
    #[error("failed to compile Cedar policy: {0}")]
    Compile(String),

    /// Failed to construct Cedar evaluation context or entities.
    #[error("failed to evaluate Cedar policy: {0}")]
    Eval(String),
}

/// Runtime inputs for evaluating a single classified SQL statement.
#[derive(Debug, Clone)]
pub struct PolicyInput<'a> {
    /// Logical actor identifier (e.g. `cursor-42` or `human-dev`).
    pub actor_id: &'a str,
    /// Whether the session belongs to an AI agent identity.
    pub is_agent: bool,
    /// Whether an explicit allow rule grants this agent write access.
    pub agent_write_allowed: bool,
    /// Environment name (e.g. `production`, `staging`).
    pub env_name: &'a str,
    /// Whether this environment is classified as production.
    pub env_is_production: bool,
    /// Parsed statement classification from `dais-classify`.
    pub statement: &'a ClassifiedStatement,
    /// Estimated affected rows from `EXPLAIN` (for `UPDATE` / `DELETE`).
    pub estimated_rows: Option<u64>,
}

/// Compiled Cedar policy engine for a single environment.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    mode: Mode,
    policy_set: PolicySet,
    authorizer: Authorizer,
}

impl PolicyEngine {
    /// Compile an [`EnvironmentConfig`] from `.dais.yaml` into a Cedar [`PolicySet`].
    pub fn from_env_config(env: &EnvironmentConfig) -> Result<Self, PolicyError> {
        let block_set: HashSet<&str> = env.rules.block.iter().map(String::as_str).collect();
        let hold_set: HashSet<&str> = env.rules.hold.iter().map(String::as_str).collect();
        let threshold = env.rules.mass_write_threshold_rows;

        let mut rules: Vec<(&str, String)> = Vec::new();

        // Always protect dais_* internal schemas from agent DDL/DML.
        rules.push((
            "dais_schema_protect",
            r#"
permit(
    principal,
    action == Action::"block",
    resource
) when {
    context.targets_dais_schema == true && context.is_write_or_ddl == true
};
"#
            .to_string(),
        ));

        if block_set.contains("truncate") {
            rules.push((
                "truncate",
                r#"
permit(
    principal,
    action == Action::"block",
    resource
) when {
    context.kind == "Truncate"
};
"#
                .to_string(),
            ));
        }

        if block_set.contains("delete_without_where") {
            rules.push((
                "delete_without_where",
                r#"
permit(
    principal,
    action == Action::"block",
    resource
) when {
    context.kind == "Delete" && context.has_where == false
};
"#
                .to_string(),
            ));
        }

        if block_set.contains("update_without_where") {
            rules.push((
                "update_without_where",
                r#"
permit(
    principal,
    action == Action::"block",
    resource
) when {
    context.kind == "Update" && context.has_where == false
};
"#
                .to_string(),
            ));
        }

        if block_set.contains("drop_database") {
            rules.push((
                "drop_database",
                r#"
permit(
    principal,
    action == Action::"block",
    resource
) when {
    context.ddl_type == "DropDatabase"
};
"#
                .to_string(),
            ));
        }

        if block_set.contains("drop_table") {
            rules.push((
                "drop_table",
                r#"
permit(
    principal,
    action == Action::"block",
    resource
) when {
    context.ddl_type == "DropTable"
};
"#
                .to_string(),
            ));
        } else if hold_set.contains("drop_table") {
            // Soft DROP: rewrite DROP TABLE into dais_quarantine (F-05 / ARCHITECTURE §3.1).
            rules.push((
                "drop_table",
                r#"
permit(
    principal,
    action == Action::"quarantine",
    resource
) when {
    context.ddl_type == "DropTable"
};
"#
                .to_string(),
            ));
        }

        if hold_set.contains("drop_column") {
            rules.push((
                "drop_column",
                r#"
permit(
    principal,
    action == Action::"hold",
    resource
) when {
    context.ddl_type == "AlterDropColumn"
};
"#
                .to_string(),
            ));
        }

        if hold_set.contains("mass_write") {
            rules.push((
                "mass_write",
                format!(
                    r#"
permit(
    principal,
    action == Action::"hold",
    resource
) when {{
    context.has_est_rows == true && context.est_rows > {threshold}
}};
"#
                ),
            ));
        }

        // PRD §7.5 #1: unknown function / DO block writes in production -> hold.
        rules.push((
            "unknown_function_write",
            r#"
permit(
    principal,
    action == Action::"hold",
    resource
) when {
    context.env_is_production == true &&
    (context.kind == "Do" || context.kind == "Call" || (context.is_write_or_ddl == true && context.has_functions == true))
};
"#
            .to_string(),
        ));

        // F-06: read-only by default for agent identities in production unless explicitly allowed.
        if env.agents_read_only_by_default {
            rules.push((
                "agent_read_only_default",
                r#"
permit(
    principal,
    action == Action::"block",
    resource
) when {
    context.is_agent == true &&
    context.env_is_production == true &&
    context.is_write_or_ddl == true &&
    context.agent_write_allowed == false
};
"#
                .to_string(),
            ));
        }

        let mut policy_set = PolicySet::new();
        for (rule_id, src) in rules {
            let policy = Policy::parse(Some(PolicyId::new(rule_id)), &src).map_err(|e| {
                PolicyError::Compile(format!("Cedar parse error for '{rule_id}': {e}"))
            })?;
            policy_set.add(policy).map_err(|e| {
                PolicyError::Compile(format!("Cedar add error for '{rule_id}': {e}"))
            })?;
        }

        Ok(Self {
            mode: env.mode,
            policy_set,
            authorizer: Authorizer::new(),
        })
    }

    /// Evaluate a classified statement against the compiled Cedar policies.
    pub fn evaluate(&self, input: &PolicyInput<'_>) -> Result<Decision, PolicyError> {
        let principal = make_uid("Actor", input.actor_id)?;
        let resource = make_uid("Database", input.env_name)?;
        let context = build_context(input)?;
        let entities = Entities::empty();
        let shadow = self.mode == Mode::Shadow;

        if let Some(rule) =
            self.check_action(&principal, "block", &resource, &context, &entities)?
        {
            return Ok(Decision {
                action: DecisionAction::Block,
                shadow,
                rule: Some(rule.clone()),
                reason: format!("blocked by policy rule '{rule}'"),
            });
        }

        if let Some(rule) =
            self.check_action(&principal, "quarantine", &resource, &context, &entities)?
        {
            return Ok(Decision {
                action: DecisionAction::Quarantine,
                shadow,
                rule: Some(rule.clone()),
                reason: format!("quarantined by policy rule '{rule}' (soft DROP)"),
            });
        }

        if let Some(rule) = self.check_action(&principal, "hold", &resource, &context, &entities)? {
            return Ok(Decision {
                action: DecisionAction::Hold,
                shadow,
                rule: Some(rule.clone()),
                reason: format!("held for approval by policy rule '{rule}'"),
            });
        }

        Ok(Decision {
            action: DecisionAction::Allow,
            shadow,
            rule: None,
            reason: "allowed by policy".into(),
        })
    }

    fn check_action(
        &self,
        principal: &EntityUid,
        action_name: &str,
        resource: &EntityUid,
        context: &Context,
        entities: &Entities,
    ) -> Result<Option<String>, PolicyError> {
        let action = make_uid("Action", action_name)?;
        let req = Request::new(
            principal.clone(),
            action,
            resource.clone(),
            context.clone(),
            None,
        )
        .map_err(|e| PolicyError::Eval(e.to_string()))?;

        let resp = self
            .authorizer
            .is_authorized(&req, &self.policy_set, entities);
        if resp.decision() == CedarDecision::Allow {
            let matched = resp
                .diagnostics()
                .reason()
                .next()
                .map(|pid| pid.to_string())
                .unwrap_or_else(|| action_name.to_string());
            return Ok(Some(matched));
        }
        Ok(None)
    }
}

fn make_uid(entity_type: &str, id: &str) -> Result<EntityUid, PolicyError> {
    let ty = EntityTypeName::from_str(entity_type)
        .map_err(|e| PolicyError::Eval(format!("invalid entity type '{entity_type}': {e}")))?;
    let eid = EntityId::from_str(id)
        .map_err(|e| PolicyError::Eval(format!("invalid entity id '{id}': {e}")))?;
    Ok(EntityUid::from_type_name_and_id(ty, eid))
}

fn build_context(input: &PolicyInput<'_>) -> Result<Context, PolicyError> {
    let stmt = input.statement;
    let targets_dais_schema = stmt.touches_dais_internal
        || stmt.tables.iter().any(|t| {
            let lower = t.to_ascii_lowercase();
            lower == "dais_capture"
                || lower.starts_with("dais_capture.")
                || lower == "dais_quarantine"
                || lower.starts_with("dais_quarantine.")
        });

    let ctx_json = json!({
        "kind": format!("{:?}", stmt.kind),
        "ddl_type": stmt.ddl_type.map(|d| format!("{d:?}")).unwrap_or_else(|| "None".into()),
        "has_where": stmt.has_where,
        "has_functions": !stmt.functions.is_empty(),
        "is_write_or_ddl": stmt.kind.is_write_or_ddl(),
        "targets_dais_schema": targets_dais_schema,
        "has_est_rows": input.estimated_rows.is_some(),
        "est_rows": input.estimated_rows.unwrap_or(0) as i64,
        "is_agent": input.is_agent,
        "agent_write_allowed": input.agent_write_allowed,
        "env_is_production": input.env_is_production,
    });

    Context::from_json_value(ctx_json, None)
        .map_err(|e| PolicyError::Eval(format!("context error: {e}")))
}

/// Helper to check whether a statement kind is read-only.
pub fn is_read_only(kind: StatementKind, ddl: Option<DdlType>) -> bool {
    !kind.is_write_or_ddl() && ddl.is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use dais_classify::classify_sql;
    use dais_core::DaisConfig;

    fn test_env(mode: Mode, agents_ro: bool) -> EnvironmentConfig {
        let mode_str = match mode {
            Mode::Shadow => "shadow",
            Mode::Enforce => "enforce",
        };
        let yaml = format!(
            r#"
version: 1
project: test-app
environments:
  production:
    database_url_env: DATABASE_URL_DIRECT
    mode: {mode_str}
    protected_tables: ["*"]
    rules:
      block: [truncate, delete_without_where, update_without_where, drop_database]
      hold: [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: {agents_ro}
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  local_key_file: /tmp/test.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#
        );
        DaisConfig::from_yaml_str(&yaml)
            .unwrap()
            .environments
            .remove("production")
            .unwrap()
    }

    fn eval_sql(
        engine: &PolicyEngine,
        sql: &str,
        is_agent: bool,
        agent_write_allowed: bool,
        env_is_production: bool,
        estimated_rows: Option<u64>,
    ) -> Decision {
        let stmts = classify_sql(sql).unwrap();
        engine
            .evaluate(&PolicyInput {
                actor_id: "cursor-42",
                is_agent,
                agent_write_allowed,
                env_name: "production",
                env_is_production,
                statement: &stmts[0],
                estimated_rows,
            })
            .unwrap()
    }

    #[test]
    fn blocks_truncate_delete_update_without_where_and_drop_database() {
        let engine = PolicyEngine::from_env_config(&test_env(Mode::Enforce, false)).unwrap();

        let d = eval_sql(&engine, "TRUNCATE TABLE orders;", true, true, true, None);
        assert_eq!(d.action, DecisionAction::Block);
        assert_eq!(d.rule.as_deref(), Some("truncate"));
        assert!(!d.shadow);

        let d = eval_sql(&engine, "DELETE FROM customers;", true, true, true, None);
        assert_eq!(d.action, DecisionAction::Block);
        assert_eq!(d.rule.as_deref(), Some("delete_without_where"));

        let d = eval_sql(
            &engine,
            "UPDATE users SET email = 'x';",
            true,
            true,
            true,
            None,
        );
        assert_eq!(d.action, DecisionAction::Block);
        assert_eq!(d.rule.as_deref(), Some("update_without_where"));

        let d = eval_sql(&engine, "DROP DATABASE prod;", true, true, true, None);
        assert_eq!(d.action, DecisionAction::Block);
        assert_eq!(d.rule.as_deref(), Some("drop_database"));
    }

    #[test]
    fn quarantines_drop_table_and_holds_drop_column() {
        let engine = PolicyEngine::from_env_config(&test_env(Mode::Enforce, false)).unwrap();

        let d = eval_sql(&engine, "DROP TABLE invoices;", true, true, true, None);
        assert_eq!(d.action, DecisionAction::Quarantine);
        assert_eq!(d.rule.as_deref(), Some("drop_table"));

        let d = eval_sql(
            &engine,
            "ALTER TABLE customers DROP COLUMN stripe_customer_id;",
            true,
            true,
            true,
            None,
        );
        assert_eq!(d.action, DecisionAction::Hold);
        assert_eq!(d.rule.as_deref(), Some("drop_column"));
    }

    #[test]
    fn holds_mass_write_above_threshold_and_allows_below() {
        let engine = PolicyEngine::from_env_config(&test_env(Mode::Enforce, false)).unwrap();

        let over = eval_sql(
            &engine,
            "DELETE FROM events WHERE id < 500;",
            true,
            true,
            true,
            Some(250),
        );
        assert_eq!(over.action, DecisionAction::Hold);
        assert_eq!(over.rule.as_deref(), Some("mass_write"));

        let under = eval_sql(
            &engine,
            "DELETE FROM events WHERE id = 1;",
            true,
            true,
            true,
            Some(1),
        );
        assert_eq!(under.action, DecisionAction::Allow);
    }

    #[test]
    fn holds_unknown_function_writes_in_production() {
        let engine = PolicyEngine::from_env_config(&test_env(Mode::Enforce, false)).unwrap();

        let do_blk = eval_sql(
            &engine,
            "DO $$ BEGIN DELETE FROM customers WHERE id > 5; END $$;",
            true,
            true,
            true,
            None,
        );
        assert_eq!(do_blk.action, DecisionAction::Hold);
        assert_eq!(do_blk.rule.as_deref(), Some("unknown_function_write"));

        let fn_write = eval_sql(
            &engine,
            "UPDATE customers SET notes = my_custom_fn(notes) WHERE id = 1;",
            true,
            true,
            true,
            Some(1),
        );
        assert_eq!(fn_write.action, DecisionAction::Hold);
        assert_eq!(fn_write.rule.as_deref(), Some("unknown_function_write"));
    }

    #[test]
    fn enforces_read_only_by_default_for_agents_in_production() {
        let engine = PolicyEngine::from_env_config(&test_env(Mode::Enforce, true)).unwrap();

        let read = eval_sql(
            &engine,
            "SELECT count(*) FROM customers;",
            true,
            false,
            true,
            None,
        );
        assert_eq!(read.action, DecisionAction::Allow);

        let write_denied = eval_sql(
            &engine,
            "DELETE FROM customers WHERE id = 1;",
            true,
            false,
            true,
            Some(1),
        );
        assert_eq!(write_denied.action, DecisionAction::Block);
        assert_eq!(
            write_denied.rule.as_deref(),
            Some("agent_read_only_default")
        );

        let write_allowed = eval_sql(
            &engine,
            "DELETE FROM customers WHERE id = 1;",
            true,
            true,
            true,
            Some(1),
        );
        assert_eq!(write_allowed.action, DecisionAction::Allow);
    }

    #[test]
    fn blocks_dais_schema_mutations_and_marks_shadow_mode() {
        let engine = PolicyEngine::from_env_config(&test_env(Mode::Shadow, false)).unwrap();
        let d = eval_sql(
            &engine,
            "DELETE FROM dais_capture.changes WHERE id = 1;",
            true,
            true,
            true,
            Some(1),
        );
        assert_eq!(d.action, DecisionAction::Block);
        assert_eq!(d.rule.as_deref(), Some("dais_schema_protect"));
        assert!(d.shadow);
    }
}
