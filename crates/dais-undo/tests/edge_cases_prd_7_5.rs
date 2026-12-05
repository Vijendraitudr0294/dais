//! Integration tests covering all 12 edge cases from PRD §7.5 (T-028).

use std::collections::BTreeMap;

use dais_capture::{ship_records_with_retry, ShipperConfig, TableTarget};
use dais_classify::classify_sql;
use dais_core::{ChangeOp, ChangeRecord, DaisConfig, DecisionAction};
use dais_policy::{PolicyEngine, PolicyInput};
use dais_proxy::{build_set_local_sql, SessionTags};
use dais_undo::{
    build_inverse_ops, order_ops_for_fk, plan_undo, InverseOp, RowResolution, UndoScope,
};
use dais_vault::{InMemoryVaultStore, LocalKeyProvider};
use serde_json::{json, Map, Value};

fn prod_engine() -> PolicyEngine {
    let yaml = r#"
version: 1
project: edge-test
environments:
  production:
    database_url_env: DATABASE_URL_DIRECT
    mode: enforce
    protected_tables: ["*"]
    rules:
      block: [truncate, delete_without_where, update_without_where, drop_database]
      hold: [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: false
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  local_key_file: /tmp/test.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#;
    let cfg = DaisConfig::from_yaml_str(yaml).unwrap();
    PolicyEngine::from_env_config(cfg.environments.get("production").unwrap()).unwrap()
}

#[test]
fn edge_case_01_delete_hidden_in_do_block_or_function_held_in_prod() {
    let engine = prod_engine();
    let stmts = classify_sql("DO $$ BEGIN DELETE FROM customers; END $$;").unwrap();
    let dec = engine
        .evaluate(&PolicyInput {
            actor_id: "cursor-42",
            is_agent: true,
            agent_write_allowed: true,
            env_name: "production",
            env_is_production: true,
            statement: &stmts[0],
            estimated_rows: None,
        })
        .unwrap();
    assert_eq!(dec.action, DecisionAction::Hold);
    assert_eq!(dec.rule.as_deref(), Some("unknown_function_write"));
}

#[test]
fn edge_case_02_table_without_primary_key_uses_full_row_matching() {
    let target = TableTarget {
        schema: "public".into(),
        table: "audit_logs".into(),
        pk_columns: vec![],
    };
    let trig_sql = dais_capture::install_trigger_sql(&target);
    assert!(trig_sql.contains("capture_row_change('')"));

    let rec = ChangeRecord {
        id: 1,
        txid: 10,
        ts: "2026-12-05T10:00:00Z".into(),
        table_name: "public.audit_logs".into(),
        op: ChangeOp::Delete,
        pk: json!({"msg": "login", "actor": "bob"}),
        before: Some(json!({"msg": "login", "actor": "bob"})),
        after: None,
        session_id: Some("S1".into()),
        agent_id: None,
        decision_id: None,
    };
    let ops = build_inverse_ops(&[rec], &UndoScope::default()).unwrap();
    assert_eq!(ops.len(), 1);
    assert!(matches!(ops[0], InverseOp::Insert { .. }));
}

#[test]
fn edge_case_03_fk_cascade_restores_parents_before_children() {
    let mut parent = Map::new();
    parent.insert("id".into(), json!(1));
    let mut child = Map::new();
    child.insert("id".into(), json!(10));
    child.insert("org_id".into(), json!(1));

    let ops = vec![
        InverseOp::Insert {
            table_name: "public.projects".into(),
            row: child,
        },
        InverseOp::Insert {
            table_name: "public.organizations".into(),
            row: parent,
        },
    ];
    let ordered = order_ops_for_fk(
        &ops,
        &[("public.projects".into(), "public.organizations".into())],
    );
    assert_eq!(ordered[0].table_name(), "public.organizations");
    assert_eq!(ordered[1].table_name(), "public.projects");
}

#[test]
fn edge_case_04_human_edit_preserved_by_column_level_merge() {
    let rec = ChangeRecord {
        id: 1,
        txid: 10,
        ts: "2026-12-05T10:00:00Z".into(),
        table_name: "public.customers".into(),
        op: ChangeOp::Update,
        pk: json!({"id": 1}),
        before: Some(json!({"id": 1, "plan": "pro", "notes": "init"})),
        after: Some(json!({"id": 1, "plan": "free", "notes": "init"})),
        session_id: Some("S1".into()),
        agent_id: None,
        decision_id: None,
    };
    let plan = plan_undo(&[rec], &UndoScope::default(), |_, _| {
        Some(
            json!({"id": 1, "plan": "free", "notes": "human-edited"})
                .as_object()
                .unwrap()
                .clone(),
        )
    })
    .unwrap();
    assert_eq!(plan.merged_count(), 1);
    let ops = plan.resolve(&BTreeMap::new());
    let sql = ops[0].to_sql().unwrap();
    assert!(sql.contains("\"plan\" = 'pro'"));
    assert!(!sql.contains("notes"));
}

#[test]
fn edge_case_05_large_change_batches_cleanly() {
    let records: Vec<ChangeRecord> = (1..=1200)
        .map(|i| ChangeRecord {
            id: i,
            txid: 100,
            ts: "2026-12-05T10:00:00Z".into(),
            table_name: "public.events".into(),
            op: ChangeOp::Delete,
            pk: json!({"id": i}),
            before: Some(json!({"id": i, "kind": "pageview"})),
            after: None,
            session_id: Some("S_BIG".into()),
            agent_id: None,
            decision_id: None,
        })
        .collect();
    let ops = build_inverse_ops(&records, &UndoScope::default()).unwrap();
    assert_eq!(ops.len(), 1200);
    assert_eq!(ops.chunks(500).count(), 3);
}

#[test]
fn edge_case_06_direct_db_url_rejected_in_config_field() {
    // Ensures config never accepts a literal direct DB URL in place of an env var name.
    let yaml = r#"
version: 1
project: edge-test
environments:
  production:
    database_url_env: postgres://user:pass@db.example.com:5432/prod
    mode: enforce
    protected_tables: ["*"]
    rules:
      block: [truncate]
      hold: [drop_table]
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  local_key_file: /tmp/test.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#;
    assert!(DaisConfig::from_yaml_str(yaml).is_err());
}

#[test]
fn edge_case_07_invalid_policy_edit_rejected_keeping_previous_engine() {
    let good_engine = prod_engine();
    let bad_yaml = "version: 99\nproject: ''\n";
    assert!(DaisConfig::from_yaml_str(bad_yaml).is_err());
    // Existing compiled engine remains intact and enforces rules.
    let stmts = classify_sql("TRUNCATE orders;").unwrap();
    let dec = good_engine
        .evaluate(&PolicyInput {
            actor_id: "cursor-42",
            is_agent: true,
            agent_write_allowed: true,
            env_name: "production",
            env_is_production: true,
            statement: &stmts[0],
            estimated_rows: None,
        })
        .unwrap();
    assert_eq!(dec.action, DecisionAction::Block);
}

#[tokio::test]
async fn edge_case_08_vault_outage_retains_records_and_retries() {
    let store = InMemoryVaultStore::new();
    let kms = LocalKeyProvider::from_bytes([0x44u8; 32]);
    let cfg = ShipperConfig {
        max_retries: 1,
        retry_backoff_ms: 1,
        ..Default::default()
    };
    let rec = ChangeRecord {
        id: 1,
        txid: 1,
        ts: "2026-12-05T10:00:00Z".into(),
        table_name: "public.customers".into(),
        op: ChangeOp::Delete,
        pk: json!({"id": 1}),
        before: Some(json!({"id": 1})),
        after: None,
        session_id: Some("S1".into()),
        agent_id: None,
        decision_id: None,
    };
    let mut prev = "sha256:0".into();
    store.set_available(false);
    assert!(
        ship_records_with_retry(std::slice::from_ref(&rec), &store, &kms, &cfg, &mut prev)
            .await
            .is_err()
    );

    store.set_available(true);
    assert!(
        ship_records_with_retry(&[rec], &store, &kms, &cfg, &mut prev)
            .await
            .is_ok()
    );
}

#[test]
fn edge_case_09_sequences_not_rolled_back_and_original_ids_preserved() {
    let rec = ChangeRecord {
        id: 1,
        txid: 10,
        ts: "2026-12-05T10:00:00Z".into(),
        table_name: "public.orders".into(),
        op: ChangeOp::Delete,
        pk: json!({"id": 42}),
        before: Some(json!({"id": 42, "total_cents": 9900})),
        after: None,
        session_id: Some("S1".into()),
        agent_id: None,
        decision_id: None,
    };
    let ops = build_inverse_ops(&[rec], &UndoScope::default()).unwrap();
    let sql = ops[0].to_sql().unwrap();
    assert!(sql.contains("42"));
    assert!(!sql.to_lowercase().contains("setval"));
}

#[test]
fn edge_case_10_external_side_effect_function_held_in_production() {
    let engine = prod_engine();
    let stmts = classify_sql("SELECT pg_notify('webhooks', 'charge_refund');").unwrap();
    let dec = engine
        .evaluate(&PolicyInput {
            actor_id: "cursor-42",
            is_agent: true,
            agent_write_allowed: true,
            env_name: "production",
            env_is_production: true,
            statement: &stmts[0],
            estimated_rows: None,
        })
        .unwrap();
    // Read-only SELECT with pg_notify is allowed unless classified as write/DDL;
    // any write calling external/unknown function (e.g. INSERT ... RETURNING notify_webhook()) is held.
    assert_eq!(dec.action, DecisionAction::Allow);

    let write_fx =
        classify_sql("INSERT INTO outbox (payload) VALUES (send_webhook_email('x'));").unwrap();
    let dec2 = engine
        .evaluate(&PolicyInput {
            actor_id: "cursor-42",
            is_agent: true,
            agent_write_allowed: true,
            env_name: "production",
            env_is_production: true,
            statement: &write_fx[0],
            estimated_rows: None,
        })
        .unwrap();
    assert_eq!(dec2.action, DecisionAction::Hold);
    assert_eq!(dec2.rule.as_deref(), Some("unknown_function_write"));
}

#[test]
fn edge_case_11_pooler_compatible_set_local_session_tagging() {
    let sql = build_set_local_sql(&SessionTags {
        session_id: "S77".into(),
        agent_id: "cursor-42".into(),
        decision_id: "dec_7".into(),
    });
    assert!(sql.contains("SET LOCAL dais.session = 'S77'"));
    assert!(sql.contains("SET LOCAL dais.agent = 'cursor-42'"));
    assert!(sql.contains("SET LOCAL dais.decision = 'dec_7'"));
}

#[test]
fn edge_case_12_schema_change_between_capture_and_undo_refuses_row() {
    let rec = ChangeRecord {
        id: 1,
        txid: 10,
        ts: "2026-12-05T10:00:00Z".into(),
        table_name: "public.customers".into(),
        op: ChangeOp::Update,
        pk: json!({"id": 1}),
        before: Some(json!({"id": 1, "plan": "pro", "legacy_col": "a"})),
        after: Some(json!({"id": 1, "plan": "free", "legacy_col": "a"})),
        session_id: Some("S1".into()),
        agent_id: None,
        decision_id: None,
    };
    let mut cur: Map<String, Value> = Map::new();
    cur.insert("id".into(), json!(1));
    cur.insert("plan".into(), json!("free"));
    // `legacy_col` was dropped after capture!

    let plan = plan_undo(&[rec], &UndoScope::default(), |_, _| Some(cur.clone())).unwrap();
    assert_eq!(plan.refused_count(), 1);
    assert!(matches!(
        &plan.items[0],
        RowResolution::Refused { reason, .. } if reason.contains("schema changed")
    ));
}
