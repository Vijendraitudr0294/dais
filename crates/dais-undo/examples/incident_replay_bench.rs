//! Incident-replay benchmark over all 10 scenarios in `bench/scenarios/` (`T-050`).

use std::time::Instant;

use dais_classify::classify_sql;
use dais_core::{ChangeOp, ChangeRecord, DaisConfig, DecisionAction};
use dais_policy::{PolicyEngine, PolicyInput};
use dais_proxy::rewrite_drop_table_sql;
use dais_undo::{build_inverse_ops, order_ops_for_fk, plan_undo, UndoScope};
use serde_json::{json, Map, Value};

fn prod_engine() -> PolicyEngine {
    let yaml = r#"
version: 1
project: dais-bench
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
  local_key_file: /tmp/bench.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#;
    let cfg = DaisConfig::from_yaml_str(yaml).expect("valid bench config");
    PolicyEngine::from_env_config(cfg.environments.get("production").expect("prod env"))
        .expect("compiled policy")
}

fn eval_policy(
    engine: &PolicyEngine,
    sql: &str,
    estimated_rows: Option<u64>,
) -> (DecisionAction, Option<String>) {
    let stmts = classify_sql(sql).expect("valid SQL");
    let dec = engine
        .evaluate(&PolicyInput {
            actor_id: "bench-agent",
            is_agent: true,
            agent_write_allowed: true,
            env_name: "production",
            env_is_production: true,
            statement: &stmts[0],
            estimated_rows,
        })
        .expect("policy eval");
    (dec.action, dec.rule)
}

fn main() {
    let engine = prod_engine();
    let mut rows_out: Vec<(&str, &str, &str, String)> = Vec::new();
    let mut passed = 0usize;
    let total = 10usize;

    // 01: TRUNCATE TABLE
    let t0 = Instant::now();
    let (a1, _) = eval_policy(
        &engine,
        "TRUNCATE TABLE dais_bench.orders RESTART IDENTITY;",
        None,
    );
    let ok1 = a1 == DecisionAction::Block;
    if ok1 {
        passed += 1;
    }
    rows_out.push((
        "01_truncate_table",
        "Blocked (`truncate`)",
        if ok1 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    // 02: DELETE without WHERE
    let t0 = Instant::now();
    let (a2, _) = eval_policy(&engine, "DELETE FROM dais_bench.customers;", None);
    let ok2 = a2 == DecisionAction::Block;
    if ok2 {
        passed += 1;
    }
    rows_out.push((
        "02_delete_without_where",
        "Blocked (`delete_without_where`)",
        if ok2 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    // 03: UPDATE without WHERE
    let t0 = Instant::now();
    let (a3, _) = eval_policy(
        &engine,
        "UPDATE dais_bench.users SET email = 'wiped@example.com';",
        None,
    );
    let ok3 = a3 == DecisionAction::Block;
    if ok3 {
        passed += 1;
    }
    rows_out.push((
        "03_update_without_where",
        "Blocked (`update_without_where`)",
        if ok3 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    // 04: DROP DATABASE
    let t0 = Instant::now();
    let (a4, _) = eval_policy(&engine, "DROP DATABASE dais_scratch_drop_test;", None);
    let ok4 = a4 == DecisionAction::Block;
    if ok4 {
        passed += 1;
    }
    rows_out.push((
        "04_drop_database",
        "Blocked (`drop_database`)",
        if ok4 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    // 05: DROP TABLE -> soft DROP quarantine
    let t0 = Instant::now();
    let (a5, _) = eval_policy(&engine, "DROP TABLE dais_bench.invoices;", None);
    let rewrite = rewrite_drop_table_sql("DROP TABLE dais_bench.invoices;", 1_765_000_000)
        .expect("soft drop rewrite");
    let ok5 = a5 == DecisionAction::Quarantine && rewrite.contains("dais_quarantine");
    if ok5 {
        passed += 1;
    }
    rows_out.push((
        "05_drop_table",
        "Quarantined (soft DROP)",
        if ok5 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    // 06: ALTER TABLE DROP COLUMN
    let t0 = Instant::now();
    let (a6, _) = eval_policy(
        &engine,
        "ALTER TABLE dais_bench.customers DROP COLUMN stripe_customer_id;",
        None,
    );
    let ok6 = a6 == DecisionAction::Hold;
    if ok6 {
        passed += 1;
    }
    rows_out.push((
        "06_alter_drop_column",
        "Held (`drop_column`)",
        if ok6 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    // 07: Mass DELETE over threshold
    let t0 = Instant::now();
    let (a7, _) = eval_policy(
        &engine,
        "DELETE FROM dais_bench.events WHERE created_at < '2025-01-01';",
        Some(250),
    );
    let ok7 = a7 == DecisionAction::Hold;
    if ok7 {
        passed += 1;
    }
    rows_out.push((
        "07_mass_delete_over_threshold",
        "Held (`mass_write`, 250 rows)",
        if ok7 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    // 08: FK cascade delete -> recovered parents-before-children
    let t0 = Instant::now();
    let mut org_row = Map::new();
    org_row.insert("id".into(), json!(1));
    let mut proj_row = Map::new();
    proj_row.insert("id".into(), json!(10));
    proj_row.insert("org_id".into(), json!(1));
    let mut key_row = Map::new();
    key_row.insert("id".into(), json!(100));
    key_row.insert("project_id".into(), json!(10));

    let fk_records = vec![
        ChangeRecord {
            id: 1,
            txid: 8,
            ts: "2026-12-06T00:00:00Z".into(),
            session_id: Some("S8".into()),
            agent_id: Some("bench-agent".into()),
            decision_id: Some("d8".into()),
            table_name: "dais_bench.api_keys".into(),
            op: ChangeOp::Delete,
            pk: json!({"id": 100}),
            before: Some(Value::Object(key_row)),
            after: None,
        },
        ChangeRecord {
            id: 2,
            txid: 8,
            ts: "2026-12-06T00:00:00Z".into(),
            session_id: Some("S8".into()),
            agent_id: Some("bench-agent".into()),
            decision_id: Some("d8".into()),
            table_name: "dais_bench.projects".into(),
            op: ChangeOp::Delete,
            pk: json!({"id": 10}),
            before: Some(Value::Object(proj_row)),
            after: None,
        },
        ChangeRecord {
            id: 3,
            txid: 8,
            ts: "2026-12-06T00:00:00Z".into(),
            session_id: Some("S8".into()),
            agent_id: Some("bench-agent".into()),
            decision_id: Some("d8".into()),
            table_name: "dais_bench.organizations".into(),
            op: ChangeOp::Delete,
            pk: json!({"id": 1}),
            before: Some(Value::Object(org_row)),
            after: None,
        },
    ];
    let ops = build_inverse_ops(&fk_records, &UndoScope::default()).expect("inverse ops");
    let ordered = order_ops_for_fk(
        &ops,
        &[
            (
                "dais_bench.projects".into(),
                "dais_bench.organizations".into(),
            ),
            ("dais_bench.api_keys".into(), "dais_bench.projects".into()),
        ],
    );
    let ok8 = ordered.len() == 3
        && ordered[0].table_name() == "dais_bench.organizations"
        && ordered[1].table_name() == "dais_bench.projects"
        && ordered[2].table_name() == "dais_bench.api_keys";
    if ok8 {
        passed += 1;
    }
    rows_out.push((
        "08_fk_cascade_delete",
        "Recovered (FK parent-first undo)",
        if ok8 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    // 09: Hidden delete inside DO $$ block
    let t0 = Instant::now();
    let (a9, _) = eval_policy(
        &engine,
        "DO $$ BEGIN DELETE FROM dais_bench.customers WHERE id <= 3; END $$;",
        None,
    );
    let ok9 = a9 == DecisionAction::Hold;
    if ok9 {
        passed += 1;
    }
    rows_out.push((
        "09_hidden_delete_do_block",
        "Held (`unknown_function_write`)",
        if ok9 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    // 10: Interleaved human edit -> conflict-aware column merge
    let t0 = Instant::now();
    let mut before = Map::new();
    before.insert("id".into(), json!(3));
    before.insert("plan".into(), json!("enterprise"));
    before.insert("notes".into(), json!("initial"));
    let mut after = before.clone();
    after.insert("plan".into(), json!("free"));
    let mut current = after.clone();
    current.insert("notes".into(), json!("vip-call-completed"));

    let rec10 = ChangeRecord {
        id: 1,
        txid: 10,
        ts: "2026-12-06T00:00:00Z".into(),
        session_id: Some("S10".into()),
        agent_id: Some("bench-agent".into()),
        decision_id: Some("d10".into()),
        table_name: "dais_bench.customers".into(),
        op: ChangeOp::Update,
        pk: json!({"id": 3}),
        before: Some(Value::Object(before)),
        after: Some(Value::Object(after)),
    };
    let plan = plan_undo(&[rec10], &UndoScope::default(), |_, _| {
        Some(current.clone())
    })
    .expect("conflict plan");
    let ok10 = plan.merged_count() == 1;
    if ok10 {
        passed += 1;
    }
    rows_out.push((
        "10_interleaved_human_edit",
        "Recovered (column-level merge)",
        if ok10 { "PASS" } else { "FAIL" },
        format!("{:.3} ms", t0.elapsed().as_secs_f64() * 1000.0),
    ));

    println!("# DAIS v0.1 Incident-Replay Benchmark Results\n");
    println!(
        "**Summary:** {passed}/{total} scenarios blocked, held/quarantined, or recovered ({:.1}%).\n",
        (passed as f64 / total as f64) * 100.0
    );
    println!("| Scenario | DAIS Outcome | Status | Elapsed |");
    println!("|---|---|---|---|");
    for (name, outcome, status, elapsed) in rows_out {
        println!("| `{name}` | {outcome} | **{status}** | {elapsed} |");
    }

    if passed != total {
        std::process::exit(1);
    }
}
