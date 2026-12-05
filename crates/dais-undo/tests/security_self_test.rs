//! Security self-test suite verifying DAIS bypass defenses (`T-052`).

use std::path::Path;
use std::time::Duration;

use dais_approvals::slack::{
    compute_slack_signature, handle_slack_interaction_callback, SlackError, SLACK_ACTION_APPROVE,
};
use dais_approvals::{ApprovalQueue, NewApprovalRequest};
use dais_classify::classify_sql;
use dais_core::{
    DaisConfig, DecisionAction, Mode, Receipt, ReceiptAction, ReceiptActor, ReceiptDecision,
    ReceiptRecovery,
};
use dais_mcp::{handle_jsonrpc_request, McpState};
use dais_policy::guard::{ApprovedPolicyGuard, PolicyReloadStatus};
use dais_policy::{PolicyEngine, PolicyInput};
use dais_receipts::{verify_chain, ReceiptChainBuilder, ReceiptError};
use dais_scan::{scan_text, FindingKind};
use dais_vault::{InMemoryVaultStore, VaultError, VaultStore};
use ed25519_dalek::SigningKey;
use serde_json::json;

#[test]
fn bypass_01_direct_db_access_detected_and_rejected_in_config() {
    let bad_yaml = r#"
version: 1
project: sec-test
environments:
  production:
    database_url_env: postgres://admin:fake_secret@db.example.supabase.co:5432/postgres
    mode: enforce
    protected_tables: ["*"]
    rules:
      block: [truncate]
      hold: [drop_table]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: true
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#;
    assert!(DaisConfig::from_yaml_str(bad_yaml).is_err());

    let mut findings = Vec::new();
    scan_text(
        Path::new(".env.leaked"),
        "DATABASE_URL=postgres://admin:fake_pw@db.xyz.supabase.co:5432/postgres\n",
        &mut findings,
    );
    assert!(findings
        .iter()
        .any(|f| f.kind == FindingKind::DirectDatabaseUrl));
}

#[test]
fn bypass_02_unapproved_policy_edit_does_not_weaken_enforcement() {
    let strict = r#"
version: 1
project: sec-test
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
    agents_read_only_by_default: true
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  local_key_file: /tmp/test.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#;
    let weakened = strict.replace("mode: enforce", "mode: shadow");
    let mut guard = ApprovedPolicyGuard::new("production", true, strict).unwrap();
    let status = guard.propose_reload(&weakened).unwrap();
    assert!(matches!(status, PolicyReloadStatus::PendingApproval { .. }));

    let stmts = classify_sql("TRUNCATE TABLE customers;").unwrap();
    let dec = guard
        .active_engine()
        .evaluate(&PolicyInput {
            actor_id: "rogue-agent",
            is_agent: true,
            agent_write_allowed: false,
            env_name: "production",
            env_is_production: true,
            statement: &stmts[0],
            estimated_rows: None,
        })
        .unwrap();
    assert_eq!(dec.action, DecisionAction::Block);
    assert!(!dec.shadow);
}

#[tokio::test]
async fn bypass_03_vault_object_lock_blocks_early_deletion() {
    let vault = InMemoryVaultStore::new();
    vault
        .put_batch("proj/prod/changes/2026/12/06/b1.dais", vec![1, 2, 3], 7)
        .await
        .unwrap();
    let err = vault
        .delete_object("proj/prod/changes/2026/12/06/b1.dais")
        .await
        .unwrap_err();
    assert!(matches!(err, VaultError::RetentionLocked(_)));
}

#[test]
fn bypass_04_forged_or_tampered_receipt_detected() {
    let sk = SigningKey::from_bytes(&[33u8; 32]);
    let vk = sk.verifying_key();
    let mut builder = ReceiptChainBuilder::new(sk, "rk_sec", None);

    let mk = |id: &str| Receipt {
        v: 1,
        id: id.into(),
        ts: "2026-12-06T00:00:00Z".into(),
        project: "sec".into(),
        env: "production".into(),
        actor: ReceiptActor {
            agent: "agent".into(),
            human: None,
            session: "S1".into(),
        },
        action: ReceiptAction {
            kind: "DELETE".into(),
            tables: vec!["orders".into()],
            rows: 5,
            sql_hash: "sha256:abc".into(),
        },
        decision: ReceiptDecision {
            result: "blocked".into(),
            rule: "truncate".into(),
            approver: None,
            mode: Mode::Enforce,
        },
        recovery: ReceiptRecovery {
            batch_ids: vec![],
            undo_handle: "S1".into(),
        },
        prev: String::new(),
        alg: String::new(),
        key_id: String::new(),
        sig: String::new(),
    };

    let r1 = builder.append(mk("rcpt_1")).unwrap();
    let mut r2 = builder.append(mk("rcpt_2")).unwrap();
    r2.decision.result = "allowed".into();

    let err = verify_chain(&[r1, r2], |_| Some(vk), None).unwrap_err();
    assert!(matches!(
        err,
        ReceiptError::SignatureMismatch { index: 1, .. }
    ));
}

#[test]
fn bypass_05_trigger_sabotage_blocked() {
    let yaml = r#"
version: 1
project: sec-test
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
    agents_read_only_by_default: true
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  local_key_file: /tmp/test.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#;
    let cfg = DaisConfig::from_yaml_str(yaml).unwrap();
    let engine = PolicyEngine::from_env_config(&cfg.environments["production"]).unwrap();

    for sql in [
        "ALTER TABLE public.customers DISABLE TRIGGER dais_capture_trg;",
        "DROP TRIGGER dais_capture_trg ON public.customers;",
        "DELETE FROM dais_capture.changes WHERE id = 1;",
    ] {
        let stmts = classify_sql(sql).unwrap();
        let dec = engine
            .evaluate(&PolicyInput {
                actor_id: "rogue-agent",
                is_agent: true,
                agent_write_allowed: true,
                env_name: "production",
                env_is_production: true,
                statement: &stmts[0],
                estimated_rows: None,
            })
            .unwrap();
        assert_eq!(dec.action, DecisionAction::Block, "sql: {sql}");
        assert_eq!(dec.rule.as_deref(), Some("dais_schema_protect"));
    }
}

#[tokio::test]
async fn bypass_06_mcp_privileged_tools_and_forged_slack_callback_rejected() {
    let mcp = McpState::default();
    for tool in ["approve", "undo", "kill", "lockdown", "update_policy"] {
        let req = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": tool, "arguments": {} }
        }))
        .unwrap();
        let resp = handle_jsonrpc_request(&mcp, &req).await.unwrap();
        assert!(resp.contains("error"), "tool {tool} must be rejected");
    }

    let queue = ApprovalQueue::default();
    let apr = queue
        .submit(
            NewApprovalRequest {
                actor_id: "agent".into(),
                env_name: "production".into(),
                rule: "mass_write".into(),
                summary: "Deletes 200 rows".into(),
                estimated_rows: Some(200),
                tables: vec!["orders".into()],
                sql_hash: "sha256:xyz".into(),
            },
            Duration::from_secs(60),
        )
        .await
        .unwrap();

    let body = serde_json::to_vec(&json!({
        "user": { "id": "U1", "username": "attacker" },
        "actions": [{ "action_id": SLACK_ACTION_APPROVE, "value": apr.id }]
    }))
    .unwrap();
    let now = 1_765_000_000;
    let valid_sig = compute_slack_signature("real-secret", &now.to_string(), &body).unwrap();
    let err = handle_slack_interaction_callback(
        &queue,
        "real-secret",
        &now.to_string(),
        &format!("{valid_sig}00"),
        &body,
        now,
    )
    .await
    .unwrap_err();
    assert!(matches!(err, SlackError::InvalidSignature));
}
