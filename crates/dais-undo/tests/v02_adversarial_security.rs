//! End-to-end v0.2 Adversarial Security Test Suite (`V2-012`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use dais_approvals::binding::{
    bind_approval, compute_digest, validate_approval_binding, BindingError, ExecutionContext,
};
use dais_cbom::{CbomAsset, CbomDocument, CryptoPurpose, QuantumStatus as CbomQuantumStatus};
use dais_classify::hardening::{inspect_hardened_sql, HardeningAction};
use dais_crypto::kem::KemAlgorithm;
use dais_crypto::signatures::{SignatureAlgorithm, SigningKeyPair};
use dais_crypto::CryptoSuiteId;
use dais_keys::{KeyError, KeyStatus, KeyStore};
use dais_migrate::{
    apply_pqc_config, approve_plan, build_migration_plan, rollback_plan, verify_pqc_config,
    MigrateError, MigrationStatus,
};
use dais_proxy::tls::{
    evaluate_negotiated_tls, is_hybrid_pqc_group_name, PqcTlsMode, TlsNegotiationReport,
};
use dais_receipts::hybrid::{
    create_v01_checkpoint, sign_hybrid_receipt, verify_hybrid_receipt, verify_v01_checkpoint,
    HybridReceipt, HybridSigningKeys,
};
use dais_receipts::GENESIS_PREV;
use dais_risk::{assess_hndl, DataSensitivity, HndlInput, MigrationPriority, NetworkExposure};
use dais_scan::pqc::{scan_pqc_text, PqcFinding, QuantumStatus as ScanQuantumStatus};
use dais_vault::journal::{JournalEntry, JournalPhase, KekUsageTracker, OperationJournal};
use dais_vault::VaultError;

static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(label: &str) -> PathBuf {
    let seq = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("dais-v02-adv-{label}-{pid}-{seq}"));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn t01_tls_downgrade_rejection_in_strict_mode() {
    assert!(is_hybrid_pqc_group_name("X25519MLKEM768"));
    assert!(!is_hybrid_pqc_group_name("X25519"));

    let classical_x25519 = TlsNegotiationReport {
        protocol_version: "TLSv1_3".to_string(),
        cipher_suite: "TLS13_AES_256_GCM_SHA384".to_string(),
        key_exchange_group: "X25519".to_string(),
        is_hybrid_pqc: false,
        classical_fallback: true,
    };
    assert!(
        evaluate_negotiated_tls(&classical_x25519, PqcTlsMode::Strict).is_err(),
        "Strict mode must reject classical X25519 key exchange"
    );
    assert!(
        evaluate_negotiated_tls(&classical_x25519, PqcTlsMode::Compatible).is_ok(),
        "Compatible mode allows fallback with warning"
    );

    let tls12_downgrade = TlsNegotiationReport {
        protocol_version: "TLSv1_2".to_string(),
        cipher_suite: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
        key_exchange_group: "X25519MLKEM768".to_string(),
        is_hybrid_pqc: true,
        classical_fallback: false,
    };
    assert!(
        evaluate_negotiated_tls(&tls12_downgrade, PqcTlsMode::Strict).is_err(),
        "Strict mode must reject TLSv1_2 even if group claims hybrid"
    );

    let valid_hybrid = TlsNegotiationReport {
        protocol_version: "TLSv1_3".to_string(),
        cipher_suite: "TLS13_AES_256_GCM_SHA384".to_string(),
        key_exchange_group: "X25519MLKEM768".to_string(),
        is_hybrid_pqc: true,
        classical_fallback: false,
    };
    assert!(
        evaluate_negotiated_tls(&valid_hybrid, PqcTlsMode::Strict).is_ok(),
        "Strict mode must accept TLSv1_3 + X25519MLKEM768"
    );
}

#[test]
fn t02_hybrid_receipt_tampering_substitution_and_v01_checkpoint() {
    let ed = SigningKeyPair::generate(SignatureAlgorithm::Ed25519);
    let pq = SigningKeyPair::generate(SignatureAlgorithm::MlDsa65);

    let mut receipt = HybridReceipt {
        schema_version: 2,
        receipt_id: "rcpt-adv-001".to_string(),
        sequence_number: 1,
        timestamp: "2026-12-09T00:00:00Z".to_string(),
        agent_id: "adv-agent".to_string(),
        database_id: "prod-pg".to_string(),
        operation_digest: "sha256:deadbeef".to_string(),
        policy_digest: "sha256:cafebabe".to_string(),
        decision: "approved".to_string(),
        execution_status: "committed".to_string(),
        approval_reference: Some("apr-adv-1".to_string()),
        before_image_digest: Some("sha256:img01".to_string()),
        previous_receipt_hash: GENESIS_PREV.to_string(),
        crypto_suite: CryptoSuiteId::DaisHybrid01.as_str().to_string(),
        signatures: Vec::new(),
    };

    let keys = HybridSigningKeys {
        ed25519_key_id: "ed-adv-1",
        ed25519_sk_seed: ed.signing_key_bytes(),
        mldsa_key_id: "pq-adv-1",
        mldsa_sk_seed: pq.signing_key_bytes(),
    };
    sign_hybrid_receipt(&mut receipt, keys).expect("sign hybrid receipt");

    let resolver = |kid: &str, alg: SignatureAlgorithm| match (kid, alg) {
        ("ed-adv-1", SignatureAlgorithm::Ed25519) => Some(ed.verifying_key.clone()),
        ("pq-adv-1", SignatureAlgorithm::MlDsa65) => Some(pq.verifying_key.clone()),
        _ => None,
    };

    assert!(verify_hybrid_receipt(&receipt, resolver).is_ok());

    // 1. Payload tampering must fail.
    let mut tampered = receipt.clone();
    tampered.decision = "blocked".to_string();
    assert!(verify_hybrid_receipt(&tampered, resolver).is_err());

    // 2. Missing ML-DSA-65 signature must fail.
    let mut missing_pq = receipt.clone();
    missing_pq.signatures.retain(|s| s.algorithm != "ML-DSA-65");
    assert!(verify_hybrid_receipt(&missing_pq, resolver).is_err());

    // 3. Duplicate algorithm (two Ed25519 signatures) must fail.
    let mut dup_alg = receipt.clone();
    let ed_sig = dup_alg.signatures[0].clone();
    dup_alg.signatures.push(ed_sig);
    assert!(verify_hybrid_receipt(&dup_alg, resolver).is_err());

    // 4. Algorithm substitution (unknown algorithm or downgraded crypto_suite) must fail.
    let mut subst_alg = receipt.clone();
    subst_alg.signatures[1].algorithm = "RSA-PSS".to_string();
    assert!(verify_hybrid_receipt(&subst_alg, resolver).is_err());

    let mut subst_suite = receipt.clone();
    subst_suite.crypto_suite = CryptoSuiteId::DaisClassical01.as_str().to_string();
    assert!(verify_hybrid_receipt(&subst_suite, resolver).is_err());

    // 5. Historical v0.1 checkpoint verification + tamper rejection.
    let cp = create_v01_checkpoint(
        "cp-adv-01",
        "sha256:v01_chain_head_abc",
        128,
        "2026-12-09T00:05:00Z",
        keys,
    )
    .expect("create v0.1 checkpoint");
    assert!(verify_v01_checkpoint(&cp, resolver).is_ok());

    let mut tampered_cp = cp.clone();
    tampered_cp.v01_receipt_count = 129;
    assert!(verify_v01_checkpoint(&tampered_cp, resolver).is_err());
}

#[test]
fn t03_keystore_purpose_separation_rotation_and_revocation() {
    let mut ks = KeyStore::new();
    ks.generate_signing_key("sig-1", SignatureAlgorithm::MlDsa65, 100)
        .expect("generate signing key");
    ks.generate_encryption_key("enc-1", 100)
        .expect("generate encryption key");
    ks.generate_kem_key("kem-1", KemAlgorithm::MlKem768, 100)
        .expect("generate kem key");

    // Cross-purpose operations must be rejected.
    assert!(matches!(
        ks.encrypt("sig-1", b"aad", b"secret"),
        Err(KeyError::PurposeMismatch { .. })
    ));
    assert!(matches!(
        ks.sign("enc-1", b"msg"),
        Err(KeyError::PurposeMismatch { .. })
    ));
    assert!(matches!(
        ks.decapsulate("sig-1", b"ct"),
        Err(KeyError::PurposeMismatch { .. })
    ));

    // Sign and encrypt while active.
    let sig = ks.sign("sig-1", b"payload-1").expect("sign while active");
    assert!(ks.verify("sig-1", b"payload-1", &sig).is_ok());

    let (nonce, ct) = ks
        .encrypt("enc-1", b"aad-1", b"plaintext-1")
        .expect("encrypt while active");
    let pt = ks
        .decrypt("enc-1", &nonce, b"aad-1", &ct)
        .expect("decrypt while active");
    assert_eq!(pt.as_slice(), b"plaintext-1");

    // Rotate out: blocks new sign/encrypt, preserves verify/decrypt.
    ks.rotate_out("sig-1", 200).expect("rotate sig-1");
    assert!(matches!(
        ks.sign("sig-1", b"payload-2"),
        Err(KeyError::NotActive(_, KeyStatus::Rotated))
    ));
    assert!(ks.verify("sig-1", b"payload-1", &sig).is_ok());

    ks.rotate_out("enc-1", 200).expect("rotate enc-1");
    assert!(matches!(
        ks.encrypt("enc-1", b"aad-2", b"plaintext-2"),
        Err(KeyError::NotActive(_, KeyStatus::Rotated))
    ));
    assert!(ks.decrypt("enc-1", &nonce, b"aad-1", &ct).is_ok());

    // Revoke: blocks verification, decryption, and decapsulation as well.
    ks.revoke("sig-1", 300).expect("revoke sig-1");
    assert!(matches!(
        ks.verify("sig-1", b"payload-1", &sig),
        Err(KeyError::Revoked(_))
    ));

    ks.revoke("enc-1", 300).expect("revoke enc-1");
    assert!(matches!(
        ks.decrypt("enc-1", &nonce, b"aad-1", &ct),
        Err(KeyError::Revoked(_))
    ));

    ks.revoke("kem-1", 300).expect("revoke kem-1");
    assert!(matches!(
        ks.decapsulate("kem-1", b"dummy-ct"),
        Err(KeyError::Revoked(_))
    ));

    assert_eq!(ks.inventory().len(), 3);
    assert!(ks.audit_log().len() >= 7);
}

#[test]
fn t04_vault_journal_crash_recovery_and_kek_limit_fail_closed() {
    let dir = unique_temp_dir("journal");
    let journal_path = dir.join("ops.jsonl");

    {
        let mut journal = OperationJournal::open(&journal_path).expect("open journal");
        journal
            .record(JournalEntry {
                tx_ref: "tx-uncertain-1".to_string(),
                batch_id: "batch-1".to_string(),
                vault_key: "vault/batch-1.enc".to_string(),
                phase: JournalPhase::Prepared,
                updated_at_unix: 1_700_000_001,
            })
            .expect("record prepared");
        journal
            .record(JournalEntry {
                tx_ref: "tx-committed-2".to_string(),
                batch_id: "batch-2".to_string(),
                vault_key: "vault/batch-2.enc".to_string(),
                phase: JournalPhase::Prepared,
                updated_at_unix: 1_700_000_002,
            })
            .expect("record prepared 2");
        journal
            .record(JournalEntry {
                tx_ref: "tx-committed-2".to_string(),
                batch_id: "batch-2".to_string(),
                vault_key: "vault/batch-2.enc".to_string(),
                phase: JournalPhase::Committed,
                updated_at_unix: 1_700_000_003,
            })
            .expect("record committed 2");
    }

    // Reopen after simulated crash: only tx-uncertain-1 remains Prepared.
    let reopened = OperationJournal::open(&journal_path).expect("reopen journal");
    let pending = reopened.pending_uncertain();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].tx_ref, "tx-uncertain-1");
    assert_eq!(pending[0].phase, JournalPhase::Prepared);
    assert_eq!(
        reopened.get("tx-committed-2").map(|e| e.phase),
        Some(JournalPhase::Committed)
    );

    let _ = fs::remove_dir_all(&dir);

    // KekUsageTracker fails closed at the configured limit.
    let mut tracker = KekUsageTracker::new(2);
    assert_eq!(tracker.record_encryption("kek-prod-1").unwrap(), 1);
    assert_eq!(tracker.record_encryption("kek-prod-1").unwrap(), 2);
    assert!(matches!(
        tracker.record_encryption("kek-prod-1"),
        Err(VaultError::KeyManagement(_))
    ));
    // Independent KEK retains its own budget.
    assert_eq!(tracker.record_encryption("kek-prod-2").unwrap(), 1);
}

#[test]
fn t05_migrate_unapproved_apply_rejection_and_rollback_guard() {
    let dir = unique_temp_dir("migrate");
    let config_path = dir.join("dais-pqc.json");

    let findings = vec![PqcFinding {
        path: PathBuf::from("src/auth.rs"),
        line: 12,
        algorithm: "ed25519-dalek".to_string(),
        quantum_status: ScanQuantumStatus::QuantumVulnerable,
        recommended_replacement: "Ed25519 + ML-DSA-65".to_string(),
        evidence_snippet: "ed25519_dalek::SigningKey".to_string(),
        ecosystem: dais_scan::pqc::SourceEcosystem::Rust,
    }];

    let mut plan = build_migration_plan(&findings);
    assert_eq!(plan.status, MigrationStatus::Planned);

    // Unapproved apply must be rejected without writing the file.
    assert!(matches!(
        apply_pqc_config(&mut plan, &config_path),
        Err(MigrateError::NotApproved {
            status: MigrationStatus::Planned
        })
    ));
    assert!(!config_path.exists());

    // Whitespace-only approver must not satisfy approval.
    approve_plan(&mut plan, "   ");
    assert_eq!(plan.status, MigrationStatus::Planned);
    assert!(matches!(
        apply_pqc_config(&mut plan, &config_path),
        Err(MigrateError::NotApproved { .. })
    ));

    // Explicit human approval allows apply and verification.
    approve_plan(&mut plan, "sec-lead");
    assert_eq!(plan.status, MigrationStatus::Approved);
    apply_pqc_config(&mut plan, &config_path).expect("apply approved plan");
    assert_eq!(plan.status, MigrationStatus::Applied);
    assert!(verify_pqc_config(&plan, &config_path).expect("verify applied config"));

    // Silent downgrade on rollback must be blocked unless explicitly allowed.
    assert!(matches!(
        rollback_plan(&mut plan, false),
        Err(MigrateError::UnsafeDowngradeBlocked)
    ));
    rollback_plan(&mut plan, true).expect("explicitly allowed rollback");
    assert_eq!(plan.status, MigrationStatus::Planned);
    assert!(plan.approver.is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn t06_approval_binding_expiry_param_policy_and_schema_drift() {
    let ctx = ExecutionContext {
        operation_digest: compute_digest(b"DELETE FROM orders WHERE created_at < $1"),
        params_digest: compute_digest(b"[\"2025-01-01\"]"),
        policy_digest: compute_digest(b"permit(principal, action, resource);"),
        schema_fingerprint: compute_digest(b"orders(id:uuid,created_at:timestamptz)"),
        agent_id: "claude-code".to_string(),
        database_id: "prod-pg".to_string(),
    };
    let binding = bind_approval("apr-bind-1", &ctx, 1_700_000_100);

    assert!(validate_approval_binding(&binding, &ctx, 1_700_000_100).is_ok());

    // Expiry check.
    assert!(matches!(
        validate_approval_binding(&binding, &ctx, 1_700_000_101),
        Err(BindingError::Expired { .. })
    ));

    // Param mismatch check.
    let mut bad_params = ctx.clone();
    bad_params.params_digest = compute_digest(b"[\"2026-01-01\"]");
    assert!(matches!(
        validate_approval_binding(&binding, &bad_params, 1_700_000_050),
        Err(BindingError::ParamsMismatch { .. })
    ));

    // Policy drift check.
    let mut bad_policy = ctx.clone();
    bad_policy.policy_digest = compute_digest(b"forbid(principal, action, resource);");
    assert!(matches!(
        validate_approval_binding(&binding, &bad_policy, 1_700_000_050),
        Err(BindingError::PolicyDrift { .. })
    ));

    // Schema drift check.
    let mut bad_schema = ctx.clone();
    bad_schema.schema_fingerprint =
        compute_digest(b"orders(id:uuid,created_at:timestamptz,status:text)");
    assert!(matches!(
        validate_approval_binding(&binding, &bad_schema, 1_700_000_050),
        Err(BindingError::SchemaDrift { .. })
    ));

    // Operation, agent, and database mismatches.
    let mut bad_op = ctx.clone();
    bad_op.operation_digest = compute_digest(b"TRUNCATE orders");
    assert!(matches!(
        validate_approval_binding(&binding, &bad_op, 1_700_000_050),
        Err(BindingError::OperationMismatch { .. })
    ));

    let mut bad_agent = ctx.clone();
    bad_agent.agent_id = "rogue-agent".to_string();
    assert!(matches!(
        validate_approval_binding(&binding, &bad_agent, 1_700_000_050),
        Err(BindingError::AgentMismatch { .. })
    ));

    let mut bad_db = ctx.clone();
    bad_db.database_id = "other-db".to_string();
    assert!(matches!(
        validate_approval_binding(&binding, &bad_db, 1_700_000_050),
        Err(BindingError::DatabaseMismatch { .. })
    ));
}

#[test]
fn t07_classify_hardening_blocks_bypass_attempts() {
    let cases = [
        (
            "COPY users FROM PROGRAM 'cat /etc/shadow'",
            "copy_program_blocked",
        ),
        ("CREATE FOREIGN DATA WRAPPER evil_fdw", "fdw_ddl_blocked"),
        (
            "ALTER ROLE app_user WITH SUPERUSER",
            "privilege_escalation_blocked",
        ),
        (
            "START_REPLICATION SLOT slot_1 LOGICAL 0/0",
            "replication_protocol_blocked",
        ),
    ];

    for (sql, expected_rule) in cases {
        let finding = inspect_hardened_sql(sql, true)
            .unwrap_or_else(|| panic!("expected hardening block for: {sql}"));
        assert_eq!(finding.action, HardeningAction::Block);
        assert_eq!(finding.rule, expected_rule);
    }

    assert!(inspect_hardened_sql("SELECT id, email FROM users WHERE id = 42", true).is_none());
}

#[test]
fn t08_pqc_scan_cbom_cyclonedx_export_and_critical_hndl_risk() {
    let sample_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n";
    let mut findings = Vec::new();
    scan_pqc_text(
        PathBuf::from("certs/server.pem").as_path(),
        sample_pem,
        &mut findings,
    );
    assert!(
        findings
            .iter()
            .any(|f| f.quantum_status == ScanQuantumStatus::QuantumVulnerable),
        "expected RSA private key to be flagged as QuantumVulnerable"
    );

    let mut cbom = CbomDocument::new("dais-prod", "2026-12-09T00:00:00Z");
    for (idx, finding) in findings.iter().enumerate() {
        let qstatus = match finding.quantum_status {
            ScanQuantumStatus::QuantumVulnerable => CbomQuantumStatus::Vulnerable,
            ScanQuantumStatus::QuantumWeakened => CbomQuantumStatus::Weakened,
            ScanQuantumStatus::NeedsReview => CbomQuantumStatus::Unknown,
            ScanQuantumStatus::QuantumSafe => CbomQuantumStatus::QuantumSafe,
        };
        cbom.add_asset(CbomAsset {
            id: format!("asset-{idx}"),
            name: finding.algorithm.clone(),
            algorithm: finding.algorithm.clone(),
            key_size_bits: Some(2048),
            purpose: CryptoPurpose::Signature,
            quantum_status: qstatus,
            source_location: Some(finding.path.display().to_string()),
            recommended_replacement: Some(finding.recommended_replacement.clone()),
        });
    }

    let json_str = cbom.export_cyclonedx_json().expect("export CycloneDX CBOM");
    let parsed: serde_json::Value = serde_json::from_str(&json_str).expect("parse CycloneDX JSON");
    assert_eq!(parsed["bomFormat"], "CycloneDX");
    assert_eq!(parsed["specVersion"], "1.6");
    assert!(!parsed["components"].as_array().unwrap().is_empty());

    let critical = assess_hndl(&HndlInput {
        quantum_status: CbomQuantumStatus::Vulnerable,
        data_sensitivity: DataSensitivity::Restricted,
        confidentiality_years: 15,
        network_exposure: NetworkExposure::ExternalFacing,
        auth_lifetime_years: 5,
    });
    assert!(
        critical.score >= 80,
        "expected score >= 80, got {}",
        critical.score
    );
    assert_eq!(critical.priority, MigrationPriority::Critical);

    let safe = assess_hndl(&HndlInput {
        quantum_status: CbomQuantumStatus::QuantumSafe,
        data_sensitivity: DataSensitivity::Restricted,
        confidentiality_years: 15,
        network_exposure: NetworkExposure::ExternalFacing,
        auth_lifetime_years: 5,
    });
    assert_eq!(safe.priority, MigrationPriority::Low);
}
