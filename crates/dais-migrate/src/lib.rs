//! Post-quantum cryptography (PQC) migration planner, applier, and verifier (`V2-010`).
//!
//! Translates [`dais_scan::pqc::PqcFinding`] records into a deterministic [`MigrationPlan`],
//! supports non-mutating dry-run previews, requires explicit human approval before writing
//! a versioned DAIS v2 PQC TLS/receipt configuration, verifies applied configurations, and
//! blocks silent downgrades to quantum-vulnerable classical cryptography on rollback.

pub mod agility;

pub use agility::{
    verify_artifact_provenance, AdvisoryPolicy, AdvisorySeverity, AgilityError, ArtifactProvenance,
    DeprecationRule, DeprecationSeverity, ExpectedProvenance, MigrationPlanVerifier,
    PlanVerificationReport, ProvenanceVerificationReport, SignatureCoverage, SuitePolicyVersion,
    VerificationMode, VulnerabilityAdvisory,
};

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use dais_scan::pqc::{PqcFinding, QuantumStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Current version of the DAIS v2 PQC configuration schema.
pub const PQC_CONFIG_VERSION: u32 = 2;

/// Default hybrid TLS 1.3 key exchange group.
pub const DEFAULT_TLS_KEY_EXCHANGE: &str = "X25519MLKEM768";

/// Default hybrid receipt signature scheme.
pub const DEFAULT_RECEIPT_SIGNATURE_SCHEME: &str = "Ed25519+ML-DSA-65";

/// Default vault key encapsulation mechanism.
pub const DEFAULT_VAULT_KEM: &str = "ML-KEM-768";

/// Errors returned by PQC migration planning, application, verification, and rollback.
#[derive(Debug, Error)]
pub enum MigrateError {
    /// Applying a migration plan requires [`MigrationStatus::Approved`].
    #[error("migration plan is in status '{status}', expected 'approved'; run approve_plan first")]
    NotApproved {
        /// Current status of the plan.
        status: MigrationStatus,
    },

    /// Rollback would silently downgrade to quantum-vulnerable classical cryptography.
    #[error(
        "unsafe downgrade blocked: rollback to classical cryptography requires allow_unsafe_downgrade = true"
    )]
    UnsafeDowngradeBlocked,

    /// Configuration file failed structural or policy validation.
    #[error("invalid DAIS v2 PQC config: {0}")]
    InvalidConfig(String),

    /// Filesystem read or write failed.
    #[error("migration I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// JSON serialization or deserialization failed.
    #[error("migration JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Lifecycle state of a [`MigrationPlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationStatus {
    /// Plan has been generated from scan findings, awaiting human approval.
    Planned,
    /// Plan has been explicitly approved by a named human approver.
    Approved,
    /// Versioned DAIS v2 PQC configuration has been written to disk.
    Applied,
    /// Applied configuration on disk has been verified against the plan.
    Verified,
}

impl MigrationStatus {
    /// Returns the stable lowercase label for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Approved => "approved",
            Self::Applied => "applied",
            Self::Verified => "verified",
        }
    }
}

impl fmt::Display for MigrationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single actionable cryptographic migration step derived from a [`PqcFinding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationStep {
    /// Deterministic step identifier (e.g. `step-0001`).
    pub id: String,
    /// Source file path containing the finding.
    pub source_path: PathBuf,
    /// 1-based line number in `source_path`.
    pub line: usize,
    /// Detected classical or weak algorithm.
    pub current_algorithm: String,
    /// Quantum readiness status reported by `dais-scan`.
    pub quantum_status: QuantumStatus,
    /// Target NIST PQC or hybrid replacement.
    pub target_algorithm: String,
    /// Human-readable description of the migration action.
    pub action: String,
    /// Whether key or certificate rotation is required.
    pub requires_key_rotation: bool,
    /// Whether this step has been applied.
    pub completed: bool,
}

/// Versioned DAIS v2 PQC TLS configuration block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcTlsConfig {
    /// Minimum TLS protocol version.
    pub min_version: String,
    /// Hybrid key exchange group (e.g. `X25519MLKEM768`).
    pub key_exchange: String,
    /// Allowed signature algorithms.
    pub signature_algorithms: Vec<String>,
    /// Whether classical-only fallback is permitted (must be `false` for PQC enforcement).
    pub allow_classical_fallback: bool,
}

/// Versioned DAIS v2 PQC receipt signing configuration block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcReceiptConfig {
    /// Receipt signature scheme (e.g. `Ed25519+ML-DSA-65`).
    pub signature_scheme: String,
    /// Digest algorithm used for receipt chaining.
    pub hash_algorithm: String,
    /// Whether hybrid post-quantum signatures are enforced.
    pub hybrid_enforced: bool,
}

/// Versioned DAIS v2 PQC vault encryption configuration block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcVaultConfig {
    /// Key encapsulation mechanism for vault wrapping.
    pub kem: String,
    /// Authenticated encryption algorithm.
    pub aead: String,
}

/// Versioned DAIS v2 PQC configuration written by [`apply_pqc_config`].
///
/// Contains only policy and algorithm metadata — never raw keys, secrets, or credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaisPqcConfig {
    /// Schema version (must be `2`).
    pub version: u32,
    /// Deterministic plan identifier that produced this configuration.
    pub plan_id: String,
    /// Name of the human approver who authorized the migration.
    pub approved_by: String,
    /// TLS 1.3 hybrid PQC settings.
    pub tls: PqcTlsConfig,
    /// Signed receipt PQC settings.
    pub receipts: PqcReceiptConfig,
    /// Encrypted vault PQC settings.
    pub vault: PqcVaultConfig,
    /// Number of migration steps covered by this plan.
    pub steps_count: usize,
}

/// Full PQC migration plan and lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationPlan {
    /// Schema version (`2`).
    pub version: u32,
    /// Deterministic SHA-256-derived identifier for the plan's steps.
    pub plan_id: String,
    /// Current lifecycle status.
    pub status: MigrationStatus,
    /// Human approver recorded by [`approve_plan`].
    pub approver: Option<String>,
    /// Ordered migration steps.
    pub steps: Vec<MigrationStep>,
    /// Target TLS configuration.
    pub tls: PqcTlsConfig,
    /// Target receipt configuration.
    pub receipts: PqcReceiptConfig,
    /// Target vault configuration.
    pub vault: PqcVaultConfig,
    /// Path where [`apply_pqc_config`] last wrote the configuration.
    pub applied_config_path: Option<PathBuf>,
    /// SHA-256 hex digest of the configuration file written by [`apply_pqc_config`].
    pub applied_config_sha256: Option<String>,
}

/// Builds a deterministic [`MigrationPlan`] from PQC scan findings.
///
/// Findings already classified as [`QuantumStatus::QuantumSafe`] are excluded from
/// migration steps. Raw secrets and unredacted snippets are never stored in the plan.
#[must_use]
pub fn build_migration_plan(findings: &[PqcFinding]) -> MigrationPlan {
    let mut actionable: Vec<&PqcFinding> = findings
        .iter()
        .filter(|f| f.quantum_status != QuantumStatus::QuantumSafe)
        .collect();

    actionable.sort_by(|a, b| {
        status_rank(a.quantum_status)
            .cmp(&status_rank(b.quantum_status))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.algorithm.cmp(&b.algorithm))
    });

    let steps: Vec<MigrationStep> = actionable
        .into_iter()
        .enumerate()
        .map(|(idx, finding)| {
            let target = normalize_target_algorithm(finding);
            let requires_key_rotation = matches!(
                finding.quantum_status,
                QuantumStatus::QuantumVulnerable | QuantumStatus::NeedsReview
            ) || finding.algorithm.to_ascii_lowercase().contains("key")
                || finding
                    .algorithm
                    .to_ascii_lowercase()
                    .contains("certificate");
            let action = format!(
                "Migrate {} at {}:{} to {}",
                finding.algorithm,
                finding.path.display(),
                finding.line,
                target
            );
            MigrationStep {
                id: format!("step-{:04}", idx + 1),
                source_path: finding.path.clone(),
                line: finding.line,
                current_algorithm: finding.algorithm.clone(),
                quantum_status: finding.quantum_status,
                target_algorithm: target,
                action,
                requires_key_rotation,
                completed: false,
            }
        })
        .collect();

    let plan_id = compute_plan_id(&steps);

    MigrationPlan {
        version: PQC_CONFIG_VERSION,
        plan_id,
        status: MigrationStatus::Planned,
        approver: None,
        steps,
        tls: default_tls_config(),
        receipts: default_receipt_config(),
        vault: default_vault_config(),
        applied_config_path: None,
        applied_config_sha256: None,
    }
}

/// Renders a human-readable dry-run preview of a [`MigrationPlan`] without mutating any files.
#[must_use]
pub fn dry_run_plan(plan: &MigrationPlan) -> String {
    let mut lines = Vec::with_capacity(plan.steps.len() * 2 + 12);
    lines.push(format!(
        "DAIS v{} PQC Migration Dry-Run (plan_id={}, status={})",
        plan.version, plan.plan_id, plan.status
    ));
    if let Some(approver) = &plan.approver {
        lines.push(format!("Approver: {approver}"));
    } else {
        lines.push("Approver: <unapproved>".to_string());
    }
    lines.push(format!("Steps ({}):", plan.steps.len()));

    if plan.steps.is_empty() {
        lines.push("  (no quantum-vulnerable or weakened primitives detected)".to_string());
    } else {
        for step in &plan.steps {
            let state = if step.completed { "done" } else { "pending" };
            let rotate = if step.requires_key_rotation {
                " [rotate-key]"
            } else {
                ""
            };
            lines.push(format!(
                "  - [{}|{}] {}:{} {} -> {}{}",
                step.id,
                state,
                step.source_path.display(),
                step.line,
                step.current_algorithm,
                step.target_algorithm,
                rotate
            ));
        }
    }

    lines.push("Target DAIS v2 PQC Configuration:".to_string());
    lines.push(format!(
        "  TLS: min_version={}, key_exchange={}, signatures=[{}], allow_classical_fallback={}",
        plan.tls.min_version,
        plan.tls.key_exchange,
        plan.tls.signature_algorithms.join(", "),
        plan.tls.allow_classical_fallback
    ));
    lines.push(format!(
        "  Receipts: scheme={}, hash={}, hybrid_enforced={}",
        plan.receipts.signature_scheme, plan.receipts.hash_algorithm, plan.receipts.hybrid_enforced
    ));
    lines.push(format!(
        "  Vault: kem={}, aead={}",
        plan.vault.kem, plan.vault.aead
    ));
    lines.push("Dry-run complete: no files were modified.".to_string());

    lines.join("\n")
}

/// Records explicit human approval on a [`MigrationPlan`].
///
/// Empty or whitespace-only approver names are ignored so an unattributed approval
/// cannot satisfy [`apply_pqc_config`].
pub fn approve_plan(plan: &mut MigrationPlan, approver: &str) {
    let trimmed = approver.trim();
    if trimmed.is_empty() {
        return;
    }
    plan.approver = Some(trimmed.to_string());
    if plan.status == MigrationStatus::Planned {
        plan.status = MigrationStatus::Approved;
    }
}

/// Writes a versioned DAIS v2 PQC TLS/receipt configuration to `out_path`.
///
/// Requires `plan.status == MigrationStatus::Approved` and a non-empty approver.
/// Never writes secrets, keys, or unredacted findings.
pub fn apply_pqc_config(plan: &mut MigrationPlan, out_path: &Path) -> Result<(), MigrateError> {
    if plan.status != MigrationStatus::Approved {
        return Err(MigrateError::NotApproved {
            status: plan.status,
        });
    }

    let approver = plan
        .approver
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(MigrateError::NotApproved {
            status: plan.status,
        })?
        .to_string();

    if plan.tls.allow_classical_fallback || !plan.receipts.hybrid_enforced {
        return Err(MigrateError::InvalidConfig(
            "cannot apply a configuration that allows classical fallback or disables hybrid receipts"
                .to_string(),
        ));
    }

    let config = DaisPqcConfig {
        version: PQC_CONFIG_VERSION,
        plan_id: plan.plan_id.clone(),
        approved_by: approver,
        tls: plan.tls.clone(),
        receipts: plan.receipts.clone(),
        vault: plan.vault.clone(),
        steps_count: plan.steps.len(),
    };

    let mut payload = serde_json::to_string_pretty(&config)?;
    payload.push('\n');

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out_path, payload.as_bytes())?;

    let digest = sha256_hex(payload.as_bytes());
    for step in &mut plan.steps {
        step.completed = true;
    }
    plan.applied_config_path = Some(out_path.to_path_buf());
    plan.applied_config_sha256 = Some(digest);
    plan.status = MigrationStatus::Applied;

    Ok(())
}

/// Verifies that `config_path` contains a valid DAIS v2 PQC configuration matching `plan`.
///
/// Returns `Ok(true)` if schema version, plan ID, PQC enforcement flags, and recorded
/// SHA-256 digest (when present) all match; returns `Ok(false)` if any policy or
/// integrity check fails.
pub fn verify_pqc_config(plan: &MigrationPlan, config_path: &Path) -> Result<bool, MigrateError> {
    let bytes = fs::read(config_path)?;
    let config: DaisPqcConfig = serde_json::from_slice(&bytes)?;

    if config.version != PQC_CONFIG_VERSION {
        return Ok(false);
    }
    if config.plan_id != plan.plan_id {
        return Ok(false);
    }
    if config.approved_by.trim().is_empty() {
        return Ok(false);
    }
    if config.tls.allow_classical_fallback {
        return Ok(false);
    }
    if !config.tls.key_exchange.contains("MLKEM") && !config.tls.key_exchange.contains("ML-KEM") {
        return Ok(false);
    }
    if !config.receipts.hybrid_enforced || !config.receipts.signature_scheme.contains("ML-DSA") {
        return Ok(false);
    }
    if !config.vault.kem.contains("ML-KEM") {
        return Ok(false);
    }
    if let Some(expected_sha256) = &plan.applied_config_sha256 {
        let actual_sha256 = sha256_hex(&bytes);
        if &actual_sha256 != expected_sha256 {
            return Ok(false);
        }
    }

    Ok(true)
}

/// Rolls back a [`MigrationPlan`] to classical-compatible defaults.
///
/// Refuses to silently downgrade to quantum-vulnerable classical cryptography unless
/// `allow_unsafe_downgrade` is explicitly `true`.
pub fn rollback_plan(
    plan: &mut MigrationPlan,
    allow_unsafe_downgrade: bool,
) -> Result<(), MigrateError> {
    if !allow_unsafe_downgrade {
        return Err(MigrateError::UnsafeDowngradeBlocked);
    }

    plan.status = MigrationStatus::Planned;
    plan.approver = None;
    plan.applied_config_path = None;
    plan.applied_config_sha256 = None;
    for step in &mut plan.steps {
        step.completed = false;
    }
    plan.tls.allow_classical_fallback = true;
    plan.receipts.hybrid_enforced = false;

    Ok(())
}

fn default_tls_config() -> PqcTlsConfig {
    PqcTlsConfig {
        min_version: "1.3".to_string(),
        key_exchange: DEFAULT_TLS_KEY_EXCHANGE.to_string(),
        signature_algorithms: vec!["ML-DSA-65".to_string(), "Ed25519".to_string()],
        allow_classical_fallback: false,
    }
}

fn default_receipt_config() -> PqcReceiptConfig {
    PqcReceiptConfig {
        signature_scheme: DEFAULT_RECEIPT_SIGNATURE_SCHEME.to_string(),
        hash_algorithm: "SHA-256".to_string(),
        hybrid_enforced: true,
    }
}

fn default_vault_config() -> PqcVaultConfig {
    PqcVaultConfig {
        kem: DEFAULT_VAULT_KEM.to_string(),
        aead: "AES-256-GCM".to_string(),
    }
}

const fn status_rank(status: QuantumStatus) -> u8 {
    match status {
        QuantumStatus::QuantumVulnerable => 0,
        QuantumStatus::QuantumWeakened => 1,
        QuantumStatus::NeedsReview => 2,
        QuantumStatus::QuantumSafe => 3,
    }
}

fn normalize_target_algorithm(finding: &PqcFinding) -> String {
    let trimmed = finding.recommended_replacement.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    let lower = finding.algorithm.to_ascii_lowercase();
    if lower.contains("tls") || lower.contains("ecdh") || lower.contains("x25519") {
        DEFAULT_TLS_KEY_EXCHANGE.to_string()
    } else if lower.contains("aes-128") || lower.contains("aes128") {
        "AES-256-GCM".to_string()
    } else {
        DEFAULT_RECEIPT_SIGNATURE_SCHEME.to_string()
    }
}

fn compute_plan_id(steps: &[MigrationStep]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"dais-migrate-v2:");
    for step in steps {
        hasher.update(step.id.as_bytes());
        hasher.update(b"|");
        hasher.update(step.source_path.to_string_lossy().as_bytes());
        hasher.update(b"|");
        hasher.update(step.line.to_string().as_bytes());
        hasher.update(b"|");
        hasher.update(step.current_algorithm.as_bytes());
        hasher.update(b"|");
        hasher.update(step.target_algorithm.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let hex = encode_hex(&digest);
    format!("pqc-{}", &hex[..16])
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex(&digest)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use dais_scan::pqc::SourceEcosystem;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("dais-migrate-test-{name}-{pid}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn sample_findings() -> Vec<PqcFinding> {
        vec![
            PqcFinding {
                path: PathBuf::from("crates/dais-receipts/src/lib.rs"),
                line: 42,
                algorithm: "Ed25519".to_string(),
                quantum_status: QuantumStatus::QuantumVulnerable,
                recommended_replacement: "Ed25519+ML-DSA-65 (FIPS 204)".to_string(),
                evidence_snippet: "use ed25519_dalek::SigningKey;".to_string(),
                ecosystem: SourceEcosystem::Rust,
            },
            PqcFinding {
                path: PathBuf::from("crates/dais-proxy/src/tls.rs"),
                line: 18,
                algorithm: "TLS_ECDHE".to_string(),
                quantum_status: QuantumStatus::QuantumVulnerable,
                recommended_replacement: "X25519MLKEM768 (FIPS 203)".to_string(),
                evidence_snippet: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
                ecosystem: SourceEcosystem::Rust,
            },
            PqcFinding {
                path: PathBuf::from("crates/dais-crypto/src/kem.rs"),
                line: 10,
                algorithm: "ML-KEM-768".to_string(),
                quantum_status: QuantumStatus::QuantumSafe,
                recommended_replacement: "Already quantum-safe".to_string(),
                evidence_snippet: "ml_kem::MlKem768".to_string(),
                ecosystem: SourceEcosystem::Rust,
            },
        ]
    }

    #[test]
    fn build_plan_filters_quantum_safe_and_orders_deterministically() {
        let findings = sample_findings();
        let plan_a = build_migration_plan(&findings);
        let mut reversed = findings;
        reversed.reverse();
        let plan_b = build_migration_plan(&reversed);

        assert_eq!(plan_a.status, MigrationStatus::Planned);
        assert_eq!(plan_a.steps.len(), 2);
        assert_eq!(plan_a.plan_id, plan_b.plan_id);
        assert_eq!(
            plan_a.steps[0].source_path,
            PathBuf::from("crates/dais-proxy/src/tls.rs")
        );
        assert_eq!(plan_a.steps[1].current_algorithm, "Ed25519");
    }

    #[test]
    fn dry_run_does_not_mutate_files_or_plan() {
        let dir = make_temp_dir("dry-run");
        let sentinel = dir.join("pqc-config.json");
        let plan = build_migration_plan(&sample_findings());
        let output = dry_run_plan(&plan);

        assert!(output.contains("DAIS v2 PQC Migration Dry-Run"));
        assert!(output.contains(&plan.plan_id));
        assert!(output.contains("X25519MLKEM768"));
        assert!(output.contains("Ed25519+ML-DSA-65"));
        assert!(output.contains("no files were modified"));
        assert!(!sentinel.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_requires_approval_and_non_empty_approver() {
        let dir = make_temp_dir("unapproved");
        let out_path = dir.join("pqc-config.json");
        let mut plan = build_migration_plan(&sample_findings());

        let err = apply_pqc_config(&mut plan, &out_path).expect_err("unapproved plan must fail");
        assert!(matches!(
            err,
            MigrateError::NotApproved {
                status: MigrationStatus::Planned
            }
        ));
        assert!(!out_path.exists());

        approve_plan(&mut plan, "   ");
        assert_eq!(plan.status, MigrationStatus::Planned);
        assert!(apply_pqc_config(&mut plan, &out_path).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn approve_apply_and_verify_round_trip() {
        let dir = make_temp_dir("roundtrip");
        let out_path = dir.join("nested").join("pqc-config.json");
        let mut plan = build_migration_plan(&sample_findings());

        approve_plan(&mut plan, "alice@example.com");
        assert_eq!(plan.status, MigrationStatus::Approved);
        assert_eq!(plan.approver.as_deref(), Some("alice@example.com"));

        apply_pqc_config(&mut plan, &out_path).expect("apply should succeed");
        assert_eq!(plan.status, MigrationStatus::Applied);
        assert!(plan.steps.iter().all(|s| s.completed));
        assert!(out_path.exists());

        let verified = verify_pqc_config(&plan, &out_path).expect("verify should succeed");
        assert!(verified);

        // Tampering with the config on disk must fail verification.
        let mut raw: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&out_path).expect("read config"))
                .expect("parse json");
        raw["tls"]["allow_classical_fallback"] = serde_json::Value::Bool(true);
        fs::write(
            &out_path,
            serde_json::to_string_pretty(&raw).expect("serialize tampered"),
        )
        .expect("write tampered");

        let tampered_verified =
            verify_pqc_config(&plan, &out_path).expect("verify returns Ok(false) on policy fail");
        assert!(!tampered_verified);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_blocks_silent_downgrade_unless_explicitly_allowed() {
        let dir = make_temp_dir("rollback");
        let out_path = dir.join("pqc-config.json");
        let mut plan = build_migration_plan(&sample_findings());
        approve_plan(&mut plan, "secops");
        apply_pqc_config(&mut plan, &out_path).expect("apply succeeds");

        let err = rollback_plan(&mut plan, false).expect_err("silent downgrade must be blocked");
        assert!(matches!(err, MigrateError::UnsafeDowngradeBlocked));
        assert_eq!(plan.status, MigrationStatus::Applied);

        rollback_plan(&mut plan, true).expect("explicit unsafe downgrade succeeds");
        assert_eq!(plan.status, MigrationStatus::Planned);
        assert!(plan.approver.is_none());
        assert!(plan.tls.allow_classical_fallback);
        assert!(!plan.receipts.hybrid_enforced);
        assert!(plan.steps.iter().all(|s| !s.completed));

        let _ = fs::remove_dir_all(&dir);
    }
}
