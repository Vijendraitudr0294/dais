//! Continuous crypto agility (`WP15`) and software supply-chain attestation (`WP16`).
//!
//! Provides versioned cryptographic suite policies, deprecation rules, stale-plan and
//! downgrade-regression detection, explicit legacy-policy historical verification, and
//! artifact provenance verification with classical vs. hybrid/PQC signature coverage.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{sha256_hex, MigrationPlan};

/// Errors returned by crypto-agility policy verification and supply-chain attestation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AgilityError {
    /// Migration plan version is older than the active suite policy without legacy mode.
    #[error(
        "stale migration plan: plan version {plan_version} is below active policy version {required_version}"
    )]
    StalePlan {
        /// Version recorded on the migration plan.
        plan_version: u32,
        /// Minimum version required by the active suite policy.
        required_version: u32,
    },

    /// Migration plan references or targets an algorithm blocked by deprecation rules.
    #[error("deprecated algorithm '{algorithm}' blocked by policy v{policy_version}: {reason}")]
    DeprecatedAlgorithm {
        /// Algorithm name that triggered the deprecation rule.
        algorithm: String,
        /// Active policy version enforcing the deprecation.
        policy_version: u32,
        /// Human-readable explanation from the deprecation rule.
        reason: String,
    },

    /// Plan weakens or reverts cryptographic protections compared to policy or baseline.
    #[error("downgrade regression detected: {0}")]
    DowngradeRegression(String),

    /// Historical verification was requested with a policy that forbids legacy verification.
    #[error("historical verification denied: policy v{policy_version} does not allow legacy verification")]
    LegacyVerificationDisallowed {
        /// Policy version that disallowed legacy verification.
        policy_version: u32,
    },

    /// Artifact bytes do not match the declared SHA-256 digest in [`ArtifactProvenance`].
    #[error("artifact SHA-256 mismatch: expected {expected}, computed {actual}")]
    ArtifactDigestMismatch {
        /// Digest recorded in provenance metadata.
        expected: String,
        /// Digest computed from the artifact bytes.
        actual: String,
    },

    /// Provenance commit SHA is malformed or does not match the expected commit.
    #[error("commit provenance mismatch: expected '{expected}', got '{actual}'")]
    CommitMismatch {
        /// Expected commit SHA.
        expected: String,
        /// Commit SHA recorded in provenance.
        actual: String,
    },

    /// Builder identity or source repository does not match expected build provenance.
    #[error("build provenance mismatch: {0}")]
    BuildProvenanceMismatch(String),

    /// SBOM SHA-256 digest is malformed or does not match the expected SBOM digest.
    #[error("SBOM digest mismatch: {0}")]
    SbomDigestMismatch(String),

    /// Signature metadata is missing or uses classical-only cryptography when PQC is required.
    #[error("insufficient signature coverage: {0}")]
    InsufficientSignatureCoverage(String),

    /// Artifact has one or more vulnerability advisories blocked by policy.
    #[error("blocked vulnerability advisory {advisory_id} (severity: {severity}) on {component}")]
    BlockedAdvisory {
        /// Advisory identifier (e.g. CVE or RUSTSEC ID).
        advisory_id: String,
        /// Severity classification of the advisory.
        severity: AdvisorySeverity,
        /// Affected component or crate name.
        component: String,
    },
}

/// Enforcement severity for a [`DeprecationRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeprecationSeverity {
    /// Emits a warning in verification reports without failing verification.
    Warning,
    /// Blocks plans or configurations that use or target the deprecated algorithm.
    Blocked,
}

/// Rule declaring when a cryptographic algorithm is deprecated and what replaces it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeprecationRule {
    /// Case-insensitive substring or algorithm identifier to match.
    pub algorithm_pattern: String,
    /// Policy version in which this deprecation took effect.
    pub deprecated_since_version: u32,
    /// Recommended PQC or hybrid replacement.
    pub replacement: String,
    /// Rationale for deprecating this algorithm.
    pub reason: String,
    /// Whether matching this rule produces a warning or hard failure.
    pub severity: DeprecationSeverity,
    /// Whether the classical algorithm remains permitted when paired inside a hybrid PQC scheme.
    pub allow_in_hybrid: bool,
}

impl DeprecationRule {
    /// Returns `true` if `algorithm` matches this deprecation rule.
    #[must_use]
    pub fn matches(&self, algorithm: &str) -> bool {
        let pattern = self.algorithm_pattern.trim().to_ascii_lowercase();
        if pattern.is_empty() {
            return false;
        }
        let candidate = algorithm.trim().to_ascii_lowercase();
        if !candidate.contains(&pattern) {
            return false;
        }
        if self.allow_in_hybrid && is_hybrid_or_pqc_algorithm(&candidate) {
            return false;
        }
        true
    }
}

/// Versioned cryptographic suite policy governing migration plan verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuitePolicyVersion {
    /// Monotonically increasing policy version number.
    pub version: u32,
    /// Human-readable policy profile name.
    pub name: String,
    /// Minimum symmetric-equivalent security level in bits (e.g. 128 or 192).
    pub min_security_bits: u16,
    /// Whether TLS key exchange must use a post-quantum or hybrid KEM.
    pub require_pqc_kex: bool,
    /// Whether receipt signatures must enforce hybrid or pure PQC schemes.
    pub require_hybrid_or_pqc_signatures: bool,
    /// Whether vault key wrapping must use a post-quantum KEM.
    pub require_pqc_kem: bool,
    /// Whether this policy may be used for explicit historical verification of legacy plans.
    pub allow_legacy_verification: bool,
    /// Ordered deprecation rules enforced by this policy.
    pub deprecation_rules: Vec<DeprecationRule>,
}

impl SuitePolicyVersion {
    /// Default DAIS v2 post-quantum enforcement policy.
    #[must_use]
    pub fn v2_default() -> Self {
        Self {
            version: 2,
            name: "dais-v2-pqc-enforced".to_string(),
            min_security_bits: 128,
            require_pqc_kex: true,
            require_hybrid_or_pqc_signatures: true,
            require_pqc_kem: true,
            allow_legacy_verification: false,
            deprecation_rules: vec![
                DeprecationRule {
                    algorithm_pattern: "sha-1".to_string(),
                    deprecated_since_version: 1,
                    replacement: "SHA-256".to_string(),
                    reason: "SHA-1 is collision-broken".to_string(),
                    severity: DeprecationSeverity::Blocked,
                    allow_in_hybrid: false,
                },
                DeprecationRule {
                    algorithm_pattern: "rsa".to_string(),
                    deprecated_since_version: 2,
                    replacement: "Ed25519+ML-DSA-65".to_string(),
                    reason: "RSA is quantum-vulnerable via Shor's algorithm".to_string(),
                    severity: DeprecationSeverity::Blocked,
                    allow_in_hybrid: false,
                },
                DeprecationRule {
                    algorithm_pattern: "ed25519".to_string(),
                    deprecated_since_version: 2,
                    replacement: "Ed25519+ML-DSA-65".to_string(),
                    reason: "Standalone Ed25519 is quantum-vulnerable without ML-DSA pairing"
                        .to_string(),
                    severity: DeprecationSeverity::Blocked,
                    allow_in_hybrid: true,
                },
                DeprecationRule {
                    algorithm_pattern: "ecdhe".to_string(),
                    deprecated_since_version: 2,
                    replacement: "X25519MLKEM768".to_string(),
                    reason: "Classical ECDHE is vulnerable to harvest-now-decrypt-later"
                        .to_string(),
                    severity: DeprecationSeverity::Blocked,
                    allow_in_hybrid: true,
                },
            ],
        }
    }

    /// Explicit legacy v1 policy for verifying historical pre-PQC migration plans.
    #[must_use]
    pub fn v1_legacy() -> Self {
        Self {
            version: 1,
            name: "dais-v1-classical-legacy".to_string(),
            min_security_bits: 128,
            require_pqc_kex: false,
            require_hybrid_or_pqc_signatures: false,
            require_pqc_kem: false,
            allow_legacy_verification: true,
            deprecation_rules: vec![DeprecationRule {
                algorithm_pattern: "sha-1".to_string(),
                deprecated_since_version: 1,
                replacement: "SHA-256".to_string(),
                reason: "SHA-1 is collision-broken even under legacy policy".to_string(),
                severity: DeprecationSeverity::Blocked,
                allow_in_hybrid: false,
            }],
        }
    }

    /// Returns the first [`DeprecationRule`] matching `algorithm` active at this policy version.
    #[must_use]
    pub fn matching_deprecation(&self, algorithm: &str) -> Option<&DeprecationRule> {
        self.deprecation_rules
            .iter()
            .find(|rule| rule.deprecated_since_version <= self.version && rule.matches(algorithm))
    }
}

/// Mode under which a [`MigrationPlan`] was verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMode {
    /// Strict verification against the active [`SuitePolicyVersion`].
    Strict,
    /// Historical verification under an explicit legacy [`SuitePolicyVersion`].
    HistoricalLegacy,
}

/// Outcome of verifying a [`MigrationPlan`] with [`MigrationPlanVerifier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanVerificationReport {
    /// Plan identifier that was verified.
    pub plan_id: String,
    /// Policy version applied during verification.
    pub policy_version: u32,
    /// Verification mode used.
    pub mode: VerificationMode,
    /// Non-fatal deprecation warnings collected during verification.
    pub warnings: Vec<String>,
}

/// Verifies [`MigrationPlan`] instances against a [`SuitePolicyVersion`] for staleness,
/// downgrade regressions, and optional historical verification under an explicit legacy policy.
#[derive(Debug, Clone)]
pub struct MigrationPlanVerifier {
    active_policy: SuitePolicyVersion,
}

impl MigrationPlanVerifier {
    /// Creates a new verifier enforcing `active_policy`.
    #[must_use]
    pub fn new(active_policy: SuitePolicyVersion) -> Self {
        Self { active_policy }
    }

    /// Returns a reference to the active [`SuitePolicyVersion`].
    #[must_use]
    pub const fn active_policy(&self) -> &SuitePolicyVersion {
        &self.active_policy
    }

    /// Verifies `plan` against the active policy, optionally checking for downgrade regressions
    /// relative to `previous_plan`.
    pub fn verify_plan(
        &self,
        plan: &MigrationPlan,
        previous_plan: Option<&MigrationPlan>,
    ) -> Result<PlanVerificationReport, AgilityError> {
        if plan.version < self.active_policy.version {
            return Err(AgilityError::StalePlan {
                plan_version: plan.version,
                required_version: self.active_policy.version,
            });
        }

        if let Some(prev) = previous_plan {
            check_downgrade_regression(plan, prev)?;
        }

        let warnings = verify_against_policy(plan, &self.active_policy)?;

        Ok(PlanVerificationReport {
            plan_id: plan.plan_id.clone(),
            policy_version: self.active_policy.version,
            mode: VerificationMode::Strict,
            warnings,
        })
    }

    /// Verifies a historical `plan` under an explicit `legacy_policy`.
    ///
    /// Fails with [`AgilityError::LegacyVerificationDisallowed`] unless
    /// `legacy_policy.allow_legacy_verification` is `true`.
    pub fn verify_historical_plan(
        &self,
        plan: &MigrationPlan,
        legacy_policy: &SuitePolicyVersion,
    ) -> Result<PlanVerificationReport, AgilityError> {
        if !legacy_policy.allow_legacy_verification {
            return Err(AgilityError::LegacyVerificationDisallowed {
                policy_version: legacy_policy.version,
            });
        }

        if plan.version < legacy_policy.version {
            return Err(AgilityError::StalePlan {
                plan_version: plan.version,
                required_version: legacy_policy.version,
            });
        }

        let warnings = verify_against_policy(plan, legacy_policy)?;

        Ok(PlanVerificationReport {
            plan_id: plan.plan_id.clone(),
            policy_version: legacy_policy.version,
            mode: VerificationMode::HistoricalLegacy,
            warnings,
        })
    }
}

fn verify_against_policy(
    plan: &MigrationPlan,
    policy: &SuitePolicyVersion,
) -> Result<Vec<String>, AgilityError> {
    let mut warnings = Vec::new();

    if policy.require_pqc_kex {
        if plan.tls.allow_classical_fallback {
            return Err(AgilityError::DowngradeRegression(
                "TLS allow_classical_fallback must be false under active PQC policy".to_string(),
            ));
        }
        if !is_pqc_kex(&plan.tls.key_exchange) {
            return Err(AgilityError::DowngradeRegression(format!(
                "TLS key_exchange '{}' is not a post-quantum or hybrid KEM",
                plan.tls.key_exchange
            )));
        }
    }

    if policy.require_hybrid_or_pqc_signatures {
        if !plan.receipts.hybrid_enforced {
            return Err(AgilityError::DowngradeRegression(
                "receipts.hybrid_enforced must be true under active PQC policy".to_string(),
            ));
        }
        if !is_hybrid_or_pqc_algorithm(&plan.receipts.signature_scheme) {
            return Err(AgilityError::DowngradeRegression(format!(
                "receipts.signature_scheme '{}' is not hybrid or post-quantum",
                plan.receipts.signature_scheme
            )));
        }
    }

    if policy.require_pqc_kem && !is_pqc_kex(&plan.vault.kem) {
        return Err(AgilityError::DowngradeRegression(format!(
            "vault.kem '{}' is not a post-quantum KEM",
            plan.vault.kem
        )));
    }

    // Check configured algorithms and step targets against deprecation rules.
    check_algorithm_deprecation(&plan.tls.key_exchange, policy, &mut warnings)?;
    check_tls_signature_algorithms(&plan.tls.signature_algorithms, policy, &mut warnings)?;
    check_algorithm_deprecation(&plan.receipts.signature_scheme, policy, &mut warnings)?;
    check_algorithm_deprecation(&plan.receipts.hash_algorithm, policy, &mut warnings)?;
    check_algorithm_deprecation(&plan.vault.kem, policy, &mut warnings)?;
    check_algorithm_deprecation(&plan.vault.aead, policy, &mut warnings)?;

    for step in &plan.steps {
        check_algorithm_deprecation(&step.target_algorithm, policy, &mut warnings)?;
    }

    Ok(warnings)
}

fn check_tls_signature_algorithms(
    algorithms: &[String],
    policy: &SuitePolicyVersion,
    warnings: &mut Vec<String>,
) -> Result<(), AgilityError> {
    let suite_has_pqc = algorithms.iter().any(|alg| is_hybrid_or_pqc_algorithm(alg));
    if policy.require_hybrid_or_pqc_signatures && !suite_has_pqc {
        return Err(AgilityError::DowngradeRegression(
            "tls.signature_algorithms must include at least one hybrid or post-quantum scheme"
                .to_string(),
        ));
    }
    for sig in algorithms {
        if let Some(rule) = policy.matching_deprecation(sig) {
            if suite_has_pqc && rule.allow_in_hybrid {
                continue;
            }
            match rule.severity {
                DeprecationSeverity::Blocked => {
                    return Err(AgilityError::DeprecatedAlgorithm {
                        algorithm: sig.clone(),
                        policy_version: policy.version,
                        reason: rule.reason.clone(),
                    });
                }
                DeprecationSeverity::Warning => {
                    warnings.push(format!(
                        "deprecated algorithm '{}' (since v{}): {}; replace with {}",
                        sig, rule.deprecated_since_version, rule.reason, rule.replacement
                    ));
                }
            }
        }
    }
    Ok(())
}

fn check_algorithm_deprecation(
    algorithm: &str,
    policy: &SuitePolicyVersion,
    warnings: &mut Vec<String>,
) -> Result<(), AgilityError> {
    if let Some(rule) = policy.matching_deprecation(algorithm) {
        match rule.severity {
            DeprecationSeverity::Blocked => {
                return Err(AgilityError::DeprecatedAlgorithm {
                    algorithm: algorithm.to_string(),
                    policy_version: policy.version,
                    reason: rule.reason.clone(),
                });
            }
            DeprecationSeverity::Warning => {
                warnings.push(format!(
                    "deprecated algorithm '{}' (since v{}): {}; replace with {}",
                    algorithm, rule.deprecated_since_version, rule.reason, rule.replacement
                ));
            }
        }
    }
    Ok(())
}

fn check_downgrade_regression(
    current: &MigrationPlan,
    previous: &MigrationPlan,
) -> Result<(), AgilityError> {
    if current.version < previous.version {
        return Err(AgilityError::DowngradeRegression(format!(
            "plan version regressed from v{} to v{}",
            previous.version, current.version
        )));
    }
    if !previous.tls.allow_classical_fallback && current.tls.allow_classical_fallback {
        return Err(AgilityError::DowngradeRegression(
            "TLS allow_classical_fallback regressed from false to true".to_string(),
        ));
    }
    if is_pqc_kex(&previous.tls.key_exchange) && !is_pqc_kex(&current.tls.key_exchange) {
        return Err(AgilityError::DowngradeRegression(format!(
            "TLS key_exchange regressed from '{}' to classical '{}'",
            previous.tls.key_exchange, current.tls.key_exchange
        )));
    }
    if previous.receipts.hybrid_enforced && !current.receipts.hybrid_enforced {
        return Err(AgilityError::DowngradeRegression(
            "receipts.hybrid_enforced regressed from true to false".to_string(),
        ));
    }
    if is_hybrid_or_pqc_algorithm(&previous.receipts.signature_scheme)
        && !is_hybrid_or_pqc_algorithm(&current.receipts.signature_scheme)
    {
        return Err(AgilityError::DowngradeRegression(format!(
            "receipts.signature_scheme regressed from '{}' to '{}'",
            previous.receipts.signature_scheme, current.receipts.signature_scheme
        )));
    }
    if is_pqc_kex(&previous.vault.kem) && !is_pqc_kex(&current.vault.kem) {
        return Err(AgilityError::DowngradeRegression(format!(
            "vault.kem regressed from '{}' to '{}'",
            previous.vault.kem, current.vault.kem
        )));
    }
    Ok(())
}

fn is_pqc_kex(algorithm: &str) -> bool {
    let upper = algorithm.to_ascii_uppercase();
    upper.contains("ML-KEM") || upper.contains("MLKEM") || upper.contains("KYBER")
}

fn is_hybrid_or_pqc_algorithm(algorithm: &str) -> bool {
    let upper = algorithm.to_ascii_uppercase();
    upper.contains("ML-DSA")
        || upper.contains("MLDSA")
        || upper.contains("SLH-DSA")
        || upper.contains("ML-KEM")
        || upper.contains("MLKEM")
        || upper.contains("DILITHIUM")
        || upper.contains("KYBER")
}

/// Signature algorithm coverage explicitly distinguishing classical vs. hybrid/PQC schemes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SignatureCoverage {
    /// Classical-only signature (vulnerable to quantum computers).
    ClassicalOnly {
        /// Classical signature algorithm name (e.g. `Ed25519`, `ECDSA-P256`).
        algorithm: String,
    },
    /// Hybrid classical + post-quantum signature scheme.
    HybridPqc {
        /// Classical component (e.g. `Ed25519`).
        classical: String,
        /// Post-quantum component (e.g. `ML-DSA-65`).
        pqc: String,
    },
    /// Pure post-quantum signature scheme.
    PurePqc {
        /// Post-quantum signature algorithm name (e.g. `ML-DSA-65`, `SLH-DSA-SHA2-128f`).
        algorithm: String,
    },
}

impl SignatureCoverage {
    /// Returns `true` if the signature coverage includes post-quantum cryptography.
    #[must_use]
    pub const fn is_quantum_resistant(&self) -> bool {
        match self {
            Self::ClassicalOnly { .. } => false,
            Self::HybridPqc { .. } | Self::PurePqc { .. } => true,
        }
    }
}

/// Severity of a software supply-chain vulnerability advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorySeverity {
    /// Low-severity advisory.
    Low,
    /// Medium-severity advisory.
    Medium,
    /// High-severity advisory.
    High,
    /// Critical-severity advisory.
    Critical,
}

impl AdvisorySeverity {
    /// Returns the lowercase label for this severity.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for AdvisorySeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Vulnerability advisory associated with an artifact or its dependencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnerabilityAdvisory {
    /// Advisory identifier (e.g. `CVE-2026-0001` or `RUSTSEC-2026-0001`).
    pub id: String,
    /// Severity level.
    pub severity: AdvisorySeverity,
    /// Affected component or dependency name.
    pub affected_component: String,
    /// Optional fixed version string.
    pub fixed_in: Option<String>,
}

/// Policy controlling which vulnerability advisories block artifact acceptance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvisoryPolicy {
    /// Whether `Critical` advisories cause provenance verification to fail.
    pub block_critical: bool,
    /// Whether `High` advisories cause provenance verification to fail.
    pub block_high: bool,
    /// Advisory IDs explicitly exempted by security review.
    pub exempted_advisories: Vec<String>,
}

impl Default for AdvisoryPolicy {
    fn default() -> Self {
        Self {
            block_critical: true,
            block_high: false,
            exempted_advisories: Vec::new(),
        }
    }
}

/// Supply-chain provenance metadata for a release artifact (`WP16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactProvenance {
    /// Name of the attested artifact (e.g. `dais-proxy`).
    pub artifact_name: String,
    /// Semantic version or build tag.
    pub artifact_version: String,
    /// Git commit SHA (hexadecimal) from which the artifact was built.
    pub commit_sha: String,
    /// Build system or CI runner identity (e.g. `github-actions/release-v2`).
    pub builder_id: String,
    /// Canonical source repository URI.
    pub source_repo: String,
    /// Lowercase hex SHA-256 digest of the artifact binary/archive.
    pub artifact_sha256: String,
    /// Lowercase hex SHA-256 digest of the associated SBOM document.
    pub sbom_sha256: String,
    /// Signature algorithm coverage (classical-only vs. hybrid/PQC).
    pub signature_coverage: SignatureCoverage,
    /// Hex-encoded detached signature over the provenance statement.
    pub signature_hex: String,
    /// Known vulnerability advisories present in the SBOM/build.
    pub advisories: Vec<VulnerabilityAdvisory>,
    /// Policy governing advisory blocking.
    pub advisory_policy: AdvisoryPolicy,
}

/// Expected build provenance constraints supplied by the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpectedProvenance {
    /// Expected git commit SHA.
    pub expected_commit_sha: String,
    /// Expected builder identity, if constrained.
    pub expected_builder_id: Option<String>,
    /// Expected source repository URI, if constrained.
    pub expected_source_repo: Option<String>,
    /// Expected SBOM SHA-256 digest, if constrained.
    pub expected_sbom_sha256: Option<String>,
    /// Whether hybrid or pure PQC signature coverage is required.
    pub require_quantum_resistant_signature: bool,
}

/// Successful verification summary produced by [`verify_artifact_provenance`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvenanceVerificationReport {
    /// Verified artifact name.
    pub artifact_name: String,
    /// SHA-256 hex digest computed from the artifact bytes.
    pub computed_artifact_sha256: String,
    /// Signature coverage recorded on the provenance.
    pub signature_coverage: SignatureCoverage,
    /// Whether the signature coverage is quantum-resistant (hybrid or pure PQC).
    pub quantum_resistant_signature: bool,
    /// Total number of advisories evaluated.
    pub checked_advisories: usize,
    /// Advisory IDs that were present but permitted by policy or exemption.
    pub non_blocking_advisories: Vec<String>,
}

/// Verifies `artifact_bytes` against `provenance` and `expected` build constraints (`WP16`).
///
/// Rejects modified artifacts, mismatched commit/build/SBOM provenance, insufficient
/// signature coverage, and blocked vulnerability advisories.
pub fn verify_artifact_provenance(
    artifact_bytes: &[u8],
    provenance: &ArtifactProvenance,
    expected: &ExpectedProvenance,
) -> Result<ProvenanceVerificationReport, AgilityError> {
    let actual_digest = sha256_hex(artifact_bytes);
    let declared_digest = provenance.artifact_sha256.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&declared_digest) || actual_digest != declared_digest {
        return Err(AgilityError::ArtifactDigestMismatch {
            expected: provenance.artifact_sha256.clone(),
            actual: actual_digest,
        });
    }

    let actual_commit = provenance.commit_sha.trim().to_ascii_lowercase();
    let expected_commit = expected.expected_commit_sha.trim().to_ascii_lowercase();
    if !is_valid_hex(&actual_commit) || actual_commit.len() < 7 || actual_commit != expected_commit
    {
        return Err(AgilityError::CommitMismatch {
            expected: expected.expected_commit_sha.clone(),
            actual: provenance.commit_sha.clone(),
        });
    }

    if let Some(expected_builder) = &expected.expected_builder_id {
        if provenance.builder_id.trim() != expected_builder.trim() {
            return Err(AgilityError::BuildProvenanceMismatch(format!(
                "builder_id mismatch: expected '{}', got '{}'",
                expected_builder, provenance.builder_id
            )));
        }
    } else if provenance.builder_id.trim().is_empty() {
        return Err(AgilityError::BuildProvenanceMismatch(
            "builder_id must not be empty".to_string(),
        ));
    }

    if let Some(expected_repo) = &expected.expected_source_repo {
        if provenance.source_repo.trim() != expected_repo.trim() {
            return Err(AgilityError::BuildProvenanceMismatch(format!(
                "source_repo mismatch: expected '{}', got '{}'",
                expected_repo, provenance.source_repo
            )));
        }
    } else if provenance.source_repo.trim().is_empty() {
        return Err(AgilityError::BuildProvenanceMismatch(
            "source_repo must not be empty".to_string(),
        ));
    }

    let sbom_digest = provenance.sbom_sha256.trim().to_ascii_lowercase();
    if !is_valid_sha256_hex(&sbom_digest) {
        return Err(AgilityError::SbomDigestMismatch(
            "sbom_sha256 must be a valid 64-character hex SHA-256 digest".to_string(),
        ));
    }
    if let Some(expected_sbom) = &expected.expected_sbom_sha256 {
        let normalized_expected_sbom = expected_sbom.trim().to_ascii_lowercase();
        if sbom_digest != normalized_expected_sbom {
            return Err(AgilityError::SbomDigestMismatch(format!(
                "expected {expected_sbom}, got {}",
                provenance.sbom_sha256
            )));
        }
    }

    validate_signature_coverage(provenance, expected.require_quantum_resistant_signature)?;

    let mut non_blocking_advisories = Vec::new();
    for advisory in &provenance.advisories {
        let is_exempted = provenance
            .advisory_policy
            .exempted_advisories
            .iter()
            .any(|id| id.eq_ignore_ascii_case(&advisory.id));

        let blocked = !is_exempted
            && match advisory.severity {
                AdvisorySeverity::Critical => provenance.advisory_policy.block_critical,
                AdvisorySeverity::High => provenance.advisory_policy.block_high,
                AdvisorySeverity::Medium | AdvisorySeverity::Low => false,
            };

        if blocked {
            return Err(AgilityError::BlockedAdvisory {
                advisory_id: advisory.id.clone(),
                severity: advisory.severity,
                component: advisory.affected_component.clone(),
            });
        }
        non_blocking_advisories.push(advisory.id.clone());
    }

    Ok(ProvenanceVerificationReport {
        artifact_name: provenance.artifact_name.clone(),
        computed_artifact_sha256: actual_digest,
        signature_coverage: provenance.signature_coverage.clone(),
        quantum_resistant_signature: provenance.signature_coverage.is_quantum_resistant(),
        checked_advisories: provenance.advisories.len(),
        non_blocking_advisories,
    })
}

fn validate_signature_coverage(
    provenance: &ArtifactProvenance,
    require_quantum_resistant: bool,
) -> Result<(), AgilityError> {
    let sig_hex = provenance.signature_hex.trim();
    if sig_hex.is_empty() || !is_valid_hex(sig_hex) {
        return Err(AgilityError::InsufficientSignatureCoverage(
            "signature_hex must be non-empty hexadecimal".to_string(),
        ));
    }

    match &provenance.signature_coverage {
        SignatureCoverage::ClassicalOnly { algorithm } => {
            if algorithm.trim().is_empty() {
                return Err(AgilityError::InsufficientSignatureCoverage(
                    "classical signature algorithm name must not be empty".to_string(),
                ));
            }
            if require_quantum_resistant {
                return Err(AgilityError::InsufficientSignatureCoverage(format!(
                    "classical-only signature '{algorithm}' is rejected; hybrid or PQC signature required"
                )));
            }
        }
        SignatureCoverage::HybridPqc { classical, pqc } => {
            if classical.trim().is_empty() || !is_hybrid_or_pqc_algorithm(pqc) {
                return Err(AgilityError::InsufficientSignatureCoverage(format!(
                    "invalid hybrid PQC signature coverage '{classical}+{pqc}'"
                )));
            }
        }
        SignatureCoverage::PurePqc { algorithm } => {
            if !is_hybrid_or_pqc_algorithm(algorithm) {
                return Err(AgilityError::InsufficientSignatureCoverage(format!(
                    "signature algorithm '{algorithm}' is not a recognized PQC scheme"
                )));
            }
        }
    }

    Ok(())
}

fn is_valid_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && is_valid_hex(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build_migration_plan;
    use dais_scan::pqc::{PqcFinding, QuantumStatus, SourceEcosystem};
    use std::path::PathBuf;

    fn sample_v2_plan() -> MigrationPlan {
        build_migration_plan(&[PqcFinding {
            path: PathBuf::from("crates/dais-receipts/src/lib.rs"),
            line: 12,
            algorithm: "Ed25519".to_string(),
            quantum_status: QuantumStatus::QuantumVulnerable,
            recommended_replacement: "Ed25519+ML-DSA-65".to_string(),
            evidence_snippet: "SigningKey".to_string(),
            ecosystem: SourceEcosystem::Rust,
        }])
    }

    fn sample_artifact_provenance(
        artifact_bytes: &[u8],
    ) -> (ArtifactProvenance, ExpectedProvenance) {
        let artifact_sha256 = sha256_hex(artifact_bytes);
        let sbom_sha256 = sha256_hex(b"{\"bomFormat\":\"CycloneDX\"}");
        let commit = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";

        let provenance = ArtifactProvenance {
            artifact_name: "dais-proxy".to_string(),
            artifact_version: "0.1.0".to_string(),
            commit_sha: commit.to_string(),
            builder_id: "github-actions/release-v2".to_string(),
            source_repo: "https://github.com/dais-sec/dais".to_string(),
            artifact_sha256,
            sbom_sha256: sbom_sha256.clone(),
            signature_coverage: SignatureCoverage::HybridPqc {
                classical: "Ed25519".to_string(),
                pqc: "ML-DSA-65".to_string(),
            },
            signature_hex: "deadbeefcafebabe".to_string(),
            advisories: vec![VulnerabilityAdvisory {
                id: "CVE-2026-0001".to_string(),
                severity: AdvisorySeverity::Medium,
                affected_component: "example-crate".to_string(),
                fixed_in: Some("1.2.3".to_string()),
            }],
            advisory_policy: AdvisoryPolicy::default(),
        };

        let expected = ExpectedProvenance {
            expected_commit_sha: commit.to_string(),
            expected_builder_id: Some("github-actions/release-v2".to_string()),
            expected_source_repo: Some("https://github.com/dais-sec/dais".to_string()),
            expected_sbom_sha256: Some(sbom_sha256),
            require_quantum_resistant_signature: true,
        };

        (provenance, expected)
    }

    #[test]
    fn verifier_accepts_valid_v2_plan_and_allows_hybrid_ed25519() {
        let verifier = MigrationPlanVerifier::new(SuitePolicyVersion::v2_default());
        let plan = sample_v2_plan();

        let report = verifier
            .verify_plan(&plan, None)
            .expect("valid v2 plan should pass");
        assert_eq!(report.policy_version, 2);
        assert_eq!(report.mode, VerificationMode::Strict);
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn verifier_rejects_stale_plan_version() {
        let verifier = MigrationPlanVerifier::new(SuitePolicyVersion::v2_default());
        let mut plan = sample_v2_plan();
        plan.version = 1;

        let err = verifier
            .verify_plan(&plan, None)
            .expect_err("stale v1 plan must be rejected under v2 policy");
        assert_eq!(
            err,
            AgilityError::StalePlan {
                plan_version: 1,
                required_version: 2,
            }
        );
    }

    #[test]
    fn verifier_rejects_blocked_deprecated_algorithm_target() {
        let verifier = MigrationPlanVerifier::new(SuitePolicyVersion::v2_default());
        let mut plan = sample_v2_plan();
        plan.steps[0].target_algorithm = "Ed25519".to_string();

        let err = verifier
            .verify_plan(&plan, None)
            .expect_err("standalone Ed25519 target must be blocked");
        assert!(matches!(
            err,
            AgilityError::DeprecatedAlgorithm {
                algorithm,
                policy_version: 2,
                ..
            } if algorithm == "Ed25519"
        ));
    }

    #[test]
    fn verifier_detects_downgrade_regressions_against_policy_and_previous_plan() {
        let verifier = MigrationPlanVerifier::new(SuitePolicyVersion::v2_default());
        let previous = sample_v2_plan();

        let mut regressed_tls = previous.clone();
        regressed_tls.tls.allow_classical_fallback = true;
        let err = verifier
            .verify_plan(&regressed_tls, Some(&previous))
            .expect_err("TLS classical fallback regression must be rejected");
        assert!(matches!(err, AgilityError::DowngradeRegression(_)));

        let mut regressed_receipts = previous.clone();
        regressed_receipts.receipts.hybrid_enforced = false;
        let err = verifier
            .verify_plan(&regressed_receipts, Some(&previous))
            .expect_err("receipt hybrid_enforced regression must be rejected");
        assert!(matches!(err, AgilityError::DowngradeRegression(_)));

        let mut regressed_kex = previous.clone();
        regressed_kex.tls.key_exchange = "X25519".to_string();
        let err = verifier
            .verify_plan(&regressed_kex, Some(&previous))
            .expect_err("classical KEX regression must be rejected");
        assert!(matches!(err, AgilityError::DowngradeRegression(_)));
    }

    #[test]
    fn verifier_allows_historical_plan_only_under_explicit_legacy_policy() {
        let verifier = MigrationPlanVerifier::new(SuitePolicyVersion::v2_default());
        let mut legacy_plan = sample_v2_plan();
        legacy_plan.version = 1;
        legacy_plan.tls.allow_classical_fallback = true;
        legacy_plan.tls.key_exchange = "X25519".to_string();
        legacy_plan.tls.signature_algorithms = vec!["Ed25519".to_string()];
        legacy_plan.receipts.hybrid_enforced = false;
        legacy_plan.receipts.signature_scheme = "Ed25519".to_string();
        legacy_plan.vault.kem = "X25519".to_string();
        legacy_plan.steps[0].target_algorithm = "Ed25519".to_string();

        // Using v2_default as legacy policy must be denied because allow_legacy_verification is false.
        let err = verifier
            .verify_historical_plan(&legacy_plan, &SuitePolicyVersion::v2_default())
            .expect_err("non-legacy policy must not allow historical verification");
        assert_eq!(
            err,
            AgilityError::LegacyVerificationDisallowed { policy_version: 2 }
        );

        // Explicit v1_legacy policy allows historical verification.
        let report = verifier
            .verify_historical_plan(&legacy_plan, &SuitePolicyVersion::v1_legacy())
            .expect("explicit legacy policy should verify v1 plan");
        assert_eq!(report.mode, VerificationMode::HistoricalLegacy);
        assert_eq!(report.policy_version, 1);
    }

    #[test]
    fn provenance_verification_succeeds_for_valid_hybrid_pqc_artifact() {
        let artifact = b"dais-proxy-release-binary-v0.1.0";
        let (provenance, expected) = sample_artifact_provenance(artifact);

        let report = verify_artifact_provenance(artifact, &provenance, &expected)
            .expect("valid provenance should verify");
        assert_eq!(report.artifact_name, "dais-proxy");
        assert!(report.quantum_resistant_signature);
        assert_eq!(report.checked_advisories, 1);
        assert_eq!(report.non_blocking_advisories, vec!["CVE-2026-0001"]);
    }

    #[test]
    fn provenance_verification_rejects_modified_artifact() {
        let artifact = b"dais-proxy-release-binary-v0.1.0";
        let (provenance, expected) = sample_artifact_provenance(artifact);

        let err = verify_artifact_provenance(b"tampered-binary", &provenance, &expected)
            .expect_err("modified artifact must be rejected");
        assert!(matches!(err, AgilityError::ArtifactDigestMismatch { .. }));
    }

    #[test]
    fn provenance_verification_rejects_mismatched_commit_and_build_provenance() {
        let artifact = b"dais-proxy-release-binary-v0.1.0";
        let (provenance, mut expected) = sample_artifact_provenance(artifact);

        expected.expected_commit_sha = "ffffffffffffffffffffffffffffffffffffffff".to_string();
        let err = verify_artifact_provenance(artifact, &provenance, &expected)
            .expect_err("mismatched commit must be rejected");
        assert!(matches!(err, AgilityError::CommitMismatch { .. }));

        let (provenance, mut expected) = sample_artifact_provenance(artifact);
        expected.expected_builder_id = Some("untrusted-runner".to_string());
        let err = verify_artifact_provenance(artifact, &provenance, &expected)
            .expect_err("mismatched builder must be rejected");
        assert!(matches!(err, AgilityError::BuildProvenanceMismatch(_)));

        let (provenance, mut expected) = sample_artifact_provenance(artifact);
        expected.expected_sbom_sha256 = Some(sha256_hex(b"other-sbom"));
        let err = verify_artifact_provenance(artifact, &provenance, &expected)
            .expect_err("mismatched SBOM digest must be rejected");
        assert!(matches!(err, AgilityError::SbomDigestMismatch(_)));
    }

    #[test]
    fn provenance_verification_distinguishes_classical_vs_pqc_signatures() {
        let artifact = b"dais-proxy-release-binary-v0.1.0";
        let (mut provenance, mut expected) = sample_artifact_provenance(artifact);

        provenance.signature_coverage = SignatureCoverage::ClassicalOnly {
            algorithm: "Ed25519".to_string(),
        };
        assert!(!provenance.signature_coverage.is_quantum_resistant());

        let err = verify_artifact_provenance(artifact, &provenance, &expected)
            .expect_err("classical-only signature must fail when PQC is required");
        assert!(matches!(
            err,
            AgilityError::InsufficientSignatureCoverage(_)
        ));

        expected.require_quantum_resistant_signature = false;
        let report = verify_artifact_provenance(artifact, &provenance, &expected)
            .expect("classical-only allowed when PQC signature not required");
        assert!(!report.quantum_resistant_signature);

        provenance.signature_coverage = SignatureCoverage::PurePqc {
            algorithm: "ML-DSA-65".to_string(),
        };
        expected.require_quantum_resistant_signature = true;
        let report = verify_artifact_provenance(artifact, &provenance, &expected)
            .expect("pure PQC signature should satisfy requirement");
        assert!(report.quantum_resistant_signature);
    }

    #[test]
    fn provenance_verification_blocks_critical_advisories_unless_exempted() {
        let artifact = b"dais-proxy-release-binary-v0.1.0";
        let (mut provenance, expected) = sample_artifact_provenance(artifact);

        provenance.advisories.push(VulnerabilityAdvisory {
            id: "CVE-2026-9999".to_string(),
            severity: AdvisorySeverity::Critical,
            affected_component: "openssl".to_string(),
            fixed_in: None,
        });

        let err = verify_artifact_provenance(artifact, &provenance, &expected)
            .expect_err("critical advisory must be blocked");
        assert_eq!(
            err,
            AgilityError::BlockedAdvisory {
                advisory_id: "CVE-2026-9999".to_string(),
                severity: AdvisorySeverity::Critical,
                component: "openssl".to_string(),
            }
        );

        provenance
            .advisory_policy
            .exempted_advisories
            .push("CVE-2026-9999".to_string());
        let report = verify_artifact_provenance(artifact, &provenance, &expected)
            .expect("exempted advisory should pass");
        assert_eq!(report.checked_advisories, 2);
    }
}
