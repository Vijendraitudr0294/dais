//! Post-quantum PKI verification (`WP14`) and runtime cryptographic negotiation
//! observation (`WP13`) for DAIS.
//!
//! All types in this module record only non-secret cryptographic metadata
//! (identifiers, algorithm names, validity windows, and evidence confidence) and
//! never log or store private keys, shared secrets, or raw credentials.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::CryptoSuiteId;

/// Errors returned by PKI verification (`WP14`) and runtime observation (`WP13`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PkiError {
    #[error("certificate chain is empty")]
    EmptyChain,

    #[error("invalid certificate chain structure: {0}")]
    InvalidChainStructure(String),

    #[error("certificate chain link mismatch: child '{child_id}' issuer '{child_issuer}' does not match parent '{parent_id}' subject '{parent_subject}'")]
    ChainLinkMismatch {
        child_id: String,
        child_issuer: String,
        parent_id: String,
        parent_subject: String,
    },

    #[error("certificate '{cert_id}' has invalid validity window ({not_before_unix} > {not_after_unix})")]
    InvalidValidityWindow {
        cert_id: String,
        not_before_unix: u64,
        not_after_unix: u64,
    },

    #[error(
        "certificate '{cert_id}' is not yet valid (not_before={not_before_unix}, now={now_unix})"
    )]
    NotYetValid {
        cert_id: String,
        not_before_unix: u64,
        now_unix: u64,
    },

    #[error("certificate '{cert_id}' is expired (not_after={not_after_unix}, now={now_unix})")]
    Expired {
        cert_id: String,
        not_after_unix: u64,
        now_unix: u64,
    },

    #[error("root certificate '{cert_id}' is not a configured trust anchor")]
    UntrustedAnchor { cert_id: String },

    #[error("certificate '{cert_id}' purpose mismatch: expected {expected:?}, got {actual:?}")]
    PurposeMismatch {
        cert_id: String,
        expected: CertPurpose,
        actual: CertPurpose,
    },

    #[error("certificate '{cert_id}' algorithm {algorithm:?} violates minimum policy tier {required_tier:?}")]
    AlgorithmPolicyViolation {
        cert_id: String,
        algorithm: CertSignatureAlgorithm,
        required_tier: PkiSecurityTier,
    },

    #[error("certificate '{cert_id}' policy generation {cert_generation} is older than required {min_generation} (rollback denied)")]
    PolicyRollbackDetected {
        cert_id: String,
        cert_generation: u64,
        min_generation: u64,
    },

    #[error("silent policy downgrade on rotation for '{cert_id}': {previous:?} -> {proposed:?}")]
    SilentPolicyDowngrade {
        cert_id: String,
        previous: CertSignatureAlgorithm,
        proposed: CertSignatureAlgorithm,
    },

    #[error("classical fallback detected on session '{session_id}': configured {configured_suite:?} (hybrid_capable={hybrid_capable}), negotiated {negotiated_suite:?}")]
    ClassicalFallbackDetected {
        session_id: String,
        configured_suite: CryptoSuiteId,
        hybrid_capable: bool,
        negotiated_suite: CryptoSuiteId,
    },
}

/// Supported certificate signature algorithms (`WP14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertSignatureAlgorithm {
    Rsa,
    Ecdsa,
    Ed25519,
    MlDsa65,
    MlDsa87,
    Composite,
}

impl CertSignatureAlgorithm {
    /// Canonical string identifier for inventory and audit logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::Ecdsa => "ECDSA",
            Self::Ed25519 => "Ed25519",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::Composite => "Composite",
        }
    }

    /// Whether this algorithm provides post-quantum resistance (pure or composite).
    #[must_use]
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::MlDsa87 | Self::Composite)
    }

    /// Whether this algorithm is purely post-quantum (excluding composite/classical).
    #[must_use]
    pub const fn is_pure_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::MlDsa87)
    }

    /// Monotonic security tier rank used to prevent silent policy downgrades.
    #[must_use]
    pub const fn security_rank(self) -> u8 {
        match self {
            Self::Rsa | Self::Ecdsa | Self::Ed25519 => 1,
            Self::Composite => 2,
            Self::MlDsa65 => 3,
            Self::MlDsa87 => 4,
        }
    }
}

/// Position of a certificate within a PKI hierarchy (`WP14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertRole {
    Leaf,
    Intermediate,
    Root,
}

/// Intended cryptographic purpose of a certificate (`WP14`).
///
/// Explicitly separates key-exchange certificates from authentication-signature
/// certificates and CA signing certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertPurpose {
    KeyExchange,
    Authentication,
    CaSigning,
}

/// Metadata entry for a certificate in the DAIS PKI inventory (`WP14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInventoryEntry {
    pub cert_id: String,
    pub subject: String,
    pub issuer: String,
    pub role: CertRole,
    pub signature_algorithm: CertSignatureAlgorithm,
    pub not_before_unix: u64,
    pub not_after_unix: u64,
    pub is_trust_anchor: bool,
    pub purpose: CertPurpose,
    pub policy_generation: u64,
}

impl CertInventoryEntry {
    /// Returns `true` if the certificate is expired at `now_unix`.
    #[must_use]
    pub const fn is_expired_at(&self, now_unix: u64) -> bool {
        now_unix > self.not_after_unix
    }

    /// Returns `true` if `now_unix` is within `[not_before_unix, not_after_unix]`.
    #[must_use]
    pub const fn is_valid_at(&self, now_unix: u64) -> bool {
        now_unix >= self.not_before_unix && now_unix <= self.not_after_unix
    }
}

/// Minimum cryptographic policy tier enforced during chain verification (`WP14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PkiSecurityTier {
    ClassicalAllowed,
    HybridOrPostQuantum,
    PurePostQuantum,
}

/// Verification policy applied by [`verify_cert_chain`] (`WP14`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainVerificationPolicy {
    pub expected_purpose: CertPurpose,
    pub trusted_anchor_ids: Vec<String>,
    pub min_security_tier: PkiSecurityTier,
    pub min_policy_generation: u64,
    pub previous_leaf_algorithm: Option<CertSignatureAlgorithm>,
    pub allow_algorithm_downgrade: bool,
}

impl Default for ChainVerificationPolicy {
    fn default() -> Self {
        Self {
            expected_purpose: CertPurpose::Authentication,
            trusted_anchor_ids: Vec::new(),
            min_security_tier: PkiSecurityTier::HybridOrPostQuantum,
            min_policy_generation: 1,
            previous_leaf_algorithm: None,
            allow_algorithm_downgrade: false,
        }
    }
}

/// Summary returned after a certificate chain passes [`verify_cert_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedChainSummary {
    pub leaf_cert_id: String,
    pub root_cert_id: String,
    pub purpose: CertPurpose,
    pub leaf_algorithm: CertSignatureAlgorithm,
    pub chain_length: usize,
    pub earliest_expiry_unix: u64,
    pub min_policy_generation: u64,
    pub all_post_quantum: bool,
}

/// Verify a leaf-to-root certificate chain against `policy` at `now_unix` (`WP14`).
///
/// Enforces:
/// - Structural ordering (`Leaf -> Intermediate* -> Root`) and issuer/subject linkage
/// - Validity windows (`not_before_unix <= now_unix <= not_after_unix`) on every cert
/// - Explicit trust-anchor membership on the root certificate
/// - Strict separation between `KeyExchange`, `Authentication`, and `CaSigning` purposes
/// - Prevention of silent policy downgrade on rotation or rollback via `min_security_tier`,
///   `min_policy_generation`, and `previous_leaf_algorithm`
pub fn verify_cert_chain(
    chain: &[CertInventoryEntry],
    policy: &ChainVerificationPolicy,
    now_unix: u64,
) -> Result<VerifiedChainSummary, PkiError> {
    if chain.is_empty() {
        return Err(PkiError::EmptyChain);
    }

    let leaf = &chain[0];
    if leaf.role != CertRole::Leaf {
        return Err(PkiError::InvalidChainStructure(format!(
            "first certificate '{}' must have role Leaf, got {:?}",
            leaf.cert_id, leaf.role
        )));
    }

    let Some(root) = chain.last() else {
        return Err(PkiError::EmptyChain);
    };
    if root.role != CertRole::Root {
        return Err(PkiError::InvalidChainStructure(format!(
            "last certificate '{}' must have role Root, got {:?}",
            root.cert_id, root.role
        )));
    }

    if chain.len() < 2 {
        return Err(PkiError::InvalidChainStructure(
            "chain must contain at least a Leaf and a Root certificate".to_string(),
        ));
    }

    for intermediate in &chain[1..chain.len() - 1] {
        if intermediate.role != CertRole::Intermediate {
            return Err(PkiError::InvalidChainStructure(format!(
                "middle certificate '{}' must have role Intermediate, got {:?}",
                intermediate.cert_id, intermediate.role
            )));
        }
    }

    for pair in chain.windows(2) {
        let child = &pair[0];
        let parent = &pair[1];
        if child.issuer != parent.subject {
            return Err(PkiError::ChainLinkMismatch {
                child_id: child.cert_id.clone(),
                child_issuer: child.issuer.clone(),
                parent_id: parent.cert_id.clone(),
                parent_subject: parent.subject.clone(),
            });
        }
    }

    if root.issuer != root.subject {
        return Err(PkiError::InvalidChainStructure(format!(
            "root certificate '{}' must be self-issued (issuer '{}' != subject '{}')",
            root.cert_id, root.issuer, root.subject
        )));
    }

    if !root.is_trust_anchor
        || !policy
            .trusted_anchor_ids
            .iter()
            .any(|id| id == &root.cert_id)
    {
        return Err(PkiError::UntrustedAnchor {
            cert_id: root.cert_id.clone(),
        });
    }

    if policy.expected_purpose == CertPurpose::CaSigning {
        return Err(PkiError::PurposeMismatch {
            cert_id: leaf.cert_id.clone(),
            expected: CertPurpose::Authentication,
            actual: CertPurpose::CaSigning,
        });
    }

    let mut earliest_expiry_unix = u64::MAX;
    let mut min_seen_generation = u64::MAX;
    let mut all_post_quantum = true;

    for cert in chain {
        if cert.not_before_unix > cert.not_after_unix {
            return Err(PkiError::InvalidValidityWindow {
                cert_id: cert.cert_id.clone(),
                not_before_unix: cert.not_before_unix,
                not_after_unix: cert.not_after_unix,
            });
        }
        if now_unix < cert.not_before_unix {
            return Err(PkiError::NotYetValid {
                cert_id: cert.cert_id.clone(),
                not_before_unix: cert.not_before_unix,
                now_unix,
            });
        }
        if now_unix > cert.not_after_unix {
            return Err(PkiError::Expired {
                cert_id: cert.cert_id.clone(),
                not_after_unix: cert.not_after_unix,
                now_unix,
            });
        }

        let expected_cert_purpose = match cert.role {
            CertRole::Leaf => policy.expected_purpose,
            CertRole::Intermediate | CertRole::Root => CertPurpose::CaSigning,
        };
        if cert.purpose != expected_cert_purpose {
            return Err(PkiError::PurposeMismatch {
                cert_id: cert.cert_id.clone(),
                expected: expected_cert_purpose,
                actual: cert.purpose,
            });
        }

        let tier_ok = match policy.min_security_tier {
            PkiSecurityTier::ClassicalAllowed => true,
            PkiSecurityTier::HybridOrPostQuantum => cert.signature_algorithm.is_post_quantum(),
            PkiSecurityTier::PurePostQuantum => cert.signature_algorithm.is_pure_post_quantum(),
        };
        if !tier_ok {
            return Err(PkiError::AlgorithmPolicyViolation {
                cert_id: cert.cert_id.clone(),
                algorithm: cert.signature_algorithm,
                required_tier: policy.min_security_tier,
            });
        }

        if cert.policy_generation < policy.min_policy_generation {
            return Err(PkiError::PolicyRollbackDetected {
                cert_id: cert.cert_id.clone(),
                cert_generation: cert.policy_generation,
                min_generation: policy.min_policy_generation,
            });
        }

        earliest_expiry_unix = earliest_expiry_unix.min(cert.not_after_unix);
        min_seen_generation = min_seen_generation.min(cert.policy_generation);
        all_post_quantum &= cert.signature_algorithm.is_post_quantum();
    }

    if let Some(previous) = policy.previous_leaf_algorithm {
        if !policy.allow_algorithm_downgrade
            && leaf.signature_algorithm.security_rank() < previous.security_rank()
        {
            return Err(PkiError::SilentPolicyDowngrade {
                cert_id: leaf.cert_id.clone(),
                previous,
                proposed: leaf.signature_algorithm,
            });
        }
    }

    Ok(VerifiedChainSummary {
        leaf_cert_id: leaf.cert_id.clone(),
        root_cert_id: root.cert_id.clone(),
        purpose: leaf.purpose,
        leaf_algorithm: leaf.signature_algorithm,
        chain_length: chain.len(),
        earliest_expiry_unix,
        min_policy_generation: min_seen_generation,
        all_post_quantum,
    })
}

/// Confidence level of cryptographic evidence collected at runtime (`WP13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EvidenceConfidence {
    Configured,
    Observed,
    Inferred,
    Unsupported,
    Unverified,
}

impl EvidenceConfidence {
    /// Canonical string label for telemetry and CBOM reports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configured => "configured",
            Self::Observed => "observed",
            Self::Inferred => "inferred",
            Self::Unsupported => "unsupported",
            Self::Unverified => "unverified",
        }
    }

    /// Returns `true` only when runtime negotiation was directly observed.
    #[must_use]
    pub const fn is_runtime_verified(self) -> bool {
        matches!(self, Self::Observed)
    }
}

/// Severity assigned to a runtime negotiation observation (`WP13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ObservationSeverity {
    Normal,
    Warning,
    Critical,
}

/// Structured, secret-free assessment of an [`ObservedNegotiation`] (`WP13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegotiationAssessment {
    pub session_id: String,
    pub classical_fallback_detected: bool,
    pub confidence: EvidenceConfidence,
    pub severity: ObservationSeverity,
    pub configured_suite: CryptoSuiteId,
    pub negotiated_suite: CryptoSuiteId,
    pub summary: String,
}

/// Runtime cryptographic negotiation observation (`WP13`).
///
/// Captures only non-secret negotiation metadata (suite IDs, algorithm names,
/// and confidence) so private keys and credentials are never logged or retained.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedNegotiation {
    pub session_id: String,
    pub configured_suite: CryptoSuiteId,
    pub hybrid_capable: bool,
    pub negotiated_suite: CryptoSuiteId,
    pub negotiated_cert_algorithm: Option<CertSignatureAlgorithm>,
    pub confidence: EvidenceConfidence,
    pub peer_label: Option<String>,
}

impl ObservedNegotiation {
    /// Returns `true` when the endpoint is hybrid/PQC-capable or configured for PQC,
    /// yet the negotiated suite or certificate algorithm fell back to classical crypto.
    #[must_use]
    pub fn is_classical_fallback(&self) -> bool {
        let expects_pqc = self.hybrid_capable || self.configured_suite.is_post_quantum();
        if !expects_pqc {
            return false;
        }
        let suite_classical = !self.negotiated_suite.is_post_quantum();
        let cert_classical = self
            .negotiated_cert_algorithm
            .is_some_and(|alg| !alg.is_post_quantum());
        suite_classical || cert_classical
    }

    /// Produce a secret-free assessment of the observed negotiation.
    #[must_use]
    pub fn assess(&self) -> NegotiationAssessment {
        let fallback = self.is_classical_fallback();
        let severity = if fallback {
            if self.confidence == EvidenceConfidence::Observed {
                ObservationSeverity::Critical
            } else {
                ObservationSeverity::Warning
            }
        } else if matches!(
            self.confidence,
            EvidenceConfidence::Unsupported | EvidenceConfidence::Unverified
        ) && (self.hybrid_capable || self.configured_suite.is_post_quantum())
        {
            ObservationSeverity::Warning
        } else {
            ObservationSeverity::Normal
        };

        let cert_label = self
            .negotiated_cert_algorithm
            .map_or("none", CertSignatureAlgorithm::as_str);

        let summary = if fallback {
            format!(
                "session={} fallback=classical configured={} negotiated={} cert_alg={} confidence={}",
                self.session_id,
                self.configured_suite.as_str(),
                self.negotiated_suite.as_str(),
                cert_label,
                self.confidence.as_str(),
            )
        } else {
            format!(
                "session={} fallback=none configured={} negotiated={} cert_alg={} confidence={}",
                self.session_id,
                self.configured_suite.as_str(),
                self.negotiated_suite.as_str(),
                cert_label,
                self.confidence.as_str(),
            )
        };

        NegotiationAssessment {
            session_id: self.session_id.clone(),
            classical_fallback_detected: fallback,
            confidence: self.confidence,
            severity,
            configured_suite: self.configured_suite,
            negotiated_suite: self.negotiated_suite,
            summary,
        }
    }

    /// Fail if classical fallback occurred despite hybrid/PQC configuration.
    pub fn require_no_classical_fallback(&self) -> Result<(), PkiError> {
        if self.is_classical_fallback() {
            return Err(PkiError::ClassicalFallbackDetected {
                session_id: self.session_id.clone(),
                configured_suite: self.configured_suite,
                hybrid_capable: self.hybrid_capable,
                negotiated_suite: self.negotiated_suite,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_root(alg: CertSignatureAlgorithm, generation: u64) -> CertInventoryEntry {
        CertInventoryEntry {
            cert_id: "root-01".to_string(),
            subject: "CN=DAIS Root CA".to_string(),
            issuer: "CN=DAIS Root CA".to_string(),
            role: CertRole::Root,
            signature_algorithm: alg,
            not_before_unix: 1_700_000_000,
            not_after_unix: 1_900_000_000,
            is_trust_anchor: true,
            purpose: CertPurpose::CaSigning,
            policy_generation: generation,
        }
    }

    fn sample_intermediate(alg: CertSignatureAlgorithm, generation: u64) -> CertInventoryEntry {
        CertInventoryEntry {
            cert_id: "inter-01".to_string(),
            subject: "CN=DAIS Intermediate CA".to_string(),
            issuer: "CN=DAIS Root CA".to_string(),
            role: CertRole::Intermediate,
            signature_algorithm: alg,
            not_before_unix: 1_700_000_000,
            not_after_unix: 1_850_000_000,
            is_trust_anchor: false,
            purpose: CertPurpose::CaSigning,
            policy_generation: generation,
        }
    }

    fn sample_leaf(
        alg: CertSignatureAlgorithm,
        purpose: CertPurpose,
        generation: u64,
    ) -> CertInventoryEntry {
        CertInventoryEntry {
            cert_id: "leaf-01".to_string(),
            subject: "CN=db-proxy.internal".to_string(),
            issuer: "CN=DAIS Intermediate CA".to_string(),
            role: CertRole::Leaf,
            signature_algorithm: alg,
            not_before_unix: 1_700_000_000,
            not_after_unix: 1_800_000_000,
            is_trust_anchor: false,
            purpose,
            policy_generation: generation,
        }
    }

    fn default_policy(purpose: CertPurpose) -> ChainVerificationPolicy {
        ChainVerificationPolicy {
            expected_purpose: purpose,
            trusted_anchor_ids: vec!["root-01".to_string()],
            min_security_tier: PkiSecurityTier::HybridOrPostQuantum,
            min_policy_generation: 2,
            previous_leaf_algorithm: None,
            allow_algorithm_downgrade: false,
        }
    }

    #[test]
    fn cert_signature_algorithm_properties() {
        assert!(!CertSignatureAlgorithm::Rsa.is_post_quantum());
        assert!(!CertSignatureAlgorithm::Ecdsa.is_post_quantum());
        assert!(!CertSignatureAlgorithm::Ed25519.is_post_quantum());
        assert!(CertSignatureAlgorithm::Composite.is_post_quantum());
        assert!(!CertSignatureAlgorithm::Composite.is_pure_post_quantum());
        assert!(CertSignatureAlgorithm::MlDsa65.is_pure_post_quantum());
        assert!(CertSignatureAlgorithm::MlDsa87.is_pure_post_quantum());
        assert!(
            CertSignatureAlgorithm::MlDsa87.security_rank()
                > CertSignatureAlgorithm::MlDsa65.security_rank()
        );
        assert!(
            CertSignatureAlgorithm::MlDsa65.security_rank()
                > CertSignatureAlgorithm::Composite.security_rank()
        );
        assert!(
            CertSignatureAlgorithm::Composite.security_rank()
                > CertSignatureAlgorithm::Ed25519.security_rank()
        );
    }

    #[test]
    fn verify_valid_pqc_chain_succeeds() {
        let chain = vec![
            sample_leaf(
                CertSignatureAlgorithm::MlDsa65,
                CertPurpose::Authentication,
                2,
            ),
            sample_intermediate(CertSignatureAlgorithm::MlDsa65, 2),
            sample_root(CertSignatureAlgorithm::MlDsa87, 2),
        ];
        let policy = default_policy(CertPurpose::Authentication);
        let summary = verify_cert_chain(&chain, &policy, 1_750_000_000).expect("valid chain");
        assert_eq!(summary.leaf_cert_id, "leaf-01");
        assert_eq!(summary.root_cert_id, "root-01");
        assert_eq!(summary.purpose, CertPurpose::Authentication);
        assert_eq!(summary.earliest_expiry_unix, 1_800_000_000);
        assert!(summary.all_post_quantum);
    }

    #[test]
    fn verify_denies_expired_and_not_yet_valid_certs() {
        let mut chain = vec![
            sample_leaf(CertSignatureAlgorithm::MlDsa65, CertPurpose::KeyExchange, 2),
            sample_intermediate(CertSignatureAlgorithm::MlDsa65, 2),
            sample_root(CertSignatureAlgorithm::MlDsa87, 2),
        ];
        let policy = default_policy(CertPurpose::KeyExchange);

        let expired_err = verify_cert_chain(&chain, &policy, 1_800_000_001).unwrap_err();
        assert!(matches!(expired_err, PkiError::Expired { .. }));

        let early_err = verify_cert_chain(&chain, &policy, 1_600_000_000).unwrap_err();
        assert!(matches!(early_err, PkiError::NotYetValid { .. }));

        chain[1].not_before_unix = 1_900_000_000;
        let window_err = verify_cert_chain(&chain, &policy, 1_750_000_000).unwrap_err();
        assert!(matches!(window_err, PkiError::InvalidValidityWindow { .. }));
    }

    #[test]
    fn verify_denies_untrusted_root_anchor() {
        let mut chain = vec![
            sample_leaf(
                CertSignatureAlgorithm::Composite,
                CertPurpose::Authentication,
                2,
            ),
            sample_root(CertSignatureAlgorithm::MlDsa87, 2),
        ];
        chain[0].issuer = "CN=DAIS Root CA".to_string();

        let policy = default_policy(CertPurpose::Authentication);
        assert!(verify_cert_chain(&chain, &policy, 1_750_000_000).is_ok());

        // Not marked as trust anchor
        chain[1].is_trust_anchor = false;
        let err = verify_cert_chain(&chain, &policy, 1_750_000_000).unwrap_err();
        assert!(matches!(err, PkiError::UntrustedAnchor { .. }));

        // Marked as trust anchor, but not in policy.trusted_anchor_ids
        chain[1].is_trust_anchor = true;
        let mut untrusted_policy = policy;
        untrusted_policy.trusted_anchor_ids = vec!["other-root".to_string()];
        let err2 = verify_cert_chain(&chain, &untrusted_policy, 1_750_000_000).unwrap_err();
        assert!(matches!(err2, PkiError::UntrustedAnchor { .. }));
    }

    #[test]
    fn verify_distinguishes_key_exchange_vs_authentication_purpose() {
        let chain = vec![
            sample_leaf(CertSignatureAlgorithm::MlDsa65, CertPurpose::KeyExchange, 2),
            sample_intermediate(CertSignatureAlgorithm::MlDsa65, 2),
            sample_root(CertSignatureAlgorithm::MlDsa87, 2),
        ];

        let kex_policy = default_policy(CertPurpose::KeyExchange);
        assert!(verify_cert_chain(&chain, &kex_policy, 1_750_000_000).is_ok());

        let auth_policy = default_policy(CertPurpose::Authentication);
        let err = verify_cert_chain(&chain, &auth_policy, 1_750_000_000).unwrap_err();
        assert!(matches!(
            err,
            PkiError::PurposeMismatch {
                expected: CertPurpose::Authentication,
                actual: CertPurpose::KeyExchange,
                ..
            }
        ));
    }

    #[test]
    fn verify_prevents_silent_policy_downgrade_on_rotation_and_rollback() {
        let chain = vec![
            sample_leaf(
                CertSignatureAlgorithm::Composite,
                CertPurpose::Authentication,
                2,
            ),
            sample_intermediate(CertSignatureAlgorithm::MlDsa65, 2),
            sample_root(CertSignatureAlgorithm::MlDsa87, 2),
        ];

        // Rotating from MlDsa65 down to Composite without explicit downgrade allowance
        let mut policy = default_policy(CertPurpose::Authentication);
        policy.previous_leaf_algorithm = Some(CertSignatureAlgorithm::MlDsa65);
        let err = verify_cert_chain(&chain, &policy, 1_750_000_000).unwrap_err();
        assert!(matches!(err, PkiError::SilentPolicyDowngrade { .. }));

        // Rollback to an older policy generation
        policy.previous_leaf_algorithm = None;
        policy.min_policy_generation = 3;
        let rollback_err = verify_cert_chain(&chain, &policy, 1_750_000_000).unwrap_err();
        assert!(matches!(
            rollback_err,
            PkiError::PolicyRollbackDetected { .. }
        ));

        // Classical cert under HybridOrPostQuantum policy
        let classical_chain = vec![
            sample_leaf(
                CertSignatureAlgorithm::Ed25519,
                CertPurpose::Authentication,
                3,
            ),
            sample_intermediate(CertSignatureAlgorithm::MlDsa65, 3),
            sample_root(CertSignatureAlgorithm::MlDsa87, 3),
        ];
        let tier_err = verify_cert_chain(&classical_chain, &policy, 1_750_000_000).unwrap_err();
        assert!(matches!(
            tier_err,
            PkiError::AlgorithmPolicyViolation { .. }
        ));
    }

    #[test]
    fn observed_negotiation_detects_classical_fallback_without_secrets() {
        let fallback_obs = ObservedNegotiation {
            session_id: "sess-991".to_string(),
            configured_suite: CryptoSuiteId::DaisHybrid01,
            hybrid_capable: true,
            negotiated_suite: CryptoSuiteId::DaisClassical01,
            negotiated_cert_algorithm: Some(CertSignatureAlgorithm::Ed25519),
            confidence: EvidenceConfidence::Observed,
            peer_label: Some("pg-primary".to_string()),
        };

        assert!(fallback_obs.is_classical_fallback());
        let assessment = fallback_obs.assess();
        assert!(assessment.classical_fallback_detected);
        assert_eq!(assessment.severity, ObservationSeverity::Critical);
        assert_eq!(assessment.confidence, EvidenceConfidence::Observed);
        assert!(assessment.summary.contains("fallback=classical"));
        assert!(!assessment.summary.contains("BEGIN PRIVATE KEY"));
        assert!(!assessment.summary.contains("password"));
        assert!(matches!(
            fallback_obs.require_no_classical_fallback(),
            Err(PkiError::ClassicalFallbackDetected { .. })
        ));
    }

    #[test]
    fn observed_negotiation_allows_hybrid_and_detects_classical_cert_fallback() {
        let hybrid_ok = ObservedNegotiation {
            session_id: "sess-992".to_string(),
            configured_suite: CryptoSuiteId::DaisHybrid01,
            hybrid_capable: true,
            negotiated_suite: CryptoSuiteId::DaisHybrid01,
            negotiated_cert_algorithm: Some(CertSignatureAlgorithm::Composite),
            confidence: EvidenceConfidence::Observed,
            peer_label: None,
        };
        assert!(!hybrid_ok.is_classical_fallback());
        assert_eq!(hybrid_ok.assess().severity, ObservationSeverity::Normal);
        assert!(hybrid_ok.require_no_classical_fallback().is_ok());

        let cert_fallback = ObservedNegotiation {
            session_id: "sess-993".to_string(),
            configured_suite: CryptoSuiteId::DaisHybrid01,
            hybrid_capable: true,
            negotiated_suite: CryptoSuiteId::DaisHybrid01,
            negotiated_cert_algorithm: Some(CertSignatureAlgorithm::Rsa),
            confidence: EvidenceConfidence::Inferred,
            peer_label: None,
        };
        assert!(cert_fallback.is_classical_fallback());
        assert_eq!(
            cert_fallback.assess().severity,
            ObservationSeverity::Warning
        );
    }

    #[test]
    fn evidence_confidence_labels_and_runtime_verification() {
        assert_eq!(EvidenceConfidence::Configured.as_str(), "configured");
        assert_eq!(EvidenceConfidence::Observed.as_str(), "observed");
        assert_eq!(EvidenceConfidence::Inferred.as_str(), "inferred");
        assert_eq!(EvidenceConfidence::Unsupported.as_str(), "unsupported");
        assert_eq!(EvidenceConfidence::Unverified.as_str(), "unverified");
        assert!(EvidenceConfidence::Observed.is_runtime_verified());
        assert!(!EvidenceConfidence::Configured.is_runtime_verified());
        assert!(!EvidenceConfidence::Inferred.is_runtime_verified());
        assert!(!EvidenceConfidence::Unsupported.is_runtime_verified());
        assert!(!EvidenceConfidence::Unverified.is_runtime_verified());
    }
}
