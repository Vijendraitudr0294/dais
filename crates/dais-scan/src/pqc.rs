//! Post-quantum cryptography (PQC) vulnerability discovery (`V2-008`).
//!
//! Scans Rust, Python, JS/TS source files, dependency manifests/lockfiles, and
//! PEM certificates/keys for quantum-vulnerable cryptographic primitives and
//! classical-only TLS/JWT algorithms, returning redacted [`PqcFinding`] records.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::ScanError;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".next",
    "__pycache__",
    ".pytest_cache",
];

const MAX_SOURCE_BYTES: u64 = 1_048_576;
const MAX_LOCKFILE_BYTES: u64 = 4_194_304;
const MAX_SNIPPET_CHARS: usize = 120;

/// Quantum vulnerability classification for a discovered cryptographic primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumStatus {
    /// Broken by Shor's algorithm (RSA, ECC/ECDSA/ECDH, Ed25519/Ed448, DSA, classical DH).
    QuantumVulnerable,
    /// Weakened by Grover's algorithm or legacy transport (e.g., TLS 1.2 without PQC hybrid).
    QuantumWeakened,
    /// Generic key/certificate or multi-algorithm crypto library requiring configuration audit.
    NeedsReview,
    /// Post-quantum or approved hybrid PQC primitive.
    QuantumSafe,
}

/// Source language or artifact ecosystem of a scanned file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceEcosystem {
    /// Rust source or `Cargo.toml`.
    Rust,
    /// Python source or manifest (`requirements.txt`, `pyproject.toml`, etc.).
    Python,
    /// JavaScript / TypeScript source or `package.json`.
    JavaScriptTypeScript,
    /// Go source or `go.mod` / `go.sum`.
    Go,
    /// Java / Kotlin source or `pom.xml` / `build.gradle`.
    Java,
    /// C / C++ source or headers.
    Cpp,
    /// Dockerfile or container compose manifest.
    Docker,
    /// Kubernetes manifest or TLS Secret/Ingress YAML.
    Kubernetes,
    /// Dependency lockfile (`Cargo.lock`, `package-lock.json`, `poetry.lock`, etc.).
    Lockfile,
    /// PEM certificate, CSR, or key artifact.
    CertificatePem,
    /// Configuration or other text file.
    ConfigOrOther,
}

/// A single redacted PQC cryptographic discovery record (`V2-008`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcFinding {
    /// File path where the match occurred.
    pub path: PathBuf,
    /// 1-based line number.
    pub line: usize,
    /// Detected cryptographic algorithm, library, or PEM artifact.
    pub algorithm: String,
    /// Quantum vulnerability status.
    pub quantum_status: QuantumStatus,
    /// Recommended NIST PQC or hybrid replacement.
    pub recommended_replacement: String,
    /// Redacted single-line evidence snippet (never contains raw keys or credentials).
    pub evidence_snippet: String,
    /// Ecosystem of the scanned file.
    pub ecosystem: SourceEcosystem,
}

/// Aggregated counts for a set of [`PqcFinding`] records.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqcScanSummary {
    /// Total findings.
    pub total: usize,
    /// Count of `QuantumVulnerable` findings.
    pub quantum_vulnerable: usize,
    /// Count of `QuantumWeakened` findings.
    pub quantum_weakened: usize,
    /// Count of `NeedsReview` findings.
    pub needs_review: usize,
    /// Count of `QuantumSafe` findings.
    pub quantum_safe: usize,
    /// Counts grouped by algorithm name.
    pub by_algorithm: BTreeMap<String, usize>,
    /// Counts grouped by ecosystem.
    pub by_ecosystem: BTreeMap<SourceEcosystem, usize>,
}

struct PatternRule {
    needle: &'static str,
    case_sensitive: bool,
    word_bounded: bool,
    algorithm: &'static str,
    status: QuantumStatus,
    replacement: &'static str,
}

struct PemRule {
    header: &'static str,
    algorithm: &'static str,
    status: QuantumStatus,
    replacement: &'static str,
}

struct DepRule {
    package: &'static str,
    algorithm: &'static str,
    status: QuantumStatus,
    replacement: &'static str,
}

const PEM_RULES: &[PemRule] = &[
    PemRule {
        header: "-----BEGIN RSA PRIVATE KEY-----",
        algorithm: "RSA Private Key (PEM)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-DSA-65 (FIPS 204) or hybrid Ed25519+ML-DSA-65; rotate key",
    },
    PemRule {
        header: "-----BEGIN RSA PUBLIC KEY-----",
        algorithm: "RSA Public Key (PEM)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Replace with ML-DSA-65 (FIPS 204) / ML-KEM-768 (FIPS 203)",
    },
    PemRule {
        header: "-----BEGIN EC PRIVATE KEY-----",
        algorithm: "EC Private Key (PEM)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-DSA-65 (FIPS 204) / ML-KEM-768 (FIPS 203); rotate key",
    },
    PemRule {
        header: "-----BEGIN DSA PRIVATE KEY-----",
        algorithm: "DSA Private Key (PEM)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Replace DSA with ML-DSA-65 (FIPS 204); rotate key",
    },
    PemRule {
        header: "-----BEGIN OPENSSH PRIVATE KEY-----",
        algorithm: "OpenSSH Private Key (PEM)",
        status: QuantumStatus::NeedsReview,
        replacement: "Audit SSH key type; plan migration from RSA/ECDSA/Ed25519 to PQC-ready keys",
    },
    PemRule {
        header: "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        algorithm: "PKCS#8 Encrypted Private Key (PEM)",
        status: QuantumStatus::NeedsReview,
        replacement: "Inspect key OID; migrate RSA/EC/Ed25519 keys to ML-DSA-65 (FIPS 204)",
    },
    PemRule {
        header: "-----BEGIN PRIVATE KEY-----",
        algorithm: "PKCS#8 Private Key (PEM)",
        status: QuantumStatus::NeedsReview,
        replacement: "Inspect key OID; migrate RSA/EC/Ed25519 keys to ML-DSA-65 (FIPS 204)",
    },
    PemRule {
        header: "-----BEGIN PUBLIC KEY-----",
        algorithm: "SubjectPublicKeyInfo Public Key (PEM)",
        status: QuantumStatus::NeedsReview,
        replacement: "Inspect key OID; migrate RSA/EC/Ed25519 keys to ML-DSA-65 / ML-KEM-768",
    },
    PemRule {
        header: "-----BEGIN CERTIFICATE-----",
        algorithm: "X.509 Certificate (PEM)",
        status: QuantumStatus::NeedsReview,
        replacement: "Inspect certificate key/signature; plan migration to ML-DSA-65 (FIPS 204)",
    },
];

const TLS_JWT_RULES: &[PatternRule] = &[
    PatternRule {
        needle: "TLS_RSA_",
        case_sensitive: true,
        word_bounded: false,
        algorithm: "TLS_RSA",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Use TLS 1.3 with hybrid X25519MLKEM768 (FIPS 203)",
    },
    PatternRule {
        needle: "TLS_ECDHE_",
        case_sensitive: true,
        word_bounded: false,
        algorithm: "TLS_ECDHE",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Upgrade to hybrid X25519MLKEM768 (FIPS 203)",
    },
    PatternRule {
        needle: "ECDHE-RSA",
        case_sensitive: true,
        word_bounded: false,
        algorithm: "ECDHE-RSA",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Use TLS 1.3 with X25519MLKEM768 and ML-DSA-65 certificates",
    },
    PatternRule {
        needle: "ECDHE-ECDSA",
        case_sensitive: true,
        word_bounded: false,
        algorithm: "ECDHE-ECDSA",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Use TLS 1.3 with X25519MLKEM768 and ML-DSA-65 certificates",
    },
    PatternRule {
        needle: "TLS_DHE_",
        case_sensitive: true,
        word_bounded: false,
        algorithm: "TLS_DHE",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Use TLS 1.3 with hybrid X25519MLKEM768 (FIPS 203)",
    },
    PatternRule {
        needle: "TLSv1.0",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "TLSv1.0",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Upgrade immediately to TLS 1.3 with X25519MLKEM768",
    },
    PatternRule {
        needle: "TLSv1.1",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "TLSv1.1",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Upgrade immediately to TLS 1.3 with X25519MLKEM768",
    },
    PatternRule {
        needle: "TLSv1.2",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "TLSv1.2",
        status: QuantumStatus::QuantumWeakened,
        replacement: "Upgrade to TLS 1.3 with hybrid X25519MLKEM768",
    },
    PatternRule {
        needle: "RS256",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "JWT RS256",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate JWT signing to ML-DSA-65 (FIPS 204) / hybrid signature",
    },
    PatternRule {
        needle: "RS384",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "JWT RS384",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate JWT signing to ML-DSA-65 (FIPS 204) / hybrid signature",
    },
    PatternRule {
        needle: "RS512",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "JWT RS512",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate JWT signing to ML-DSA-87 (FIPS 204) / hybrid signature",
    },
    PatternRule {
        needle: "PS256",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "JWT PS256",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate JWT RSA-PSS signing to ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "PS384",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "JWT PS384",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate JWT RSA-PSS signing to ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "PS512",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "JWT PS512",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate JWT RSA-PSS signing to ML-DSA-87 (FIPS 204)",
    },
    PatternRule {
        needle: "ES256",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "JWT ES256",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate JWT ECDSA signing to ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "ES384",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "JWT ES384",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate JWT ECDSA signing to ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "ES512",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "JWT ES512",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate JWT ECDSA signing to ML-DSA-87 (FIPS 204)",
    },
    PatternRule {
        needle: "EdDSA",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "EdDSA",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to hybrid Ed25519 + ML-DSA-65 (FIPS 204)",
    },
];

const PRIMITIVE_RULES: &[PatternRule] = &[
    PatternRule {
        needle: "RSA",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "RSA",
        status: QuantumStatus::QuantumVulnerable,
        replacement:
            "Replace RSA KEM with ML-KEM-768 (FIPS 203) and signatures with ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "RsaPrivateKey",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "RSA",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Replace RSA with ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "RsaPublicKey",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "RSA",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Replace RSA with ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "ECDSA",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "ECDSA",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-DSA-65 (FIPS 204) or hybrid ECDSA+ML-DSA-65",
    },
    PatternRule {
        needle: "ECDH",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "ECDH",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to hybrid X25519MLKEM768 (FIPS 203)",
    },
    PatternRule {
        needle: "ECC",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "ECC",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate ECC to ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "Ed25519",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "Ed25519",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to hybrid Ed25519 + ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "Ed448",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "Ed448",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to hybrid Ed448 + ML-DSA-87 (FIPS 204)",
    },
    PatternRule {
        needle: "X25519",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "X25519",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Upgrade to hybrid X25519MLKEM768 (FIPS 203)",
    },
    PatternRule {
        needle: "X448",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "X448",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Upgrade to ML-KEM-1024 (FIPS 203)",
    },
    PatternRule {
        needle: "secp256r1",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "secp256r1 (P-256)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "secp384r1",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "secp384r1 (P-384)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204)",
    },
    PatternRule {
        needle: "secp256k1",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "secp256k1",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-DSA-65 (FIPS 204) where protocol allows",
    },
    PatternRule {
        needle: "prime256v1",
        case_sensitive: false,
        word_bounded: true,
        algorithm: "prime256v1 (P-256)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "P-256",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "NIST P-256",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204)",
    },
    PatternRule {
        needle: "P-384",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "NIST P-384",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204)",
    },
    PatternRule {
        needle: "P-521",
        case_sensitive: true,
        word_bounded: true,
        algorithm: "NIST P-521",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to ML-KEM-1024 (FIPS 203) / ML-DSA-87 (FIPS 204)",
    },
];

const RUST_DEP_RULES: &[DepRule] = &[
    DepRule {
        package: "ed25519-dalek",
        algorithm: "ed25519-dalek",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Pair with ml-dsa (FIPS 204) for hybrid Ed25519 + ML-DSA-65 signatures",
    },
    DepRule {
        package: "x25519-dalek",
        algorithm: "x25519-dalek",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to X25519MLKEM768 via aws-lc-rs or ml-kem (FIPS 203)",
    },
    DepRule {
        package: "ring",
        algorithm: "ring",
        status: QuantumStatus::NeedsReview,
        replacement:
            "Audit ring::signature/agreement usage; prefer aws-lc-rs with X25519MLKEM768 and ml-dsa",
    },
    DepRule {
        package: "rsa",
        algorithm: "rsa (Rust crate)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Replace rsa crate with ml-kem (FIPS 203) / ml-dsa (FIPS 204)",
    },
    DepRule {
        package: "ecdsa",
        algorithm: "ecdsa (Rust crate)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Replace with ml-dsa (FIPS 204) or hybrid signature",
    },
    DepRule {
        package: "p256",
        algorithm: "p256 (Rust crate)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Replace with ml-kem (FIPS 203) / ml-dsa (FIPS 204)",
    },
    DepRule {
        package: "p384",
        algorithm: "p384 (Rust crate)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Replace with ml-kem (FIPS 203) / ml-dsa (FIPS 204)",
    },
    DepRule {
        package: "k256",
        algorithm: "k256 (Rust crate)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate asymmetric operations to ml-dsa (FIPS 204) where supported",
    },
    DepRule {
        package: "jsonwebtoken",
        algorithm: "jsonwebtoken (Rust crate)",
        status: QuantumStatus::NeedsReview,
        replacement: "Audit JWT signing algorithms (RS*/ES*/EdDSA) for PQC migration",
    },
];

const PYTHON_DEP_RULES: &[DepRule] = &[
    DepRule {
        package: "cryptography",
        algorithm: "cryptography (Python)",
        status: QuantumStatus::NeedsReview,
        replacement: "Audit RSA/EC/Ed25519 calls; migrate to PQC-enabled OpenSSL/liboqs providers",
    },
    DepRule {
        package: "pycryptodome",
        algorithm: "pycryptodome (Python)",
        status: QuantumStatus::NeedsReview,
        replacement: "Audit Crypto.PublicKey RSA/ECC usage; migrate to ML-KEM / ML-DSA",
    },
    DepRule {
        package: "pycrypto",
        algorithm: "pycrypto (Python)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Remove unmaintained pycrypto; migrate to modern PQC-capable libraries",
    },
    DepRule {
        package: "pyjwt",
        algorithm: "PyJWT (Python)",
        status: QuantumStatus::NeedsReview,
        replacement: "Audit RS256/ES256/EdDSA JWT algorithms for PQC migration",
    },
    DepRule {
        package: "pynacl",
        algorithm: "PyNaCl (Python)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Plan hybrid migration from Ed25519/X25519 to ML-DSA-65 / ML-KEM-768",
    },
    DepRule {
        package: "paramiko",
        algorithm: "paramiko (Python)",
        status: QuantumStatus::NeedsReview,
        replacement:
            "Verify SSH key exchange/host keys; enable sntrup761x25519/ML-KEM where supported",
    },
    DepRule {
        package: "ecdsa",
        algorithm: "ecdsa (Python)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate ECDSA signing to ML-DSA-65 (FIPS 204)",
    },
    DepRule {
        package: "rsa",
        algorithm: "rsa (Python)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate RSA operations to ML-KEM-768 / ML-DSA-65",
    },
];

const JS_DEP_RULES: &[DepRule] = &[
    DepRule {
        package: "node-rsa",
        algorithm: "node-rsa (JS/TS)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Replace RSA encryption/signing with ML-KEM-768 / ML-DSA-65",
    },
    DepRule {
        package: "elliptic",
        algorithm: "elliptic (JS/TS)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate ECDSA/ECDH to ML-DSA-65 / ML-KEM-768",
    },
    DepRule {
        package: "tweetnacl",
        algorithm: "tweetnacl (JS/TS)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Plan hybrid migration from Ed25519/X25519 to ML-DSA-65 / ML-KEM-768",
    },
    DepRule {
        package: "libsodium-wrappers",
        algorithm: "libsodium-wrappers (JS/TS)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Plan hybrid migration from Ed25519/X25519 to ML-DSA-65 / ML-KEM-768",
    },
    DepRule {
        package: "@noble/ed25519",
        algorithm: "@noble/ed25519 (JS/TS)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Pair with @noble/post-quantum ML-DSA-65 for hybrid signatures",
    },
    DepRule {
        package: "@noble/secp256k1",
        algorithm: "@noble/secp256k1 (JS/TS)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate to @noble/post-quantum ML-DSA-65 where protocol allows",
    },
    DepRule {
        package: "@noble/curves",
        algorithm: "@noble/curves (JS/TS)",
        status: QuantumStatus::QuantumVulnerable,
        replacement: "Migrate ECC curves to @noble/post-quantum ML-KEM / ML-DSA",
    },
    DepRule {
        package: "jsonwebtoken",
        algorithm: "jsonwebtoken (JS/TS)",
        status: QuantumStatus::NeedsReview,
        replacement: "Audit JWT signing algorithms (RS256/ES256/PS256) for PQC migration",
    },
    DepRule {
        package: "jose",
        algorithm: "jose (JS/TS)",
        status: QuantumStatus::NeedsReview,
        replacement: "Audit JOSE/JWK algorithms (RSA/EC/OKP) for PQC migration",
    },
    DepRule {
        package: "node-forge",
        algorithm: "node-forge (JS/TS)",
        status: QuantumStatus::NeedsReview,
        replacement: "Audit RSA/PKI usage; migrate to ML-KEM / ML-DSA",
    },
];

/// Recursively scans `root` for quantum-vulnerable cryptographic primitives,
/// classical-only TLS/JWT configurations, dependencies, and PEM artifacts (`V2-008`).
///
/// # Errors
/// Returns [`ScanError::Io`] if `root` cannot be read.
pub fn scan_pqc_workspace(root: &Path) -> Result<Vec<PqcFinding>, ScanError> {
    if !root.exists() {
        return Err(ScanError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("scan root does not exist: {}", root.display()),
        )));
    }
    let mut findings = Vec::new();
    scan_dir_recursive(root, &mut findings)?;
    Ok(findings)
}

/// Aggregates counts by quantum status, algorithm, and ecosystem.
#[must_use]
pub fn summarize_pqc_findings(findings: &[PqcFinding]) -> PqcScanSummary {
    let mut summary = PqcScanSummary {
        total: findings.len(),
        ..Default::default()
    };
    for f in findings {
        match f.quantum_status {
            QuantumStatus::QuantumVulnerable => summary.quantum_vulnerable += 1,
            QuantumStatus::QuantumWeakened => summary.quantum_weakened += 1,
            QuantumStatus::NeedsReview => summary.needs_review += 1,
            QuantumStatus::QuantumSafe => summary.quantum_safe += 1,
        }
        *summary.by_algorithm.entry(f.algorithm.clone()).or_insert(0) += 1;
        *summary.by_ecosystem.entry(f.ecosystem).or_insert(0) += 1;
    }
    summary
}

fn scan_dir_recursive(dir: &Path, findings: &mut Vec<PqcFinding>) -> Result<(), ScanError> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };

    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();

        if path.is_dir() {
            if SKIP_DIRS.contains(&name.as_ref()) {
                continue;
            }
            scan_dir_recursive(&path, findings)?;
        } else if path.is_file() && should_scan_file(&path) {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let max_bytes = if is_lockfile(&path) {
                MAX_LOCKFILE_BYTES
            } else {
                MAX_SOURCE_BYTES
            };
            if meta.len() > max_bytes {
                continue;
            }
            let Ok(contents) = fs::read_to_string(&path) else {
                continue;
            };
            scan_pqc_text(&path, &contents, findings);
        }
    }
    Ok(())
}

/// Determines the [`SourceEcosystem`] for a file path.
#[must_use]
pub fn detect_ecosystem(path: &Path) -> SourceEcosystem {
    if is_lockfile(path) {
        return SourceEcosystem::Lockfile;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if name == "Cargo.toml" || ext == "rs" {
        return SourceEcosystem::Rust;
    }
    if name == "pyproject.toml"
        || name == "setup.py"
        || name == "setup.cfg"
        || name == "Pipfile"
        || (name.starts_with("requirements") && ext == "txt")
        || ext == "py"
    {
        return SourceEcosystem::Python;
    }
    if name == "package.json" || matches!(ext.as_str(), "js" | "ts" | "jsx" | "tsx" | "mjs" | "cjs")
    {
        return SourceEcosystem::JavaScriptTypeScript;
    }
    if name == "go.mod" || ext == "go" {
        return SourceEcosystem::Go;
    }
    if name == "pom.xml"
        || name.starts_with("build.gradle")
        || matches!(ext.as_str(), "java" | "kt")
    {
        return SourceEcosystem::Java;
    }
    if matches!(ext.as_str(), "c" | "cc" | "cpp" | "cxx" | "h" | "hpp") {
        return SourceEcosystem::Cpp;
    }
    if name == "Dockerfile" || name.starts_with("Dockerfile.") || name.starts_with("docker-compose")
    {
        return SourceEcosystem::Docker;
    }
    if matches!(ext.as_str(), "yaml" | "yml")
        && path.to_string_lossy().to_ascii_lowercase().contains("k8s")
    {
        return SourceEcosystem::Kubernetes;
    }
    if matches!(ext.as_str(), "pem" | "crt" | "cer" | "key" | "pub" | "csr") {
        return SourceEcosystem::CertificatePem;
    }
    SourceEcosystem::ConfigOrOther
}

fn is_lockfile(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    matches!(
        name,
        "Cargo.lock"
            | "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "poetry.lock"
            | "Pipfile.lock"
            | "uv.lock"
            | "pdm.lock"
            | "go.sum"
    )
}

fn should_scan_file(path: &Path) -> bool {
    if is_lockfile(path) {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if matches!(
        name,
        "Cargo.toml"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "Pipfile"
            | "package.json"
            | "go.mod"
            | "pom.xml"
            | "Dockerfile"
    ) || name.starts_with("Dockerfile.")
        || name.starts_with("docker-compose")
        || name.starts_with("build.gradle")
        || (name.starts_with("requirements") && name.ends_with(".txt"))
        || name.starts_with(".env")
    {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "rs" | "py"
            | "js"
            | "ts"
            | "jsx"
            | "tsx"
            | "mjs"
            | "cjs"
            | "go"
            | "java"
            | "kt"
            | "c"
            | "cc"
            | "cpp"
            | "cxx"
            | "h"
            | "hpp"
            | "pem"
            | "crt"
            | "cer"
            | "key"
            | "pub"
            | "csr"
            | "toml"
            | "yaml"
            | "yml"
            | "json"
            | "conf"
            | "cfg"
            | "ini"
            | "env"
    )
}

/// Scans an in-memory text buffer for quantum-vulnerable cryptographic primitives (`V2-008`).
pub fn scan_pqc_text(path: &Path, contents: &str, findings: &mut Vec<PqcFinding>) {
    let ecosystem = detect_ecosystem(path);
    let is_manifest_or_lock = is_manifest_or_lockfile(path);

    for (idx, raw_line) in contents.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let mut seen_algs: HashSet<&'static str> = HashSet::new();

        // 1. PEM headers take precedence; never emit base64 body or duplicate generic findings.
        if let Some(pem_rule) = match_pem_rule(trimmed) {
            findings.push(PqcFinding {
                path: path.to_path_buf(),
                line: line_no,
                algorithm: pem_rule.algorithm.to_string(),
                quantum_status: pem_rule.status,
                recommended_replacement: pem_rule.replacement.to_string(),
                evidence_snippet: pem_rule.header.to_string(),
                ecosystem,
            });
            continue;
        }

        // Skip PEM footer markers and raw base64 lines in cert/key files.
        if trimmed.starts_with("-----END ")
            || (ecosystem == SourceEcosystem::CertificatePem && is_likely_pem_body(trimmed))
        {
            continue;
        }

        // 2. Dependency / lockfile / import rules.
        scan_dependency_rules(
            path,
            line_no,
            trimmed,
            ecosystem,
            is_manifest_or_lock,
            &mut seen_algs,
            findings,
        );

        // 3. Classical TLS & JWT algorithms.
        scan_pattern_rules(
            path,
            line_no,
            trimmed,
            ecosystem,
            TLS_JWT_RULES,
            &mut seen_algs,
            findings,
        );

        // 4. General quantum-vulnerable primitives (skip in lockfiles to avoid noisy package hashes/descriptions).
        if ecosystem != SourceEcosystem::Lockfile {
            scan_pattern_rules(
                path,
                line_no,
                trimmed,
                ecosystem,
                PRIMITIVE_RULES,
                &mut seen_algs,
                findings,
            );
            scan_ecosystem_specific_code_patterns(
                path,
                line_no,
                trimmed,
                ecosystem,
                &mut seen_algs,
                findings,
            );
        }
    }
}

fn is_manifest_or_lockfile(path: &Path) -> bool {
    if is_lockfile(path) {
        return true;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    matches!(
        name,
        "Cargo.toml" | "pyproject.toml" | "setup.py" | "setup.cfg" | "Pipfile" | "package.json"
    ) || (name.starts_with("requirements") && name.ends_with(".txt"))
}

fn match_pem_rule(line: &str) -> Option<&'static PemRule> {
    PEM_RULES.iter().find(|rule| line.contains(rule.header))
}

fn is_likely_pem_body(trimmed: &str) -> bool {
    trimmed.len() >= 32
        && !trimmed.contains(' ')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
}

fn scan_dependency_rules(
    path: &Path,
    line_no: usize,
    trimmed: &str,
    ecosystem: SourceEcosystem,
    is_manifest_or_lock: bool,
    seen_algs: &mut HashSet<&'static str>,
    findings: &mut Vec<PqcFinding>,
) {
    let snippet = redact_evidence(trimmed);

    // Rust crates (in Cargo.toml, Cargo.lock, or .rs imports).
    if ecosystem == SourceEcosystem::Rust || ecosystem == SourceEcosystem::Lockfile {
        for rule in RUST_DEP_RULES {
            if matches_rust_dep(trimmed, rule.package, is_manifest_or_lock)
                && seen_algs.insert(rule.algorithm)
            {
                findings.push(PqcFinding {
                    path: path.to_path_buf(),
                    line: line_no,
                    algorithm: rule.algorithm.to_string(),
                    quantum_status: rule.status,
                    recommended_replacement: rule.replacement.to_string(),
                    evidence_snippet: snippet.clone(),
                    ecosystem,
                });
            }
        }
    }

    // Python packages (in Python manifests/lockfiles or `import`/`from` statements).
    if ecosystem == SourceEcosystem::Python || ecosystem == SourceEcosystem::Lockfile {
        for rule in PYTHON_DEP_RULES {
            if matches_python_dep(trimmed, rule.package, is_manifest_or_lock)
                && seen_algs.insert(rule.algorithm)
            {
                findings.push(PqcFinding {
                    path: path.to_path_buf(),
                    line: line_no,
                    algorithm: rule.algorithm.to_string(),
                    quantum_status: rule.status,
                    recommended_replacement: rule.replacement.to_string(),
                    evidence_snippet: snippet.clone(),
                    ecosystem,
                });
            }
        }
    }

    // JS/TS packages (in package.json, JS lockfiles, or `import`/`require`).
    if ecosystem == SourceEcosystem::JavaScriptTypeScript || ecosystem == SourceEcosystem::Lockfile
    {
        for rule in JS_DEP_RULES {
            if matches_js_dep(trimmed, rule.package, is_manifest_or_lock)
                && seen_algs.insert(rule.algorithm)
            {
                findings.push(PqcFinding {
                    path: path.to_path_buf(),
                    line: line_no,
                    algorithm: rule.algorithm.to_string(),
                    quantum_status: rule.status,
                    recommended_replacement: rule.replacement.to_string(),
                    evidence_snippet: snippet.clone(),
                    ecosystem,
                });
            }
        }
    }
}

fn scan_pattern_rules(
    path: &Path,
    line_no: usize,
    trimmed: &str,
    ecosystem: SourceEcosystem,
    rules: &[PatternRule],
    seen_algs: &mut HashSet<&'static str>,
    findings: &mut Vec<PqcFinding>,
) {
    let snippet = redact_evidence(trimmed);
    for rule in rules {
        // Do not flag hybrid PQC X25519MLKEM768 as classical-only X25519.
        if rule.algorithm == "X25519" && contains_ci(trimmed, "X25519MLKEM768") {
            continue;
        }
        // Do not emit duplicate generic Ed25519/RSA/ECDSA if crate-specific finding already recorded on this line.
        if rule.algorithm == "Ed25519"
            && (seen_algs.contains("ed25519-dalek") || seen_algs.contains("@noble/ed25519 (JS/TS)"))
        {
            continue;
        }

        let matched = if rule.word_bounded {
            contains_word(trimmed, rule.needle, rule.case_sensitive)
        } else if rule.case_sensitive {
            trimmed.contains(rule.needle)
        } else {
            contains_ci(trimmed, rule.needle)
        };

        if matched && seen_algs.insert(rule.algorithm) {
            findings.push(PqcFinding {
                path: path.to_path_buf(),
                line: line_no,
                algorithm: rule.algorithm.to_string(),
                quantum_status: rule.status,
                recommended_replacement: rule.replacement.to_string(),
                evidence_snippet: snippet.clone(),
                ecosystem,
            });
        }
    }
}

fn scan_ecosystem_specific_code_patterns(
    path: &Path,
    line_no: usize,
    trimmed: &str,
    ecosystem: SourceEcosystem,
    seen_algs: &mut HashSet<&'static str>,
    findings: &mut Vec<PqcFinding>,
) {
    let snippet = redact_evidence(trimmed);

    // Node.js `crypto.generateKeyPair('rsa' | 'ec' | 'ed25519' | 'x25519', ...)`
    if ecosystem == SourceEcosystem::JavaScriptTypeScript
        && (trimmed.contains("generateKeyPair(") || trimmed.contains("generateKeyPairSync("))
    {
        for (needle, alg) in [
            ("'rsa'", "RSA"),
            ("\"rsa\"", "RSA"),
            ("'ec'", "ECC"),
            ("\"ec\"", "ECC"),
        ] {
            if trimmed.contains(needle) && seen_algs.insert(alg) {
                findings.push(PqcFinding {
                    path: path.to_path_buf(),
                    line: line_no,
                    algorithm: alg.to_string(),
                    quantum_status: QuantumStatus::QuantumVulnerable,
                    recommended_replacement:
                        "Migrate key generation to ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204)"
                            .to_string(),
                    evidence_snippet: snippet.clone(),
                    ecosystem,
                });
            }
        }
    }

    // Python `Crypto.PublicKey.RSA` / `Crypto.PublicKey.ECC`
    if ecosystem == SourceEcosystem::Python && trimmed.contains("Crypto.PublicKey.ECC") {
        let alg = "ECC";
        if seen_algs.insert(alg) {
            findings.push(PqcFinding {
                path: path.to_path_buf(),
                line: line_no,
                algorithm: alg.to_string(),
                quantum_status: QuantumStatus::QuantumVulnerable,
                recommended_replacement:
                    "Migrate ECC to ML-KEM-768 (FIPS 203) / ML-DSA-65 (FIPS 204)".to_string(),
                evidence_snippet: snippet.clone(),
                ecosystem,
            });
        }
    }

    // Go / Java / C++ / Docker / Kubernetes cryptographic patterns
    let extra_rules: &[(&str, &str, &str)] = match ecosystem {
        SourceEcosystem::Go => &[
            (
                "crypto/rsa",
                "Go crypto/rsa",
                "Migrate RSA to ML-KEM-768 / ML-DSA-65",
            ),
            (
                "crypto/ecdsa",
                "Go crypto/ecdsa",
                "Migrate ECDSA to ML-DSA-65 (FIPS 204)",
            ),
            (
                "crypto/elliptic",
                "Go crypto/elliptic",
                "Migrate ECC to X25519MLKEM768 / ML-DSA-65",
            ),
            (
                "x/crypto/ed25519",
                "Go Ed25519",
                "Pair Ed25519 with ML-DSA-65",
            ),
        ],
        SourceEcosystem::Java => &[
            (
                "KeyPairGenerator.getInstance(\"RSA\")",
                "Java RSA",
                "Migrate JCA RSA to ML-KEM / ML-DSA",
            ),
            (
                "SHA256withRSA",
                "Java SHA256withRSA",
                "Migrate to ML-DSA-65 (FIPS 204)",
            ),
            (
                "SHA256withECDSA",
                "Java SHA256withECDSA",
                "Migrate to ML-DSA-65 (FIPS 204)",
            ),
        ],
        SourceEcosystem::Cpp => &[
            (
                "EVP_PKEY_RSA",
                "OpenSSL EVP_PKEY_RSA",
                "Migrate OpenSSL RSA to OQS/AWS-LC ML-KEM/ML-DSA",
            ),
            (
                "EC_KEY_new",
                "OpenSSL EC_KEY",
                "Migrate OpenSSL ECC to X25519MLKEM768 / ML-DSA-65",
            ),
        ],
        SourceEcosystem::Docker | SourceEcosystem::Kubernetes => &[
            (
                "kubernetes.io/tls",
                "Kubernetes TLS Secret",
                "Audit Ingress/Gateway cert for ML-DSA / composite PQC",
            ),
            (
                "ssl_protocols",
                "Classical TLS config",
                "Enforce TLS 1.3 with X25519MLKEM768",
            ),
        ],
        _ => &[],
    };
    for &(needle, alg, replacement) in extra_rules {
        if trimmed.contains(needle) && seen_algs.insert(alg) {
            findings.push(PqcFinding {
                path: path.to_path_buf(),
                line: line_no,
                algorithm: alg.to_string(),
                quantum_status: QuantumStatus::QuantumVulnerable,
                recommended_replacement: replacement.to_string(),
                evidence_snippet: snippet.clone(),
                ecosystem,
            });
        }
    }
}

fn matches_rust_dep(line: &str, pkg: &str, is_manifest_or_lock: bool) -> bool {
    let ident = pkg.replace('-', "_");
    if is_manifest_or_lock {
        // Cargo.toml: `ring = ...`, `ed25519-dalek.workspace = true`
        // Cargo.lock: `name = "ring"`, `name = "ed25519-dalek"`
        let quoted = format!("\"{pkg}\"");
        return line.contains(&quoted)
            || starts_with_package_key(line, pkg)
            || starts_with_package_key(line, &ident);
    }
    // Rust source: `use ring::`, `ring::signature::`, `use ed25519_dalek::`
    contains_path_prefix(line, &ident, "::")
}

fn matches_python_dep(line: &str, pkg: &str, is_manifest_or_lock: bool) -> bool {
    let lower = line.to_ascii_lowercase();
    let pkg_lower = pkg.to_ascii_lowercase();
    if is_manifest_or_lock {
        // requirements.txt / pyproject.toml / poetry.lock / uv.lock
        let quoted = format!("\"{pkg_lower}\"");
        let single_quoted = format!("'{pkg_lower}'");
        return lower.contains(&quoted)
            || lower.contains(&single_quoted)
            || starts_with_requirement(&lower, &pkg_lower);
    }
    // Python source: `import cryptography`, `from cryptography.hazmat...`, `import jwt` (pyjwt)
    contains_python_import(&lower, &pkg_lower)
}

fn matches_js_dep(line: &str, pkg: &str, is_manifest_or_lock: bool) -> bool {
    if is_manifest_or_lock {
        let quoted = format!("\"{pkg}\"");
        let node_mod = format!("node_modules/{pkg}\"");
        let yarn_prefix = format!("{pkg}@");
        let pnpm_prefix = format!("/{pkg}@");
        return line.contains(&quoted)
            || line.contains(&node_mod)
            || line.starts_with(&yarn_prefix)
            || line.contains(&pnpm_prefix)
            || starts_with_package_key(line, pkg);
    }
    // JS/TS source: `from 'jsonwebtoken'`, `require("node-rsa")`
    let single = format!("'{pkg}'");
    let double = format!("\"{pkg}\"");
    line.contains(&single) || line.contains(&double)
}

fn starts_with_package_key(line: &str, pkg: &str) -> bool {
    let Some(rest) = line.strip_prefix(pkg) else {
        return false;
    };
    rest.starts_with(' ') || rest.starts_with('=') || rest.starts_with('.') || rest.starts_with(':')
}

fn starts_with_requirement(lower_line: &str, pkg_lower: &str) -> bool {
    let Some(rest) = lower_line.strip_prefix(pkg_lower) else {
        return false;
    };
    rest.is_empty()
        || rest.starts_with("==")
        || rest.starts_with(">=")
        || rest.starts_with("<=")
        || rest.starts_with("~=")
        || rest.starts_with("!=")
        || rest.starts_with('[')
        || rest.starts_with(' ')
        || rest.starts_with(';')
}

fn contains_python_import(lower_line: &str, pkg_lower: &str) -> bool {
    let import_pat = format!("import {pkg_lower}");
    let from_pat = format!("from {pkg_lower}");
    has_bounded_prefix(lower_line, &import_pat) || has_bounded_prefix(lower_line, &from_pat)
}

fn has_bounded_prefix(haystack: &str, prefix: &str) -> bool {
    let Some(pos) = haystack.find(prefix) else {
        return false;
    };
    let after = &haystack[pos + prefix.len()..];
    after.is_empty() || after.starts_with(|c: char| !c.is_ascii_alphanumeric() && c != '_')
}

fn contains_path_prefix(line: &str, ident: &str, sep: &str) -> bool {
    let pat = format!("{ident}{sep}");
    let mut search_from = 0;
    while let Some(rel) = line[search_from..].find(&pat) {
        let abs = search_from + rel;
        let before_ok = abs == 0
            || !line[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if before_ok {
            return true;
        }
        search_from = abs + pat.len();
    }
    false
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

fn contains_word(haystack: &str, needle: &str, case_sensitive: bool) -> bool {
    let (h_buf, n_buf);
    let (h, n): (&str, &str) = if case_sensitive {
        (haystack, needle)
    } else {
        h_buf = haystack.to_ascii_lowercase();
        n_buf = needle.to_ascii_lowercase();
        (&h_buf, &n_buf)
    };

    let mut offset = 0;
    while let Some(rel) = h[offset..].find(n) {
        let start = offset + rel;
        let end = start + n.len();
        let before_ok = start == 0 || !h[..start].chars().next_back().is_some_and(is_ident_char);
        let after_ok = end == h.len() || !h[end..].chars().next().is_some_and(is_ident_char);
        if before_ok && after_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
}

/// Redacts any secret-like values or PEM material from an evidence snippet and truncates it.
fn redact_evidence(line: &str) -> String {
    if line.contains("-----BEGIN ") {
        if let Some(start) = line.find("-----BEGIN ") {
            if let Some(end_rel) = line[start..].find("-----") {
                let after_begin = start + end_rel + 5;
                if let Some(close_rel) = line[after_begin..].find("-----") {
                    return line[start..after_begin + close_rel + 5].to_string();
                }
            }
        }
        return "-----BEGIN [REDACTED]-----".to_string();
    }

    let mut sanitized = line.to_string();

    // Redact common secret prefixes or credential assignments if present on the same line.
    for prefix in [
        "AKIA",
        "ASIA",
        "ghp_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "sk_live_",
        "rk_live_",
        "napi_",
        "sbp_",
    ] {
        if let Some(pos) = sanitized.find(prefix) {
            let keep = (pos + prefix.len() + 2).min(sanitized.len());
            sanitized.replace_range(keep.., "***");
        }
    }

    // Redact `key = "..."` / `secret: "..."` / `token="..."` literals.
    for marker in ["password", "secret", "private_key", "api_key", "token"] {
        if contains_ci(&sanitized, marker) {
            if let Some(eq_pos) = sanitized.find(['=', ':']) {
                let val_part = sanitized[eq_pos + 1..].trim();
                if val_part.starts_with('"') || val_part.starts_with('\'') {
                    sanitized.replace_range(eq_pos + 1.., " \"[REDACTED]\"");
                }
            }
        }
    }

    let char_count = sanitized.chars().count();
    if char_count > MAX_SNIPPET_CHARS {
        let truncated: String = sanitized.chars().take(MAX_SNIPPET_CHARS).collect();
        format!("{truncated}...")
    } else {
        sanitized
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_rust_pqc_vulnerabilities_and_ignores_hybrid_pqc() {
        let src = r#"
use ed25519_dalek::{SigningKey, VerifyingKey};
use ring::signature;
use rsa::RsaPrivateKey;
// Hybrid PQC group should NOT be flagged as classical-only:
const GROUP: &str = "X25519MLKEM768";
const OLD_GROUP: &str = "X25519";
"#;
        let mut findings = Vec::new();
        scan_pqc_text(Path::new("src/auth.rs"), src, &mut findings);

        let algs: Vec<&str> = findings.iter().map(|f| f.algorithm.as_str()).collect();
        assert!(algs.contains(&"ed25519-dalek"), "got: {algs:?}");
        assert!(algs.contains(&"ring"), "got: {algs:?}");
        assert!(algs.contains(&"RSA"), "got: {algs:?}");
        assert!(algs.contains(&"X25519"), "got: {algs:?}");
        assert_eq!(
            findings.iter().filter(|f| f.algorithm == "X25519").count(),
            1,
            "X25519MLKEM768 must not trigger classical X25519 finding"
        );
        assert!(findings
            .iter()
            .all(|f| f.ecosystem == SourceEcosystem::Rust));
    }

    #[test]
    fn detects_python_and_js_crypto_and_jwt_tls_algs() {
        let py = r#"
from cryptography.hazmat.primitives.asymmetric import rsa, ec
import jwt
token = jwt.encode(payload, key, algorithm="RS256")
curve = ec.SECP256R1()
"#;
        let mut py_findings = Vec::new();
        scan_pqc_text(Path::new("app/tokens.py"), py, &mut py_findings);
        let py_algs: Vec<&str> = py_findings.iter().map(|f| f.algorithm.as_str()).collect();
        assert!(
            py_algs.contains(&"cryptography (Python)"),
            "got: {py_algs:?}"
        );
        assert!(py_algs.contains(&"JWT RS256"), "got: {py_algs:?}");
        assert!(py_algs.contains(&"secp256r1 (P-256)"), "got: {py_algs:?}");

        let ts = r#"
import jwt from 'jsonwebtoken';
import { generateKeyPairSync } from 'crypto';
const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const sig = jwt.sign(data, privateKey, { algorithm: 'ES256' });
const tls = 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384';
"#;
        let mut ts_findings = Vec::new();
        scan_pqc_text(Path::new("src/jwt.ts"), ts, &mut ts_findings);
        let ts_algs: Vec<&str> = ts_findings.iter().map(|f| f.algorithm.as_str()).collect();
        assert!(
            ts_algs.contains(&"jsonwebtoken (JS/TS)"),
            "got: {ts_algs:?}"
        );
        assert!(ts_algs.contains(&"RSA"), "got: {ts_algs:?}");
        assert!(ts_algs.contains(&"JWT ES256"), "got: {ts_algs:?}");
        assert!(ts_algs.contains(&"TLS_ECDHE"), "got: {ts_algs:?}");
    }

    #[test]
    fn detects_lockfile_dependencies_without_false_positives_on_substring_words() {
        let cargo_lock = r#"
[[package]]
name = "ed25519-dalek"
version = "2.1.1"

[[package]]
name = "ring"
version = "0.17.8"

[[package]]
name = "monitoring-string-helper"
version = "0.1.0"
"#;
        let mut findings = Vec::new();
        scan_pqc_text(Path::new("Cargo.lock"), cargo_lock, &mut findings);
        let algs: Vec<&str> = findings.iter().map(|f| f.algorithm.as_str()).collect();
        assert_eq!(algs, vec!["ed25519-dalek", "ring"]);
        assert!(findings
            .iter()
            .all(|f| f.ecosystem == SourceEcosystem::Lockfile));

        let pkg_lock = r#"
{
  "packages": {
    "node_modules/jsonwebtoken": { "version": "9.0.2" },
    "node_modules/elliptic": { "version": "6.5.4" }
  }
}
"#;
        let mut js_lock_findings = Vec::new();
        scan_pqc_text(
            Path::new("package-lock.json"),
            pkg_lock,
            &mut js_lock_findings,
        );
        let js_algs: Vec<&str> = js_lock_findings
            .iter()
            .map(|f| f.algorithm.as_str())
            .collect();
        assert!(js_algs.contains(&"jsonwebtoken (JS/TS)"));
        assert!(js_algs.contains(&"elliptic (JS/TS)"));
    }

    #[test]
    fn detects_pem_keys_and_certs_and_redacts_secrets() {
        let pem = "\
-----BEGIN RSA PRIVATE KEY-----\n\
MIIEowIBAAKCAQEAfakeBase64KeyMaterialNotReal0000000000000000000000\n\
-----END RSA PRIVATE KEY-----\n\
-----BEGIN CERTIFICATE-----\n\
MIIBkTCB+wIJfakeCertMaterialNotReal0000000000000000000000000000000\n\
-----END CERTIFICATE-----\n";
        let mut findings = Vec::new();
        scan_pqc_text(Path::new("certs/server.pem"), pem, &mut findings);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].algorithm, "RSA Private Key (PEM)");
        assert_eq!(findings[0].quantum_status, QuantumStatus::QuantumVulnerable);
        assert_eq!(
            findings[0].evidence_snippet,
            "-----BEGIN RSA PRIVATE KEY-----"
        );
        assert_eq!(findings[1].algorithm, "X.509 Certificate (PEM)");
        assert_eq!(findings[1].quantum_status, QuantumStatus::NeedsReview);

        for f in &findings {
            assert!(!f.evidence_snippet.contains("fakeBase64KeyMaterial"));
            assert!(!f.evidence_snippet.contains("fakeCertMaterial"));
        }

        // Ensure secret assignments on lines with crypto algs are redacted.
        let line_with_secret = r#"const rsa_secret = "super-fake-secret-value-not-real"; // RSA"#;
        let mut sec_findings = Vec::new();
        scan_pqc_text(
            Path::new("src/config.ts"),
            line_with_secret,
            &mut sec_findings,
        );
        assert_eq!(sec_findings.len(), 1);
        assert!(!sec_findings[0]
            .evidence_snippet
            .contains("super-fake-secret-value-not-real"));
        assert!(sec_findings[0].evidence_snippet.contains("[REDACTED]"));
    }

    #[test]
    fn avoids_english_substring_false_positives_and_scans_workspace_dir() {
        let prose = "const msg = 'rehearsal traversal universal success during monitoring';";
        let mut prose_findings = Vec::new();
        scan_pqc_text(Path::new("src/app.rs"), prose, &mut prose_findings);
        assert!(
            prose_findings.is_empty(),
            "unexpected findings: {prose_findings:?}"
        );

        let dir = std::env::temp_dir().join(format!("dais-pqc-scan-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::create_dir_all(dir.join("target")).unwrap();

        fs::write(
            dir.join("Cargo.toml"),
            "[dependencies]\ned25519-dalek = \"2\"\n",
        )
        .unwrap();
        fs::write(dir.join("target/ignored.rs"), "use rsa::RsaPrivateKey;\n").unwrap();

        let findings = scan_pqc_workspace(&dir).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].algorithm, "ed25519-dalek");

        let summary = summarize_pqc_findings(&findings);
        assert_eq!(summary.total, 1);
        assert_eq!(summary.quantum_vulnerable, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scans_go_java_cpp_docker_and_k8s_artifacts() {
        let mut go_f = Vec::new();
        scan_pqc_text(
            Path::new("cmd/server.go"),
            "import \"crypto/ecdsa\"",
            &mut go_f,
        );
        assert!(go_f
            .iter()
            .any(|f| f.ecosystem == SourceEcosystem::Go && f.algorithm == "Go crypto/ecdsa"));

        let mut java_f = Vec::new();
        scan_pqc_text(
            Path::new("src/Sign.java"),
            "Signature.getInstance(\"SHA256withECDSA\");",
            &mut java_f,
        );
        assert!(
            java_f
                .iter()
                .any(|f| f.ecosystem == SourceEcosystem::Java
                    && f.algorithm == "Java SHA256withECDSA")
        );

        let mut cpp_f = Vec::new();
        scan_pqc_text(
            Path::new("crypto.cpp"),
            "EC_KEY *k = EC_KEY_new();",
            &mut cpp_f,
        );
        assert!(cpp_f
            .iter()
            .any(|f| f.ecosystem == SourceEcosystem::Cpp && f.algorithm == "OpenSSL EC_KEY"));

        let mut k8s_f = Vec::new();
        scan_pqc_text(
            Path::new("deploy/k8s/tls-secret.yaml"),
            "type: kubernetes.io/tls",
            &mut k8s_f,
        );
        assert!(k8s_f
            .iter()
            .any(|f| f.ecosystem == SourceEcosystem::Kubernetes
                && f.algorithm == "Kubernetes TLS Secret"));
    }
}
