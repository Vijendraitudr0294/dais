//! CLI handlers for PQC scanning, CycloneDX CBOM generation, and HNDL risk assessment.

use std::env;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use dais_cbom::{CbomAsset, CbomDocument, CryptoPurpose, QuantumStatus as CbomQuantumStatus};
use dais_risk::{assess_hndl, DataSensitivity, HndlInput, MigrationPriority, NetworkExposure};
use dais_scan::pqc::{
    scan_pqc_workspace, summarize_pqc_findings, PqcFinding, QuantumStatus as ScanQuantumStatus,
    SourceEcosystem,
};

/// Runs `dais scan --pqc [path]` and prints plain, readable findings and summary.
pub(crate) fn run_pqc_scan(path: &Path) -> Result<(), String> {
    let findings = scan_pqc_workspace(path).map_err(|e| e.to_string())?;
    let output = format_pqc_scan_report(path, &findings);
    println!("{output}");
    Ok(())
}

/// Runs `dais cbom generate [--path <dir>] [--format cyclonedx|json]`.
pub(crate) fn run_cbom(args: &[String]) -> Result<(), String> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Err("usage: dais cbom generate [--path <dir>] [--format cyclonedx|json]".into());
    };
    if subcommand != "generate" {
        return Err(format!(
            "unknown cbom subcommand '{subcommand}'; expected 'generate'"
        ));
    }

    let (path, _format) = parse_cbom_generate_args(&args[1..])?;
    let json = generate_cbom_json(&path)?;
    println!("{json}");
    Ok(())
}

/// Runs `dais risk assess [--path <dir>] [--sensitivity ...] [--years <u32>] [--exposure ...]`.
pub(crate) fn run_risk(args: &[String]) -> Result<(), String> {
    let Some(subcommand) = args.first().map(String::as_str) else {
        return Err(
            "usage: dais risk assess [--path <dir>] [--sensitivity public|internal|confidential|high|critical] [--years <u32>] [--exposure isolated|private|public]"
                .into(),
        );
    };
    if subcommand != "assess" {
        return Err(format!(
            "unknown risk subcommand '{subcommand}'; expected 'assess'"
        ));
    }

    let opts = parse_risk_assess_args(&args[1..])?;
    let findings = scan_pqc_workspace(&opts.path).map_err(|e| e.to_string())?;
    let report = format_risk_assessment_report(&opts, &findings);
    println!("{report}");
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CbomFormat {
    CycloneDx,
}

fn parse_cbom_generate_args(args: &[String]) -> Result<(PathBuf, CbomFormat), String> {
    let mut path = env::current_dir().map_err(|e| e.to_string())?;
    let mut format = CbomFormat::CycloneDx;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" => {
                i += 1;
                path = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--path requires a directory".to_string())?,
                );
            }
            "--format" => {
                i += 1;
                let fmt = args
                    .get(i)
                    .ok_or_else(|| "--format requires cyclonedx or json".to_string())?;
                format = match fmt.to_ascii_lowercase().as_str() {
                    "cyclonedx" | "json" => CbomFormat::CycloneDx,
                    other => {
                        return Err(format!(
                            "unknown format '{other}'; expected cyclonedx or json"
                        ))
                    }
                };
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    Ok((path, format))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RiskAssessOptions {
    path: PathBuf,
    sensitivity: DataSensitivity,
    years: u16,
    exposure: NetworkExposure,
}

fn parse_risk_assess_args(args: &[String]) -> Result<RiskAssessOptions, String> {
    let mut path = env::current_dir().map_err(|e| e.to_string())?;
    let mut sensitivity = DataSensitivity::Confidential;
    let mut years: u16 = 10;
    let mut exposure = NetworkExposure::ExternalFacing;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" => {
                i += 1;
                path = PathBuf::from(
                    args.get(i)
                        .ok_or_else(|| "--path requires a directory".to_string())?,
                );
            }
            "--sensitivity" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    "--sensitivity requires public|internal|confidential|high|critical".to_string()
                })?;
                sensitivity = parse_sensitivity(val)?;
            }
            "--years" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--years requires an integer (u32)".to_string())?;
                let parsed: u32 = val.parse().map_err(|_| {
                    format!("invalid --years value '{val}'; expected a non-negative integer")
                })?;
                years = u16::try_from(parsed).unwrap_or(u16::MAX);
            }
            "--exposure" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--exposure requires isolated|private|public".to_string())?;
                exposure = parse_exposure(val)?;
            }
            flag => return Err(format!("unknown option '{flag}'")),
        }
        i += 1;
    }

    Ok(RiskAssessOptions {
        path,
        sensitivity,
        years,
        exposure,
    })
}

fn parse_sensitivity(value: &str) -> Result<DataSensitivity, String> {
    match value.to_ascii_lowercase().as_str() {
        "public" => Ok(DataSensitivity::Public),
        "internal" => Ok(DataSensitivity::Internal),
        "confidential" => Ok(DataSensitivity::Confidential),
        "high" | "critical" | "restricted" => Ok(DataSensitivity::Restricted),
        other => Err(format!(
            "unknown sensitivity '{other}'; expected public, internal, confidential, high, or critical"
        )),
    }
}

fn parse_exposure(value: &str) -> Result<NetworkExposure, String> {
    match value.to_ascii_lowercase().as_str() {
        "isolated" => Ok(NetworkExposure::Isolated),
        "private" | "internal" => Ok(NetworkExposure::InternalNetwork),
        "public" | "external" => Ok(NetworkExposure::ExternalFacing),
        other => Err(format!(
            "unknown exposure '{other}'; expected isolated, private, or public"
        )),
    }
}

fn format_pqc_scan_report(path: &Path, findings: &[PqcFinding]) -> String {
    if findings.is_empty() {
        return format!("PQC scan: 0 cryptographic findings in {}.", path.display());
    }

    let summary = summarize_pqc_findings(findings);
    let mut lines = Vec::with_capacity(findings.len() * 3 + 4);
    lines.push(format!(
        "PQC scan: {} finding(s) in {}:",
        summary.total,
        path.display()
    ));

    for f in findings {
        lines.push(format!(
            "  - {}:{} [{}] {} ({})",
            f.path.display(),
            f.line,
            scan_status_label(f.quantum_status),
            f.algorithm,
            ecosystem_label(f.ecosystem),
        ));
        lines.push(format!("    recommendation: {}", f.recommended_replacement));
        if !f.evidence_snippet.is_empty() {
            lines.push(format!("    evidence: {}", f.evidence_snippet));
        }
    }

    lines.push(format!(
        "Summary: total={}, quantum_vulnerable={}, quantum_weakened={}, needs_review={}, quantum_safe={}",
        summary.total,
        summary.quantum_vulnerable,
        summary.quantum_weakened,
        summary.needs_review,
        summary.quantum_safe,
    ));

    if !summary.by_algorithm.is_empty() {
        let algos: Vec<String> = summary
            .by_algorithm
            .iter()
            .map(|(alg, count)| format!("{alg} ({count})"))
            .collect();
        lines.push(format!("Algorithms: {}", algos.join(", ")));
    }

    lines.join("\n")
}

fn generate_cbom_json(path: &Path) -> Result<String, String> {
    let findings = scan_pqc_workspace(path).map_err(|e| e.to_string())?;
    let target_name = resolve_target_name(path);
    let timestamp = current_rfc3339_utc();
    let doc = build_cbom_document(&target_name, &timestamp, &findings);
    doc.export_cyclonedx_json().map_err(|e| e.to_string())
}

fn build_cbom_document(
    target_name: &str,
    timestamp: &str,
    findings: &[PqcFinding],
) -> CbomDocument {
    let mut doc = CbomDocument::new(target_name, timestamp);
    for (idx, finding) in findings.iter().enumerate() {
        doc.add_asset(finding_to_cbom_asset(idx, finding));
    }
    doc
}

fn finding_to_cbom_asset(index: usize, finding: &PqcFinding) -> CbomAsset {
    let algorithm = if finding.algorithm.trim().is_empty() {
        "unknown-algorithm".to_string()
    } else {
        finding.algorithm.clone()
    };
    let quantum_status = map_quantum_status(finding.quantum_status, &algorithm);
    let purpose = infer_crypto_purpose(&algorithm);
    let key_size_bits = infer_key_size_bits(&algorithm);
    let recommended_replacement = if finding.recommended_replacement.trim().is_empty() {
        None
    } else {
        Some(finding.recommended_replacement.clone())
    };

    CbomAsset {
        id: format!("asset-{:04}", index + 1),
        name: algorithm.clone(),
        algorithm,
        key_size_bits,
        purpose,
        quantum_status,
        source_location: Some(format!("{}:{}", finding.path.display(), finding.line)),
        recommended_replacement,
    }
}

fn map_quantum_status(status: ScanQuantumStatus, algorithm: &str) -> CbomQuantumStatus {
    match status {
        ScanQuantumStatus::QuantumVulnerable => CbomQuantumStatus::Vulnerable,
        ScanQuantumStatus::QuantumWeakened => CbomQuantumStatus::Weakened,
        ScanQuantumStatus::NeedsReview => CbomQuantumStatus::Unknown,
        ScanQuantumStatus::QuantumSafe => {
            let lower = algorithm.to_ascii_lowercase();
            if lower.contains("hybrid") || lower.contains("x25519mlkem") {
                CbomQuantumStatus::Hybrid
            } else {
                CbomQuantumStatus::QuantumSafe
            }
        }
    }
}

fn infer_crypto_purpose(algorithm: &str) -> CryptoPurpose {
    let upper = algorithm.to_ascii_uppercase();
    if upper.contains("ML-KEM")
        || upper.contains("ECDH")
        || upper.contains("X25519")
        || upper.contains("X448")
        || upper.contains("TLS_ECDHE")
        || upper.contains("TLS_DHE")
        || upper.contains("ECDHE-")
    {
        CryptoPurpose::KeyExchange
    } else if upper.contains("ML-DSA")
        || upper.contains("ED25519")
        || upper.contains("ED448")
        || upper.contains("EDDSA")
        || upper.contains("ECDSA")
        || upper.contains("DSA")
        || upper.contains("JWT")
        || upper.contains("JSONWEBTOKEN")
        || upper.contains("JOSE")
        || upper.contains("CERTIFICATE")
    {
        CryptoPurpose::Signature
    } else if upper.contains("AES")
        || upper.contains("CHACHA")
        || upper.contains("TLS_RSA")
        || upper.contains("TLSV1")
    {
        CryptoPurpose::Encryption
    } else if upper.contains("SHA") || upper.contains("MD5") || upper.contains("BLAKE") {
        CryptoPurpose::Hash
    } else if upper.contains("HKDF") || upper.contains("PBKDF2") || upper.contains("ARGON2") {
        CryptoPurpose::KeyDerivation
    } else if upper.contains("HMAC") {
        CryptoPurpose::Authentication
    } else {
        CryptoPurpose::Unknown
    }
}

fn infer_key_size_bits(algorithm: &str) -> Option<u32> {
    if algorithm.contains("2048") {
        Some(2048)
    } else if algorithm.contains("4096") {
        Some(4096)
    } else if algorithm.contains("P-256")
        || algorithm.contains("secp256")
        || algorithm.contains("prime256")
    {
        Some(256)
    } else if algorithm.contains("P-384") || algorithm.contains("secp384") {
        Some(384)
    } else if algorithm.contains("P-521") {
        Some(521)
    } else if algorithm.contains("ML-KEM-768") {
        Some(768)
    } else if algorithm.contains("ML-KEM-1024") {
        Some(1024)
    } else if algorithm.contains("ML-KEM-512") {
        Some(512)
    } else {
        None
    }
}

fn format_risk_assessment_report(opts: &RiskAssessOptions, findings: &[PqcFinding]) -> String {
    if findings.is_empty() {
        return format!(
            "HNDL risk assessment: 0 cryptographic assets discovered in {}.",
            opts.path.display()
        );
    }

    let mut scored: Vec<(CbomAsset, dais_risk::RiskAssessment)> = findings
        .iter()
        .enumerate()
        .map(|(idx, f)| {
            let asset = finding_to_cbom_asset(idx, f);
            let assessment = assess_hndl(&HndlInput {
                quantum_status: asset.quantum_status,
                data_sensitivity: opts.sensitivity,
                confidentiality_years: opts.years,
                network_exposure: opts.exposure,
                auth_lifetime_years: 1,
            });
            (asset, assessment)
        })
        .collect();

    scored.sort_by(|a, b| b.1.score.cmp(&a.1.score).then_with(|| a.0.id.cmp(&b.0.id)));

    let mut critical = 0usize;
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;

    let mut lines = Vec::with_capacity(scored.len() * 2 + 4);
    lines.push(format!(
        "HNDL risk assessment: {} asset(s) in {} (sensitivity={}, years={}, exposure={}):",
        scored.len(),
        opts.path.display(),
        sensitivity_label(opts.sensitivity),
        opts.years,
        exposure_label(opts.exposure),
    ));

    for (asset, assessment) in &scored {
        match assessment.priority {
            MigrationPriority::Critical => critical += 1,
            MigrationPriority::High => high += 1,
            MigrationPriority::Medium => medium += 1,
            MigrationPriority::Low => low += 1,
        }
        let loc = asset.source_location.as_deref().unwrap_or("unknown");
        lines.push(format!(
            "  - [{} score={}] {} at {}",
            priority_label(assessment.priority),
            assessment.score,
            asset.algorithm,
            loc,
        ));
        if let Some(replacement) = &asset.recommended_replacement {
            lines.push(format!("    migrate: {replacement}"));
        }
    }

    lines.push(format!(
        "Priority summary: critical={critical}, high={high}, medium={medium}, low={low}"
    ));

    lines.join("\n")
}

fn resolve_target_name(path: &Path) -> String {
    let candidate = path
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()));

    match candidate {
        Some(name) if !name.trim().is_empty() && name != "." => name,
        _ => "dais-workspace".to_string(),
    }
}

fn current_rfc3339_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_rfc3339(secs)
}

fn format_unix_secs_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

const fn scan_status_label(status: ScanQuantumStatus) -> &'static str {
    match status {
        ScanQuantumStatus::QuantumVulnerable => "quantum_vulnerable",
        ScanQuantumStatus::QuantumWeakened => "quantum_weakened",
        ScanQuantumStatus::NeedsReview => "needs_review",
        ScanQuantumStatus::QuantumSafe => "quantum_safe",
    }
}

const fn ecosystem_label(eco: SourceEcosystem) -> &'static str {
    match eco {
        SourceEcosystem::Rust => "rust",
        SourceEcosystem::Python => "python",
        SourceEcosystem::JavaScriptTypeScript => "js_ts",
        SourceEcosystem::Go => "go",
        SourceEcosystem::Java => "java",
        SourceEcosystem::Cpp => "cpp",
        SourceEcosystem::Docker => "docker",
        SourceEcosystem::Kubernetes => "kubernetes",
        SourceEcosystem::Lockfile => "lockfile",
        SourceEcosystem::CertificatePem => "pem",
        SourceEcosystem::ConfigOrOther => "config",
    }
}

const fn sensitivity_label(s: DataSensitivity) -> &'static str {
    match s {
        DataSensitivity::Public => "public",
        DataSensitivity::Internal => "internal",
        DataSensitivity::Confidential => "confidential",
        DataSensitivity::Restricted => "restricted",
    }
}

const fn exposure_label(e: NetworkExposure) -> &'static str {
    match e {
        NetworkExposure::Isolated => "isolated",
        NetworkExposure::InternalNetwork => "private",
        NetworkExposure::ExternalFacing => "public",
    }
}

const fn priority_label(p: MigrationPriority) -> &'static str {
    match p {
        MigrationPriority::Critical => "CRITICAL",
        MigrationPriority::High => "HIGH",
        MigrationPriority::Medium => "MEDIUM",
        MigrationPriority::Low => "LOW",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn make_temp_dir(name: &str) -> PathBuf {
        let mut dir = env::temp_dir();
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("dais-cli-pqc-test-{name}-{pid}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn pqc_scan_report_formats_findings_and_summary() {
        let dir = make_temp_dir("scan");
        let file = dir.join("auth.rs");
        fs::write(&file, "use ed25519_dalek::SigningKey;\n").expect("write sample file");

        let findings = scan_pqc_workspace(&dir).expect("scan should succeed");
        let report = format_pqc_scan_report(&dir, &findings);
        assert!(report.contains("PQC scan:"));
        assert!(report.contains("Ed25519"));
        assert!(report.contains("quantum_vulnerable"));
        assert!(report.contains("Summary: total="));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cbom_generate_produces_valid_cyclonedx_json() {
        let dir = make_temp_dir("cbom");
        let file = dir.join("Cargo.toml");
        fs::write(
            &file,
            "[package]\nname = \"demo\"\n[dependencies]\ned25519-dalek = \"2\"\n",
        )
        .expect("write Cargo.toml");

        let json = generate_cbom_json(&dir).expect("CBOM generation should succeed");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(parsed["bomFormat"], "CycloneDX");
        assert_eq!(parsed["specVersion"], "1.6");
        let components = parsed["components"].as_array().expect("components array");
        assert!(!components.is_empty());
        assert_eq!(components[0]["type"], "cryptographic-asset");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn risk_assess_parses_flags_and_scores_assets() {
        let dir = make_temp_dir("risk");
        let file = dir.join("tls.rs");
        fs::write(
            &file,
            "const CIPHER: &str = \"TLS_RSA_WITH_AES_128_GCM\";\n",
        )
        .expect("write tls.rs");

        let args = vec![
            "--path".to_string(),
            dir.to_string_lossy().into_owned(),
            "--sensitivity".to_string(),
            "critical".to_string(),
            "--years".to_string(),
            "15".to_string(),
            "--exposure".to_string(),
            "public".to_string(),
        ];
        let opts = parse_risk_assess_args(&args).expect("parse risk args");
        assert_eq!(opts.sensitivity, DataSensitivity::Restricted);
        assert_eq!(opts.years, 15);
        assert_eq!(opts.exposure, NetworkExposure::ExternalFacing);

        let findings = scan_pqc_workspace(&opts.path).expect("scan should succeed");
        let report = format_risk_assessment_report(&opts, &findings);
        assert!(report.contains("HNDL risk assessment:"));
        assert!(report.contains("CRITICAL"));
        assert!(report.contains("Priority summary:"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cbom_and_risk_parsers_reject_invalid_flags() {
        assert!(parse_cbom_generate_args(&["--format".into(), "xml".into()]).is_err());
        assert!(parse_risk_assess_args(&["--sensitivity".into(), "bogus".into()]).is_err());
        assert!(parse_risk_assess_args(&["--exposure".into(), "dmz".into()]).is_err());
        assert!(parse_risk_assess_args(&["--years".into(), "abc".into()]).is_err());
    }

    #[test]
    fn rfc3339_formatting_handles_known_epoch() {
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_secs_rfc3339(1_765_249_200),
            "2025-12-09T03:00:00Z"
        );
    }
}
