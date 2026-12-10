//! SARIF 2.1.0 output formatter for PQC scan findings (`G02`).
//!
//! Produces OASIS SARIF 2.1.0 JSON compatible with GitHub Code Scanning
//! (`github/codeql-action/upload-sarif`).

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use serde_json::{json, Value};

use crate::pqc::{PqcFinding, QuantumStatus, SourceEcosystem};

/// Official OASIS SARIF 2.1.0 JSON schema URI.
pub const SARIF_SCHEMA_URI: &str =
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

/// SARIF specification version emitted by this formatter.
pub const SARIF_VERSION: &str = "2.1.0";

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifDriver {
    name: &'static str,
    semantic_version: &'static str,
    information_uri: &'static str,
    rules: Vec<SarifRule>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRule {
    id: String,
    name: String,
    short_description: SarifMessage,
    full_description: SarifMessage,
    help: SarifMessage,
    default_configuration: SarifRuleConfiguration,
    properties: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRuleConfiguration {
    level: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifResult {
    rule_id: String,
    rule_index: usize,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    properties: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifMessage {
    text: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifArtifactLocation {
    uri: String,
    uri_base_id: &'static str,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct SarifRegion {
    start_line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    snippet: Option<SarifMessage>,
}

/// Converts PQC scan findings into a SARIF 2.1.0 [`serde_json::Value`].
///
/// If `base_path` is provided, finding paths under `base_path` are emitted as
/// relative forward-slash URIs anchored at `%SRCROOT%`.
pub fn to_sarif_value(
    base_path: Option<&Path>,
    findings: &[PqcFinding],
) -> Result<Value, serde_json::Error> {
    let log = build_sarif_log(base_path, findings);
    serde_json::to_value(log)
}

/// Formats PQC scan findings as pretty-printed SARIF 2.1.0 JSON.
///
/// # Errors
/// Returns [`serde_json::Error`] if serialization fails.
pub fn format_pqc_sarif_json(
    base_path: Option<&Path>,
    findings: &[PqcFinding],
) -> Result<String, serde_json::Error> {
    let log = build_sarif_log(base_path, findings);
    serde_json::to_string_pretty(&log)
}

fn build_sarif_log(base_path: Option<&Path>, findings: &[PqcFinding]) -> SarifLog {
    let mut rule_indices: BTreeMap<String, usize> = BTreeMap::new();
    let mut rules: Vec<SarifRule> = Vec::new();
    let mut results: Vec<SarifResult> = Vec::with_capacity(findings.len());

    for finding in findings {
        let rule_id = make_rule_id(&finding.algorithm);
        let level = sarif_level(finding.quantum_status);
        let status_str = status_label(finding.quantum_status);
        let eco_str = ecosystem_label(finding.ecosystem);

        let rule_index = match rule_indices.get(&rule_id) {
            Some(&idx) => idx,
            None => {
                let idx = rules.len();
                rule_indices.insert(rule_id.clone(), idx);
                rules.push(SarifRule {
                    id: rule_id.clone(),
                    name: finding.algorithm.clone(),
                    short_description: SarifMessage {
                        text: format!("{} ({status_str})", finding.algorithm),
                    },
                    full_description: SarifMessage {
                        text: finding.recommended_replacement.clone(),
                    },
                    help: SarifMessage {
                        text: format!("Recommendation: {}", finding.recommended_replacement),
                    },
                    default_configuration: SarifRuleConfiguration { level },
                    properties: json!({
                        "tags": ["security", "cryptography", "post-quantum", status_str],
                        "quantum_status": status_str,
                        "precision": "medium",
                    }),
                });
                idx
            }
        };

        let uri = normalize_artifact_uri(base_path, &finding.path);
        let start_line = finding.line.max(1);
        let snippet = if finding.evidence_snippet.is_empty() {
            None
        } else {
            Some(SarifMessage {
                text: finding.evidence_snippet.clone(),
            })
        };

        results.push(SarifResult {
            rule_id,
            rule_index,
            level,
            message: SarifMessage {
                text: format!(
                    "{} detected ({status_str}). Recommendation: {}",
                    finding.algorithm, finding.recommended_replacement
                ),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri,
                        uri_base_id: "%SRCROOT%",
                    },
                    region: SarifRegion {
                        start_line,
                        snippet,
                    },
                },
            }],
            properties: json!({
                "algorithm": finding.algorithm,
                "quantum_status": status_str,
                "ecosystem": eco_str,
            }),
        });
    }

    SarifLog {
        schema: SARIF_SCHEMA_URI,
        version: SARIF_VERSION,
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "DAIS PQC Scanner",
                    semantic_version: env!("CARGO_PKG_VERSION"),
                    information_uri: "https://github.com/dais-org/dais",
                    rules,
                },
            },
            results,
        }],
    }
}

fn make_rule_id(algorithm: &str) -> String {
    let mut slug = String::with_capacity(algorithm.len());
    let mut prev_dash = false;
    for ch in algorithm.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_uppercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        "DAIS-PQC-FINDING".to_string()
    } else {
        format!("DAIS-PQC-{slug}")
    }
}

fn normalize_artifact_uri(base_path: Option<&Path>, path: &Path) -> String {
    let norm_path = path.to_string_lossy().replace('\\', "/");
    let rel = match base_path {
        Some(base) => {
            let norm_base = base.to_string_lossy().replace('\\', "/");
            let base_trimmed = norm_base.trim_end_matches('/');
            if let Some(rest) = norm_path.strip_prefix(base_trimmed) {
                if rest.is_empty() {
                    "."
                } else if let Some(after_slash) = rest.strip_prefix('/') {
                    after_slash
                } else {
                    norm_path.as_str()
                }
            } else {
                norm_path.as_str()
            }
        }
        None => norm_path.as_str(),
    };
    let trimmed = rel.trim_start_matches("./");
    if trimmed.is_empty() {
        ".".to_string()
    } else {
        trimmed.to_string()
    }
}

const fn sarif_level(status: QuantumStatus) -> &'static str {
    match status {
        QuantumStatus::QuantumVulnerable => "error",
        QuantumStatus::QuantumWeakened => "warning",
        QuantumStatus::NeedsReview => "note",
        QuantumStatus::QuantumSafe => "none",
    }
}

const fn status_label(status: QuantumStatus) -> &'static str {
    match status {
        QuantumStatus::QuantumVulnerable => "quantum_vulnerable",
        QuantumStatus::QuantumWeakened => "quantum_weakened",
        QuantumStatus::NeedsReview => "needs_review",
        QuantumStatus::QuantumSafe => "quantum_safe",
    }
}

const fn ecosystem_label(eco: SourceEcosystem) -> &'static str {
    match eco {
        SourceEcosystem::Rust => "rust",
        SourceEcosystem::Python => "python",
        SourceEcosystem::JavaScriptTypeScript => "javascript_typescript",
        SourceEcosystem::Go => "go",
        SourceEcosystem::Java => "java",
        SourceEcosystem::Cpp => "cpp",
        SourceEcosystem::Docker => "docker",
        SourceEcosystem::Kubernetes => "kubernetes",
        SourceEcosystem::Lockfile => "lockfile",
        SourceEcosystem::CertificatePem => "certificate_pem",
        SourceEcosystem::ConfigOrOther => "config_or_other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn sample_findings() -> Vec<PqcFinding> {
        vec![
            PqcFinding {
                path: PathBuf::from("repo/src/auth.rs"),
                line: 12,
                algorithm: "Ed25519".to_string(),
                quantum_status: QuantumStatus::QuantumVulnerable,
                recommended_replacement:
                    "Migrate to ML-DSA-65 (FIPS 204) or hybrid Ed25519+ML-DSA-65".to_string(),
                evidence_snippet: "use ed25519_dalek::SigningKey;".to_string(),
                ecosystem: SourceEcosystem::Rust,
            },
            PqcFinding {
                path: PathBuf::from("repo/src/tls.rs"),
                line: 4,
                algorithm: "TLS 1.2".to_string(),
                quantum_status: QuantumStatus::QuantumWeakened,
                recommended_replacement: "Upgrade to TLS 1.3 with X25519MLKEM768".to_string(),
                evidence_snippet: String::new(),
                ecosystem: SourceEcosystem::Rust,
            },
            PqcFinding {
                path: PathBuf::from("repo/src/other.rs"),
                line: 20,
                algorithm: "Ed25519".to_string(),
                quantum_status: QuantumStatus::QuantumVulnerable,
                recommended_replacement:
                    "Migrate to ML-DSA-65 (FIPS 204) or hybrid Ed25519+ML-DSA-65".to_string(),
                evidence_snippet: "ed25519_dalek::VerifyingKey".to_string(),
                ecosystem: SourceEcosystem::Rust,
            },
        ]
    }

    #[test]
    fn sarif_output_has_valid_2_1_0_structure() {
        let findings = sample_findings();
        let json_str = format_pqc_sarif_json(Some(Path::new("repo")), &findings)
            .expect("SARIF serialization should succeed");
        let doc: Value = serde_json::from_str(&json_str).expect("SARIF must be valid JSON");

        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(doc["$schema"], SARIF_SCHEMA_URI);

        let runs = doc["runs"].as_array().expect("runs array");
        assert_eq!(runs.len(), 1);

        let driver = &runs[0]["tool"]["driver"];
        assert_eq!(driver["name"], "DAIS PQC Scanner");

        let rules = driver["rules"].as_array().expect("rules array");
        // Two distinct algorithms -> two deduplicated rules
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0]["id"], "DAIS-PQC-ED25519");
        assert_eq!(rules[0]["defaultConfiguration"]["level"], "error");
        assert_eq!(rules[1]["id"], "DAIS-PQC-TLS-1-2");
        assert_eq!(rules[1]["defaultConfiguration"]["level"], "warning");

        let results = runs[0]["results"].as_array().expect("results array");
        assert_eq!(results.len(), 3);
        assert_eq!(results[0]["ruleId"], "DAIS-PQC-ED25519");
        assert_eq!(results[0]["ruleIndex"], 0);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/auth.rs"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"],
            "%SRCROOT%"
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            12
        );
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["region"]["snippet"]["text"],
            "use ed25519_dalek::SigningKey;"
        );

        // Second finding has empty evidence_snippet -> snippet field omitted
        assert!(results[1]["locations"][0]["physicalLocation"]["region"]
            .get("snippet")
            .is_none());
        // Third finding reuses ruleIndex 0
        assert_eq!(results[2]["ruleIndex"], 0);
    }

    #[test]
    fn sarif_handles_empty_findings_and_windows_paths() {
        let empty_json = format_pqc_sarif_json(None, &[]).expect("empty SARIF should succeed");
        let doc: Value = serde_json::from_str(&empty_json).expect("valid JSON");
        assert_eq!(
            doc["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .expect("rules")
                .len(),
            0
        );
        assert_eq!(
            doc["runs"][0]["results"].as_array().expect("results").len(),
            0
        );

        let win_uri = normalize_artifact_uri(
            Some(Path::new("C:\\repo")),
            Path::new("C:\\repo\\src\\lib.rs"),
        );
        assert_eq!(win_uri, "src/lib.rs");
    }
}
