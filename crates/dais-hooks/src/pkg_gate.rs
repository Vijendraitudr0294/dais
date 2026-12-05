//! Malicious & nonexistent package gate for shell hooks (`F-28`, `T-046`).
//!
//! Guards against OpenSSF/OSV `MAL-*` malicious packages (Block) and nonexistent
//! / slopsquatted package names (Hold) on `npm`, `pnpm`, `yarn`, `bun`, `pip`,
//! `uv`, and `cargo` install commands.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::{check_shell_command, split_shell_segments, tokenize_simple, HookVerdict};

/// Package ecosystem extracted from a shell install command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    /// npm / pnpm / yarn / bun.
    Npm,
    /// PyPI (`pip`, `pip3`, `uv`).
    PyPI,
    /// Rust crates.io (`cargo add`, `cargo install`).
    CratesIo,
}

impl Ecosystem {
    /// OSV ecosystem identifier.
    #[must_use]
    pub fn osv_name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPI => "PyPI",
            Self::CratesIo => "crates.io",
        }
    }
}

/// Package reputation / existence status returned by an oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageStatus {
    /// Package exists and has no `MAL-*` advisories.
    Clean,
    /// Package matches an OpenSSF / OSV `MAL-*` malicious package advisory.
    Malicious {
        /// Advisory ID (e.g. `MAL-2025-0001`).
        advisory_id: String,
    },
    /// Package does not exist in the public registry (possible slopsquatting).
    Nonexistent,
}

/// Async oracle for querying malicious-package advisories and registry existence.
#[async_trait]
pub trait PackageOracle: Send + Sync {
    /// Checks `(ecosystem, package_name)`.
    async fn check_package(&self, ecosystem: Ecosystem, name: &str) -> PackageStatus;
}

/// Live OSV.dev + registry HTTP oracle (`F-28`).
#[derive(Debug, Default)]
pub struct OsvRegistryOracle {
    client: reqwest::Client,
}

impl OsvRegistryOracle {
    /// Creates a new [`OsvRegistryOracle`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl PackageOracle for OsvRegistryOracle {
    async fn check_package(&self, ecosystem: Ecosystem, name: &str) -> PackageStatus {
        let osv_body = json!({
            "package": {
                "name": name,
                "ecosystem": ecosystem.osv_name(),
            }
        });
        if let Ok(resp) = self
            .client
            .post("https://api.osv.dev/v1/query")
            .json(&osv_body)
            .send()
            .await
        {
            if let Ok(val) = resp.json::<Value>().await {
                if let Some(vulns) = val.get("vulns").and_then(Value::as_array) {
                    for v in vulns {
                        if let Some(id) = v.get("id").and_then(Value::as_str) {
                            if id.starts_with("MAL-") {
                                return PackageStatus::Malicious {
                                    advisory_id: id.to_string(),
                                };
                            }
                        }
                    }
                }
            }
        }

        let reg_url = match ecosystem {
            Ecosystem::Npm => format!("https://registry.npmjs.org/{name}"),
            Ecosystem::PyPI => format!("https://pypi.org/pypi/{name}/json"),
            Ecosystem::CratesIo => format!("https://crates.io/api/v1/crates/{name}"),
        };
        if let Ok(resp) = self.client.get(&reg_url).send().await {
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return PackageStatus::Nonexistent;
            }
        }

        PackageStatus::Clean
    }
}

/// Deterministic in-memory oracle for unit/integration tests.
#[derive(Debug, Default)]
pub struct InMemoryPackageOracle {
    /// Known-malicious packages mapped to advisory IDs.
    pub malicious: BTreeMap<(Ecosystem, String), String>,
    /// Known-existing clean packages.
    pub existing: BTreeSet<(Ecosystem, String)>,
}

#[async_trait]
impl PackageOracle for InMemoryPackageOracle {
    async fn check_package(&self, ecosystem: Ecosystem, name: &str) -> PackageStatus {
        let key = (ecosystem, name.to_string());
        if let Some(advisory_id) = self.malicious.get(&key) {
            return PackageStatus::Malicious {
                advisory_id: advisory_id.clone(),
            };
        }
        if self.existing.contains(&key) {
            return PackageStatus::Clean;
        }
        PackageStatus::Nonexistent
    }
}

/// Extracts `(Ecosystem, package_name)` pairs from package-manager install commands.
#[must_use]
pub fn extract_package_installs(cmd: &str) -> Vec<(Ecosystem, String)> {
    let mut out = Vec::new();
    for seg in split_shell_segments(cmd) {
        let tokens = tokenize_simple(seg);
        if tokens.len() < 3 {
            continue;
        }
        let lower: Vec<String> = tokens.iter().map(|t| t.to_ascii_lowercase()).collect();
        let (eco, start_idx) = match (lower[0].as_str(), lower[1].as_str()) {
            ("npm", "install" | "i" | "add")
            | ("pnpm", "add" | "install" | "i")
            | ("yarn", "add")
            | ("bun", "add" | "install" | "i") => (Ecosystem::Npm, 2),
            ("pip" | "pip3", "install") | ("uv", "add") => (Ecosystem::PyPI, 2),
            ("uv", "pip") if lower.get(2).map(String::as_str) == Some("install") => {
                (Ecosystem::PyPI, 3)
            }
            ("cargo", "add" | "install") => (Ecosystem::CratesIo, 2),
            _ => continue,
        };

        for raw_arg in &tokens[start_idx..] {
            if raw_arg.starts_with('-')
                || raw_arg.starts_with('.')
                || raw_arg.starts_with('/')
                || raw_arg.contains("://")
            {
                continue;
            }
            let pkg = strip_version_specifier(eco, raw_arg);
            if !pkg.is_empty() {
                out.push((eco, pkg.to_string()));
            }
        }
    }
    out
}

fn strip_version_specifier(eco: Ecosystem, raw: &str) -> &str {
    match eco {
        Ecosystem::Npm => {
            if let Some(stripped) = raw.strip_prefix('@') {
                if let Some(pos) = stripped.find('@') {
                    return &raw[..pos + 1];
                }
                raw
            } else {
                raw.split('@').next().unwrap_or(raw)
            }
        }
        Ecosystem::PyPI => raw
            .split(['=', '>', '<', '~', '!', '['])
            .next()
            .unwrap_or(raw),
        Ecosystem::CratesIo => raw.split('@').next().unwrap_or(raw),
    }
}

/// Evaluates `cmd` with both standard shell guard rules and the package gate (`F-19`, `F-28`).
pub async fn check_shell_command_with_pkg_gate(
    cmd: &str,
    lockdown_active: bool,
    oracle: &dyn PackageOracle,
) -> HookVerdict {
    let base = check_shell_command(cmd, lockdown_active);
    if base != HookVerdict::Allow {
        return base;
    }

    for (eco, pkg) in extract_package_installs(cmd) {
        match oracle.check_package(eco, &pkg).await {
            PackageStatus::Clean => {}
            PackageStatus::Malicious { advisory_id } => {
                return HookVerdict::Block {
                    rule: "malicious_package".to_string(),
                    reason: format!(
                        "blocked known-malicious {} package '{pkg}' ({advisory_id})",
                        eco.osv_name()
                    ),
                };
            }
            PackageStatus::Nonexistent => {
                return HookVerdict::Hold {
                    rule: "nonexistent_package".to_string(),
                    reason: format!(
                        "held: {} package '{pkg}' was not found in the registry (possible hallucinated/slopsquatted name)",
                        eco.osv_name()
                    ),
                };
            }
        }
    }

    HookVerdict::Allow
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn blocks_known_malicious_package_and_holds_nonexistent_name() {
        let mut oracle = InMemoryPackageOracle::default();
        oracle.malicious.insert(
            (Ecosystem::Npm, "evil-test-pkg".to_string()),
            "MAL-2026-0001".to_string(),
        );
        oracle.existing.insert((Ecosystem::Npm, "zod".to_string()));
        oracle
            .existing
            .insert((Ecosystem::PyPI, "requests".to_string()));

        let clean =
            check_shell_command_with_pkg_gate("npm install zod@3.24.0", false, &oracle).await;
        assert_eq!(clean, HookVerdict::Allow);

        let mal =
            check_shell_command_with_pkg_gate("npm install evil-test-pkg", false, &oracle).await;
        assert!(matches!(
            mal,
            HookVerdict::Block { ref rule, .. } if rule == "malicious_package"
        ));

        let missing = check_shell_command_with_pkg_gate(
            "pip install totally-nonexistent-ai-pkg",
            false,
            &oracle,
        )
        .await;
        assert!(matches!(
            missing,
            HookVerdict::Hold { ref rule, .. } if rule == "nonexistent_package"
        ));
    }
}
