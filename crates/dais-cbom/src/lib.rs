//! CycloneDX Cryptography Bill of Materials (CBOM) models and JSON exporter.

pub mod graph;

pub use graph::{
    AssetEdge, AssetNode, AssetNodeKind, EdgeConfidence, FlaggedEdge, GraphError, SecurityGraph,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors produced when validating or exporting a CycloneDX CBOM document.
#[derive(Debug, Error)]
pub enum CbomError {
    /// Failed to serialize the CycloneDX JSON payload.
    #[error("failed to serialize CycloneDX CBOM: {0}")]
    Serialization(#[from] serde_json::Error),

    /// Document or asset metadata failed validation.
    #[error("invalid CBOM document: {0}")]
    Validation(String),
}

/// Post-quantum readiness classification of a cryptographic asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumStatus {
    /// Broken by Shor's algorithm (e.g. RSA, ECDSA, ECDH, Ed25519, DH).
    Vulnerable,
    /// Security margin reduced by Grover's algorithm (e.g. AES-128, SHA-1).
    Weakened,
    /// Combines a classical and a post-quantum primitive (e.g. X25519MLKEM768).
    Hybrid,
    /// Resistant to known quantum attacks (e.g. ML-KEM-768, ML-DSA-65, AES-256).
    QuantumSafe,
    /// Quantum readiness could not be determined.
    Unknown,
}

impl QuantumStatus {
    /// Returns a stable lowercase label for serialization and reporting.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vulnerable => "vulnerable",
            Self::Weakened => "weakened",
            Self::Hybrid => "hybrid",
            Self::QuantumSafe => "quantum_safe",
            Self::Unknown => "unknown",
        }
    }
}

/// Primary cryptographic role of an asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CryptoPurpose {
    /// Key establishment or key encapsulation.
    KeyExchange,
    /// Digital signature generation or verification.
    Signature,
    /// Symmetric or asymmetric confidentiality encryption.
    Encryption,
    /// Cryptographic digest / hashing.
    Hash,
    /// Message or entity authentication (MAC, TLS auth, JWT).
    Authentication,
    /// Key derivation function (HKDF, PBKDF2, Argon2).
    KeyDerivation,
    /// Unclassified cryptographic purpose.
    Unknown,
}

impl CryptoPurpose {
    /// Returns a stable lowercase label for CycloneDX primitive mapping.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KeyExchange => "key_exchange",
            Self::Signature => "signature",
            Self::Encryption => "encryption",
            Self::Hash => "hash",
            Self::Authentication => "authentication",
            Self::KeyDerivation => "key_derivation",
            Self::Unknown => "unknown",
        }
    }

    const fn cyclonedx_primitive(self) -> &'static str {
        match self {
            Self::KeyExchange => "kem",
            Self::Signature => "signature",
            Self::Encryption => "ae",
            Self::Hash => "hash",
            Self::Authentication => "mac",
            Self::KeyDerivation => "kdf",
            Self::Unknown => "other",
        }
    }
}

/// A single discovered cryptographic algorithm, key, or protocol asset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomAsset {
    /// Unique identifier within the BOM (`bom-ref`).
    pub id: String,
    /// Human-readable asset name (e.g. `"RSA-2048"` or `"X25519MLKEM768"`).
    pub name: String,
    /// Canonical algorithm identifier.
    pub algorithm: String,
    /// Optional key or parameter size in bits.
    pub key_size_bits: Option<u32>,
    /// Cryptographic purpose of this asset.
    pub purpose: CryptoPurpose,
    /// Quantum readiness classification.
    pub quantum_status: QuantumStatus,
    /// Optional file path, crate, or endpoint where the asset was observed.
    pub source_location: Option<String>,
    /// Optional recommended post-quantum replacement.
    pub recommended_replacement: Option<String>,
}

/// Top-level Cryptography Bill of Materials document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CbomDocument {
    /// Unique BOM serial number (typically a URN UUID).
    pub serial_number: String,
    /// Monotonic BOM version number.
    pub version: u32,
    /// RFC 3339 timestamp of BOM generation.
    pub timestamp: String,
    /// Target application or repository name.
    pub target_name: String,
    /// Discovered cryptographic assets.
    pub assets: Vec<CbomAsset>,
}

impl CbomDocument {
    /// Creates a new CBOM document for `target_name` at `timestamp`.
    #[must_use]
    pub fn new(target_name: impl Into<String>, timestamp: impl Into<String>) -> Self {
        let target = target_name.into();
        let serial_number = format!("urn:dais:cbom:{}", sanitize_urn_segment(&target));
        Self {
            serial_number,
            version: 1,
            timestamp: timestamp.into(),
            target_name: target,
            assets: Vec::new(),
        }
    }

    /// Appends a cryptographic asset to the document.
    pub fn add_asset(&mut self, asset: CbomAsset) {
        self.assets.push(asset);
    }

    /// Exports this document as a CycloneDX 1.6 JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`CbomError::Validation`] if required fields are empty, or
    /// [`CbomError::Serialization`] if JSON encoding fails.
    pub fn export_cyclonedx_json(&self) -> Result<String, CbomError> {
        self.validate()?;

        let components = self
            .assets
            .iter()
            .map(CycloneDxComponent::from_asset)
            .collect();

        let bom = CycloneDxBom {
            bom_format: "CycloneDX",
            spec_version: "1.6",
            serial_number: &self.serial_number,
            version: self.version,
            metadata: CycloneDxMetadata {
                timestamp: &self.timestamp,
                component: CycloneDxRootComponent {
                    component_type: "application",
                    name: &self.target_name,
                },
            },
            components,
        };

        Ok(serde_json::to_string_pretty(&bom)?)
    }

    fn validate(&self) -> Result<(), CbomError> {
        if self.target_name.trim().is_empty() {
            return Err(CbomError::Validation(
                "target_name must not be empty".to_string(),
            ));
        }
        if self.timestamp.trim().is_empty() {
            return Err(CbomError::Validation(
                "timestamp must not be empty".to_string(),
            ));
        }
        for (idx, asset) in self.assets.iter().enumerate() {
            if asset.id.trim().is_empty() {
                return Err(CbomError::Validation(format!(
                    "asset at index {idx} has an empty id"
                )));
            }
            if asset.name.trim().is_empty() {
                return Err(CbomError::Validation(format!(
                    "asset '{}' has an empty name",
                    asset.id
                )));
            }
            if asset.algorithm.trim().is_empty() {
                return Err(CbomError::Validation(format!(
                    "asset '{}' has an empty algorithm",
                    asset.id
                )));
            }
        }
        Ok(())
    }
}

fn sanitize_urn_segment(input: &str) -> String {
    let sanitized: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    if sanitized.trim_matches('-').is_empty() {
        "unnamed".to_string()
    } else {
        sanitized
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxBom<'a> {
    bom_format: &'static str,
    spec_version: &'static str,
    serial_number: &'a str,
    version: u32,
    metadata: CycloneDxMetadata<'a>,
    components: Vec<CycloneDxComponent<'a>>,
}

#[derive(Serialize)]
struct CycloneDxMetadata<'a> {
    timestamp: &'a str,
    component: CycloneDxRootComponent<'a>,
}

#[derive(Serialize)]
struct CycloneDxRootComponent<'a> {
    #[serde(rename = "type")]
    component_type: &'static str,
    name: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxComponent<'a> {
    #[serde(rename = "type")]
    component_type: &'static str,
    #[serde(rename = "bom-ref")]
    bom_ref: &'a str,
    name: &'a str,
    crypto_properties: CycloneDxCryptoProperties<'a>,
    properties: Vec<CycloneDxProperty<'a>>,
}

impl<'a> CycloneDxComponent<'a> {
    fn from_asset(asset: &'a CbomAsset) -> Self {
        let mut properties = vec![
            CycloneDxProperty {
                name: "dais:quantum_status",
                value: asset.quantum_status.as_str().to_string(),
            },
            CycloneDxProperty {
                name: "dais:purpose",
                value: asset.purpose.as_str().to_string(),
            },
            CycloneDxProperty {
                name: "dais:algorithm",
                value: asset.algorithm.clone(),
            },
        ];

        if let Some(location) = &asset.source_location {
            properties.push(CycloneDxProperty {
                name: "dais:source_location",
                value: location.clone(),
            });
        }

        if let Some(replacement) = &asset.recommended_replacement {
            properties.push(CycloneDxProperty {
                name: "dais:recommended_replacement",
                value: replacement.clone(),
            });
        }

        Self {
            component_type: "cryptographic-asset",
            bom_ref: &asset.id,
            name: &asset.name,
            crypto_properties: CycloneDxCryptoProperties {
                asset_type: "algorithm",
                algorithm_properties: CycloneDxAlgorithmProperties {
                    primitive: asset.purpose.cyclonedx_primitive(),
                    parameter_set_identifier: asset.key_size_bits.map(|bits| bits.to_string()),
                },
            },
            properties,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxCryptoProperties<'a> {
    asset_type: &'static str,
    algorithm_properties: CycloneDxAlgorithmProperties<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CycloneDxAlgorithmProperties<'a> {
    primitive: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameter_set_identifier: Option<String>,
}

#[derive(Serialize)]
struct CycloneDxProperty<'a> {
    name: &'a str,
    value: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_asset(id: &str, status: QuantumStatus, purpose: CryptoPurpose) -> CbomAsset {
        CbomAsset {
            id: id.to_string(),
            name: format!("asset-{id}"),
            algorithm: "RSA-2048".to_string(),
            key_size_bits: Some(2048),
            purpose,
            quantum_status: status,
            source_location: Some("crates/dais-proxy/src/tls.rs:42".to_string()),
            recommended_replacement: Some("ML-KEM-768".to_string()),
        }
    }

    #[test]
    fn export_empty_document_produces_valid_cyclonedx_1_6() {
        let doc = CbomDocument::new("dais-workspace", "2026-12-09T03:00:00Z");
        let json = doc
            .export_cyclonedx_json()
            .expect("empty valid document should export");
        let parsed: serde_json::Value =
            serde_json::from_str(&json).expect("output should be valid JSON");

        assert_eq!(parsed["bomFormat"], "CycloneDX");
        assert_eq!(parsed["specVersion"], "1.6");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["metadata"]["component"]["name"], "dais-workspace");
        assert_eq!(
            parsed["components"]
                .as_array()
                .expect("components array")
                .len(),
            0
        );
    }

    #[test]
    fn export_includes_crypto_properties_and_dais_metadata() {
        let mut doc = CbomDocument::new("dais", "2026-12-09T03:00:00Z");
        doc.add_asset(sample_asset(
            "rsa-1",
            QuantumStatus::Vulnerable,
            CryptoPurpose::KeyExchange,
        ));
        doc.add_asset(CbomAsset {
            id: "ml-dsa-1".to_string(),
            name: "ML-DSA-65".to_string(),
            algorithm: "ML-DSA-65".to_string(),
            key_size_bits: None,
            purpose: CryptoPurpose::Signature,
            quantum_status: QuantumStatus::QuantumSafe,
            source_location: None,
            recommended_replacement: None,
        });

        let json = doc
            .export_cyclonedx_json()
            .expect("valid assets should export");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        let components = parsed["components"].as_array().expect("components array");
        assert_eq!(components.len(), 2);

        assert_eq!(components[0]["type"], "cryptographic-asset");
        assert_eq!(components[0]["bom-ref"], "rsa-1");
        assert_eq!(
            components[0]["cryptoProperties"]["algorithmProperties"]["primitive"],
            "kem"
        );
        assert_eq!(
            components[0]["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
            "2048"
        );

        assert_eq!(components[1]["bom-ref"], "ml-dsa-1");
        assert_eq!(
            components[1]["cryptoProperties"]["algorithmProperties"]["primitive"],
            "signature"
        );
        assert!(
            components[1]["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"]
                .is_null()
        );
    }

    #[test]
    fn validation_rejects_empty_target_or_asset_fields() {
        let bad_doc = CbomDocument::new("   ", "2026-12-09T03:00:00Z");
        assert!(matches!(
            bad_doc.export_cyclonedx_json(),
            Err(CbomError::Validation(_))
        ));

        let mut doc = CbomDocument::new("dais", "2026-12-09T03:00:00Z");
        let mut asset = sample_asset("a1", QuantumStatus::Hybrid, CryptoPurpose::Encryption);
        asset.algorithm.clear();
        doc.add_asset(asset);

        assert!(matches!(
            doc.export_cyclonedx_json(),
            Err(CbomError::Validation(_))
        ));
    }

    #[test]
    fn serde_roundtrip_preserves_document() {
        let mut doc = CbomDocument::new("dais", "2026-12-09T03:00:00Z");
        doc.add_asset(sample_asset(
            "kex-1",
            QuantumStatus::Hybrid,
            CryptoPurpose::KeyExchange,
        ));

        let encoded = serde_json::to_string(&doc).expect("serialize");
        let decoded: CbomDocument = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(doc, decoded);
    }
}
