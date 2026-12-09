//! Harvest-Now-Decrypt-Later (HNDL) cryptographic risk assessment.

pub use dais_cbom::QuantumStatus;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned by HNDL risk assessment validation.
#[derive(Debug, Error)]
pub enum RiskError {
    /// Input parameters were outside supported bounds.
    #[error("invalid risk input: {0}")]
    InvalidInput(String),
}

/// Sensitivity classification of the protected data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataSensitivity {
    /// Publicly available data with no confidentiality impact.
    Public,
    /// Internal business data.
    Internal,
    /// Sensitive customer, financial, or proprietary data.
    Confidential,
    /// Highly regulated, secret, or long-term critical data (e.g. PII, keys).
    Restricted,
}

/// Network exposure of the cryptographic endpoint or stored artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkExposure {
    /// Air-gapped or strictly local-only boundary.
    Isolated,
    /// Accessible only within a private VPC or internal network.
    InternalNetwork,
    /// Exposed to the public internet or untrusted networks.
    ExternalFacing,
}

/// Recommended migration urgency derived from the HNDL risk score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationPriority {
    /// Score 0..=29: monitor and include in routine lifecycle updates.
    Low,
    /// Score 30..=54: schedule migration in upcoming release cycle.
    Medium,
    /// Score 55..=79: prioritize migration to hybrid or PQC primitives.
    High,
    /// Score 80..=100: immediate HNDL exposure; migrate urgently.
    Critical,
}

/// Inputs for evaluating Harvest-Now-Decrypt-Later (HNDL) risk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HndlInput {
    /// Quantum readiness of the underlying cryptographic primitive.
    pub quantum_status: QuantumStatus,
    /// Classification of the data protected by this primitive.
    pub data_sensitivity: DataSensitivity,
    /// Required confidentiality lifetime in years (Mosca's X + Y parameter).
    pub confidentiality_years: u16,
    /// Exposure surface where passive traffic capture can occur.
    pub network_exposure: NetworkExposure,
    /// Lifetime of authentication credentials/tokens in years.
    pub auth_lifetime_years: u16,
}

/// Output of an HNDL risk evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskAssessment {
    /// Normalized risk score in `0..=100`.
    pub score: u8,
    /// Migration urgency tier derived from `score`.
    pub priority: MigrationPriority,
    /// Human-readable explanation of the score drivers.
    pub rationale: String,
}

/// Evaluates Harvest-Now-Decrypt-Later (HNDL) risk for a cryptographic asset.
#[must_use]
pub fn assess_hndl(input: &HndlInput) -> RiskAssessment {
    let base = quantum_base_score(input.quantum_status);

    let score = match input.quantum_status {
        QuantumStatus::QuantumSafe => base,
        QuantumStatus::Hybrid => {
            let modifier = (sensitivity_score(input.data_sensitivity)
                + exposure_score(input.network_exposure))
                / 3;
            base.saturating_add(modifier).min(35)
        }
        QuantumStatus::Weakened | QuantumStatus::Vulnerable | QuantumStatus::Unknown => {
            let total = base
                .saturating_add(sensitivity_score(input.data_sensitivity))
                .saturating_add(confidentiality_score(input.confidentiality_years))
                .saturating_add(exposure_score(input.network_exposure))
                .saturating_add(auth_lifetime_score(input.auth_lifetime_years));
            total.min(100)
        }
    };

    let priority = priority_from_score(score);
    let rationale = build_rationale(input, score, priority);

    RiskAssessment {
        score,
        priority,
        rationale,
    }
}

const fn quantum_base_score(status: QuantumStatus) -> u8 {
    match status {
        QuantumStatus::QuantumSafe => 5,
        QuantumStatus::Hybrid => 12,
        QuantumStatus::Weakened => 25,
        QuantumStatus::Unknown => 35,
        QuantumStatus::Vulnerable => 40,
    }
}

const fn sensitivity_score(sensitivity: DataSensitivity) -> u8 {
    match sensitivity {
        DataSensitivity::Public => 0,
        DataSensitivity::Internal => 10,
        DataSensitivity::Confidential => 20,
        DataSensitivity::Restricted => 30,
    }
}

const fn confidentiality_score(years: u16) -> u8 {
    match years {
        0 => 0,
        1..=5 => 8,
        6..=10 => 15,
        _ => 20,
    }
}

const fn exposure_score(exposure: NetworkExposure) -> u8 {
    match exposure {
        NetworkExposure::Isolated => 0,
        NetworkExposure::InternalNetwork => 5,
        NetworkExposure::ExternalFacing => 10,
    }
}

const fn auth_lifetime_score(years: u16) -> u8 {
    match years {
        0 => 0,
        1..=5 => 3,
        _ => 5,
    }
}

const fn priority_from_score(score: u8) -> MigrationPriority {
    match score {
        80..=100 => MigrationPriority::Critical,
        55..=79 => MigrationPriority::High,
        30..=54 => MigrationPriority::Medium,
        _ => MigrationPriority::Low,
    }
}

fn build_rationale(input: &HndlInput, score: u8, priority: MigrationPriority) -> String {
    format!(
        "status={}, sensitivity={:?}, confidentiality={}y, exposure={:?}, auth_lifetime={}y -> score={} ({:?})",
        input.quantum_status.as_str(),
        input.data_sensitivity,
        input.confidentiality_years,
        input.network_exposure,
        input.auth_lifetime_years,
        score,
        priority,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quantum_safe_remains_low_priority_even_with_high_exposure() {
        let input = HndlInput {
            quantum_status: QuantumStatus::QuantumSafe,
            data_sensitivity: DataSensitivity::Restricted,
            confidentiality_years: 25,
            network_exposure: NetworkExposure::ExternalFacing,
            auth_lifetime_years: 10,
        };
        let assessment = assess_hndl(&input);
        assert_eq!(assessment.priority, MigrationPriority::Low);
        assert!(assessment.score < 30);
    }

    #[test]
    fn vulnerable_external_restricted_long_lived_is_critical() {
        let input = HndlInput {
            quantum_status: QuantumStatus::Vulnerable,
            data_sensitivity: DataSensitivity::Restricted,
            confidentiality_years: 15,
            network_exposure: NetworkExposure::ExternalFacing,
            auth_lifetime_years: 2,
        };
        let assessment = assess_hndl(&input);
        assert_eq!(assessment.priority, MigrationPriority::Critical);
        assert!(assessment.score >= 80);
        assert!(assessment.rationale.contains("vulnerable"));
    }

    #[test]
    fn score_is_monotonic_across_quantum_status_tiers() {
        let base = HndlInput {
            quantum_status: QuantumStatus::QuantumSafe,
            data_sensitivity: DataSensitivity::Confidential,
            confidentiality_years: 10,
            network_exposure: NetworkExposure::ExternalFacing,
            auth_lifetime_years: 3,
        };

        let safe = assess_hndl(&base).score;
        let hybrid = assess_hndl(&HndlInput {
            quantum_status: QuantumStatus::Hybrid,
            ..base.clone()
        })
        .score;
        let weakened = assess_hndl(&HndlInput {
            quantum_status: QuantumStatus::Weakened,
            ..base.clone()
        })
        .score;
        let vulnerable = assess_hndl(&HndlInput {
            quantum_status: QuantumStatus::Vulnerable,
            ..base
        })
        .score;

        assert!(safe < hybrid);
        assert!(hybrid < weakened);
        assert!(weakened < vulnerable);
    }

    #[test]
    fn longer_confidentiality_horizon_increases_hndl_score() {
        let short_lived = assess_hndl(&HndlInput {
            quantum_status: QuantumStatus::Vulnerable,
            data_sensitivity: DataSensitivity::Internal,
            confidentiality_years: 1,
            network_exposure: NetworkExposure::InternalNetwork,
            auth_lifetime_years: 1,
        });
        let long_lived = assess_hndl(&HndlInput {
            quantum_status: QuantumStatus::Vulnerable,
            data_sensitivity: DataSensitivity::Internal,
            confidentiality_years: 15,
            network_exposure: NetworkExposure::InternalNetwork,
            auth_lifetime_years: 1,
        });

        assert!(long_lived.score > short_lived.score);
    }

    #[test]
    fn score_never_exceeds_100() {
        let extreme = assess_hndl(&HndlInput {
            quantum_status: QuantumStatus::Vulnerable,
            data_sensitivity: DataSensitivity::Restricted,
            confidentiality_years: u16::MAX,
            network_exposure: NetworkExposure::ExternalFacing,
            auth_lifetime_years: u16::MAX,
        });
        assert!(extreme.score <= 100);
    }
}
