//! Vault-backed receipt generation and shipping for decisions and undos (`F-16`, `T-031`).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use dais_core::{
    Decision, DecisionAction, Mode, Receipt, ReceiptAction, ReceiptActor, ReceiptDecision,
    ReceiptRecovery,
};
use dais_vault::{receipt_object_key, VaultStore};
use ed25519_dalek::{SigningKey, VerifyingKey};
use sha2::{Digest as _, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::sync::Mutex;

use crate::{
    canonical_json_bytes, verify_chain, ChainVerificationReport, ReceiptChainBuilder, ReceiptError,
};

/// Parameters for recording a policy decision receipt.
#[derive(Debug, Clone)]
pub struct DecisionReceiptParams {
    /// Actor / agent identifier.
    pub agent: String,
    /// Human approver or operator identity, if known.
    pub human: Option<String>,
    /// Session identifier (`S...`).
    pub session: String,
    /// Statement kind (e.g. `DELETE`, `UPDATE`, `DROP TABLE`).
    pub kind: String,
    /// Affected table names (schema-qualified when known).
    pub tables: Vec<String>,
    /// Estimated or affected row count.
    pub rows: u64,
    /// SHA-256 hash of the normalised SQL statement (`sha256:...`).
    pub sql_hash: String,
    /// Policy decision produced by `PolicyEngine`.
    pub decision: Decision,
    /// Human approver identity when a held statement was approved.
    pub approver: Option<String>,
    /// Active mode (`shadow` or `enforce`).
    pub mode: Mode,
    /// Vault batch IDs capturing before-images (empty if blocked/no rows).
    pub batch_ids: Vec<String>,
    /// Handle for selective undo (typically session ID).
    pub undo_handle: String,
}

/// Parameters for recording an undo execution receipt.
#[derive(Debug, Clone)]
pub struct UndoReceiptParams {
    /// Operator or system initiating the undo.
    pub agent: String,
    /// Human operator identity.
    pub human: Option<String>,
    /// Undo session identifier.
    pub session: String,
    /// Affected table names.
    pub tables: Vec<String>,
    /// Number of inverse operations applied.
    pub rows: u64,
    /// Vault batch IDs that were undone.
    pub batch_ids: Vec<String>,
    /// Original target session/handle that was undone.
    pub undo_handle: String,
    /// Active mode (`shadow` or `enforce`).
    pub mode: Mode,
}

/// Computes `sha256:<hex>` of whitespace-normalised SQL (never stores raw SQL literals).
#[must_use]
pub fn hash_sql_normalized(sql: &str) -> String {
    let normalized = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hex = String::with_capacity("sha256:".len() + digest.len() * 2);
    hex.push_str("sha256:");
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Signs hash-chained receipts and ships each receipt to a write-once [`VaultStore`].
pub struct ReceiptShipper {
    chain: Mutex<ReceiptChainBuilder>,
    vault: Arc<dyn VaultStore>,
    project: String,
    env: String,
    retention_days: u32,
    next_seq: AtomicU64,
}

impl std::fmt::Debug for ReceiptShipper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiptShipper")
            .field("project", &self.project)
            .field("env", &self.env)
            .field("retention_days", &self.retention_days)
            .finish_non_exhaustive()
    }
}

impl ReceiptShipper {
    /// Creates a new [`ReceiptShipper`] targeting `vault`.
    #[must_use]
    pub fn new(
        signing_key: SigningKey,
        key_id: impl Into<String>,
        vault: Arc<dyn VaultStore>,
        project: impl Into<String>,
        env: impl Into<String>,
        retention_days: u32,
        initial_prev: Option<String>,
    ) -> Self {
        Self {
            chain: Mutex::new(ReceiptChainBuilder::new(signing_key, key_id, initial_prev)),
            vault,
            project: project.into(),
            env: env.into(),
            retention_days: retention_days.max(1),
            next_seq: AtomicU64::new(1),
        }
    }

    /// Returns the vault prefix `<project>/<env>/receipts/` where receipts are stored.
    #[must_use]
    pub fn vault_prefix(&self) -> String {
        format!("{}/{}/receipts/", self.project, self.env)
    }

    /// Builds, chains, signs, and ships a receipt for a policy decision.
    ///
    /// # Errors
    /// Returns [`ReceiptError`] if signing, canonicalisation, or vault upload fails.
    pub async fn record_decision(
        &self,
        params: DecisionReceiptParams,
    ) -> Result<Receipt, ReceiptError> {
        let result_label = if params.decision.shadow {
            match params.decision.action {
                DecisionAction::Block => "would_block",
                DecisionAction::Hold | DecisionAction::Quarantine => "would_hold",
                DecisionAction::Allow => "allowed",
            }
        } else {
            match params.decision.action {
                DecisionAction::Allow => "allowed",
                DecisionAction::Block => "blocked",
                DecisionAction::Hold => "held",
                DecisionAction::Quarantine => "quarantined",
            }
        };

        let now = OffsetDateTime::now_utc();
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let receipt = Receipt {
            v: 1,
            id: format!("rcpt_{:08}_{seq:06}", now.unix_timestamp()),
            ts: now
                .format(&Rfc3339)
                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string()),
            project: self.project.clone(),
            env: self.env.clone(),
            actor: ReceiptActor {
                agent: params.agent,
                human: params.human,
                session: params.session,
            },
            action: ReceiptAction {
                kind: params.kind,
                tables: params.tables,
                rows: params.rows,
                sql_hash: params.sql_hash,
            },
            decision: ReceiptDecision {
                result: result_label.to_string(),
                rule: params
                    .decision
                    .rule
                    .unwrap_or_else(|| "default_allow".to_string()),
                approver: params.approver,
                mode: params.mode,
            },
            recovery: ReceiptRecovery {
                batch_ids: params.batch_ids,
                undo_handle: params.undo_handle,
            },
            prev: String::new(),
            alg: String::new(),
            key_id: String::new(),
            sig: String::new(),
        };

        self.append_and_ship(receipt, now).await
    }

    /// Builds, chains, signs, and ships a receipt for a selective undo operation.
    ///
    /// # Errors
    /// Returns [`ReceiptError`] if signing, canonicalisation, or vault upload fails.
    pub async fn record_undo(&self, params: UndoReceiptParams) -> Result<Receipt, ReceiptError> {
        let now = OffsetDateTime::now_utc();
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let receipt = Receipt {
            v: 1,
            id: format!("rcpt_{:08}_{seq:06}", now.unix_timestamp()),
            ts: now
                .format(&Rfc3339)
                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string()),
            project: self.project.clone(),
            env: self.env.clone(),
            actor: ReceiptActor {
                agent: params.agent,
                human: params.human,
                session: params.session,
            },
            action: ReceiptAction {
                kind: "UNDO".to_string(),
                tables: params.tables,
                rows: params.rows,
                sql_hash: hash_sql_normalized(&format!("UNDO {}", params.undo_handle)),
            },
            decision: ReceiptDecision {
                result: "undone".to_string(),
                rule: "selective_undo".to_string(),
                approver: None,
                mode: params.mode,
            },
            recovery: ReceiptRecovery {
                batch_ids: params.batch_ids,
                undo_handle: params.undo_handle,
            },
            prev: String::new(),
            alg: String::new(),
            key_id: String::new(),
            sig: String::new(),
        };

        self.append_and_ship(receipt, now).await
    }

    async fn append_and_ship(
        &self,
        receipt: Receipt,
        now: OffsetDateTime,
    ) -> Result<Receipt, ReceiptError> {
        let signed = {
            let mut guard = self.chain.lock().await;
            guard.append(receipt)?
        };

        let yyyy = format!("{:04}", now.year());
        let mm = format!("{:02}", u8::from(now.month()));
        let dd = format!("{:02}", now.day());
        let key = receipt_object_key(&self.project, &self.env, &yyyy, &mm, &dd, &signed.id);

        let val = serde_json::to_value(&signed)?;
        let bytes = canonical_json_bytes(&val)?;
        self.vault
            .put_receipt(&key, bytes, self.retention_days)
            .await
            .map_err(|e| ReceiptError::Vault(e.to_string()))?;

        Ok(signed)
    }
}

/// Fetches all receipts under `prefix` from `vault`, orders them by ID, and verifies the chain.
///
/// # Errors
/// Returns [`ReceiptError`] if vault listing/reading fails or chain verification detects tampering.
pub async fn verify_vault_receipts<F>(
    vault: &dyn VaultStore,
    prefix: &str,
    key_resolver: F,
    expected_initial_prev: Option<&str>,
) -> Result<(Vec<Receipt>, ChainVerificationReport), ReceiptError>
where
    F: Fn(&str) -> Option<VerifyingKey>,
{
    let mut keys = vault
        .list_keys(prefix)
        .await
        .map_err(|e| ReceiptError::Vault(e.to_string()))?;
    keys.sort();

    let mut receipts = Vec::with_capacity(keys.len());
    for key in keys {
        let bytes = vault
            .get_object(&key)
            .await
            .map_err(|e| ReceiptError::Vault(e.to_string()))?;
        let receipt: Receipt = serde_json::from_slice(&bytes)?;
        receipts.push(receipt);
    }

    receipts.sort_by(|a, b| a.id.cmp(&b.id));
    let report = verify_chain(&receipts, key_resolver, expected_initial_prev)?;
    Ok((receipts, report))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dais_vault::InMemoryVaultStore;

    #[tokio::test]
    async fn ships_decision_and_undo_receipts_and_verifies_chain_in_vault() {
        let sk = SigningKey::from_bytes(&[21u8; 32]);
        let vk = sk.verifying_key();
        let vault = Arc::new(InMemoryVaultStore::new());

        let shipper = ReceiptShipper::new(
            sk,
            "rk_test_ship",
            vault.clone(),
            "demo-proj",
            "production",
            7,
            None,
        );

        let r1 = shipper
            .record_decision(DecisionReceiptParams {
                agent: "claude-code".into(),
                human: None,
                session: "S1".into(),
                kind: "DELETE".into(),
                tables: vec!["public.orders".into()],
                rows: 5,
                sql_hash: hash_sql_normalized("DELETE FROM public.orders WHERE id < 6"),
                decision: Decision {
                    action: DecisionAction::Allow,
                    shadow: false,
                    rule: None,
                    reason: "allowed".into(),
                },
                approver: None,
                mode: Mode::Enforce,
                batch_ids: vec!["batch_01".into()],
                undo_handle: "S1".into(),
            })
            .await
            .unwrap();

        let r2 = shipper
            .record_decision(DecisionReceiptParams {
                agent: "claude-code".into(),
                human: None,
                session: "S1".into(),
                kind: "TRUNCATE".into(),
                tables: vec!["public.orders".into()],
                rows: 0,
                sql_hash: hash_sql_normalized("TRUNCATE public.orders"),
                decision: Decision {
                    action: DecisionAction::Block,
                    shadow: false,
                    rule: Some("truncate".into()),
                    reason: "blocked".into(),
                },
                approver: None,
                mode: Mode::Enforce,
                batch_ids: vec![],
                undo_handle: "S1".into(),
            })
            .await
            .unwrap();

        let r3 = shipper
            .record_undo(UndoReceiptParams {
                agent: "dais-cli".into(),
                human: Some("alice@example.com".into()),
                session: "U1".into(),
                tables: vec!["public.orders".into()],
                rows: 5,
                batch_ids: vec!["batch_01".into()],
                undo_handle: "S1".into(),
                mode: Mode::Enforce,
            })
            .await
            .unwrap();

        assert_ne!(r1.id, r2.id);
        assert_ne!(r2.id, r3.id);

        let (loaded, report) = verify_vault_receipts(
            vault.as_ref(),
            &shipper.vault_prefix(),
            |kid| (kid == "rk_test_ship").then_some(vk),
            None,
        )
        .await
        .unwrap();

        assert_eq!(loaded.len(), 3);
        assert_eq!(report.verified_count, 3);
        assert_eq!(loaded[0].decision.result, "allowed");
        assert_eq!(loaded[1].decision.result, "blocked");
        assert_eq!(loaded[2].decision.result, "undone");
    }
}
