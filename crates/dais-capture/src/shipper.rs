//! Capture shipper: encrypts `dais_capture.changes` batches, uploads to S3/MinIO
//! with Object Lock, deletes local rows only after confirmation, and retries on vault outage (F-12).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use dais_core::{ChangeOp, ChangeRecord};
use dais_vault::{
    batch_object_key, encrypt_batch, wrapped_key_object_key, KeyProvider, VaultError, VaultStore,
};
use serde_json::Value;
use time::OffsetDateTime;
use tokio_postgres::Client;

use crate::CaptureError;

static NEXT_BATCH_SEQ: AtomicU64 = AtomicU64::new(1);

/// Configuration for shipping capture records to the recovery vault.
#[derive(Debug, Clone)]
pub struct ShipperConfig {
    /// Project name.
    pub project: String,
    /// Environment name.
    pub env: String,
    /// Key ID used to wrap per-batch DEKs.
    pub key_id: String,
    /// Object Lock retention period in days.
    pub object_lock_days: u32,
    /// Maximum rows per shipped batch.
    pub batch_size: i64,
    /// Maximum upload attempts before returning an error.
    pub max_retries: u32,
    /// Base retry backoff in milliseconds.
    pub retry_backoff_ms: u64,
}

impl Default for ShipperConfig {
    fn default() -> Self {
        Self {
            project: "my-app".into(),
            env: "production".into(),
            key_id: "dk_default".into(),
            object_lock_days: 7,
            batch_size: 500,
            max_retries: 3,
            retry_backoff_ms: 50,
        }
    }
}

/// Metadata returned after a batch is confirmed in the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShippedBatch {
    /// Vault object key for the `.dais` batch.
    pub batch_key: String,
    /// Vault object key for the wrapped DEK.
    pub wrapped_key_key: String,
    /// SHA-256 hash of the uploaded `.dais` object.
    pub batch_hash: String,
    /// Number of capture records shipped.
    pub record_count: usize,
}

/// Encrypt `records` and upload them to `store` with Object Lock retention, retrying
/// transient vault errors up to `cfg.max_retries` times.
pub async fn ship_records_with_retry(
    records: &[ChangeRecord],
    store: &dyn VaultStore,
    kms: &dyn KeyProvider,
    cfg: &ShipperConfig,
    prev_batch_hash: &mut String,
) -> Result<ShippedBatch, VaultError> {
    let enc = encrypt_batch(
        records,
        &cfg.project,
        &cfg.env,
        &cfg.key_id,
        prev_batch_hash,
        kms,
    )?;

    let now = OffsetDateTime::now_utc();
    let yyyy = format!("{:04}", now.year());
    let mm = format!("{:02}", u8::from(now.month()));
    let dd = format!("{:02}", now.day());
    let seq = NEXT_BATCH_SEQ.fetch_add(1, Ordering::Relaxed);
    let batch_id = format!("b_{}_{}", now.unix_timestamp(), seq);

    let batch_key = batch_object_key(&cfg.project, &cfg.env, &yyyy, &mm, &dd, &batch_id);
    let key_obj = wrapped_key_object_key(&cfg.project, &cfg.env, &cfg.key_id);

    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let res = async {
            store
                .put_wrapped_key(&key_obj, enc.wrapped_dek.clone())
                .await?;
            store
                .put_batch(&batch_key, enc.blob.clone(), cfg.object_lock_days)
                .await
        }
        .await;

        match res {
            Ok(()) => {
                *prev_batch_hash = enc.batch_hash.clone();
                return Ok(ShippedBatch {
                    batch_key,
                    wrapped_key_key: key_obj,
                    batch_hash: enc.batch_hash,
                    record_count: records.len(),
                });
            }
            Err(err) => {
                if attempt >= cfg.max_retries.max(1) {
                    return Err(err);
                }
                let delay = cfg.retry_backoff_ms.saturating_mul(u64::from(attempt));
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }
    }
}

/// Read up to `cfg.batch_size` unshipped rows from `dais_capture.changes`, encrypt and
/// upload them to `store`, and delete the local rows **only after** the vault confirms.
pub async fn ship_pending_batch(
    client: &Client,
    store: &dyn VaultStore,
    kms: &dyn KeyProvider,
    cfg: &ShipperConfig,
    prev_batch_hash: &mut String,
) -> Result<Option<ShippedBatch>, CaptureError> {
    let rows = client
        .query(
            "SELECT id, txid, to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'),
                    table_name, op::text, pk, before, after, session_id, agent_id, decision_id
             FROM dais_capture.changes
             ORDER BY id ASC
             LIMIT $1;",
            &[&cfg.batch_size],
        )
        .await?;

    if rows.is_empty() {
        return Ok(None);
    }

    let mut ids = Vec::with_capacity(rows.len());
    let mut records = Vec::with_capacity(rows.len());

    for row in rows {
        let id: i64 = row.get(0);
        let op_str: String = row.get(4);
        let op = match op_str.trim() {
            "I" => ChangeOp::Insert,
            "U" => ChangeOp::Update,
            "D" => ChangeOp::Delete,
            other => {
                return Err(CaptureError::InvalidTable(format!(
                    "unexpected op '{other}' in dais_capture.changes"
                )));
            }
        };
        ids.push(id);
        records.push(ChangeRecord {
            id,
            txid: row.get(1),
            ts: row.get(2),
            table_name: row.get(3),
            op,
            pk: row.get::<_, Value>(5),
            before: row.get::<_, Option<Value>>(6),
            after: row.get::<_, Option<Value>>(7),
            session_id: row.get(8),
            agent_id: row.get(9),
            decision_id: row.get(10),
        });
    }

    let shipped = ship_records_with_retry(&records, store, kms, cfg, prev_batch_hash)
        .await
        .map_err(|e| CaptureError::InvalidTable(e.to_string()))?;

    client
        .execute(
            "DELETE FROM dais_capture.changes WHERE id = ANY($1);",
            &[&ids],
        )
        .await?;

    Ok(Some(shipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use dais_vault::{decrypt_batch, InMemoryVaultStore, LocalKeyProvider};
    use serde_json::json;

    fn sample_record(id: i64) -> ChangeRecord {
        ChangeRecord {
            id,
            txid: 100 + id,
            ts: "2026-12-05T12:00:00Z".into(),
            table_name: "public.customers".into(),
            op: ChangeOp::Delete,
            pk: json!({"id": id}),
            before: Some(json!({"id": id, "email": "user@example.com"})),
            after: None,
            session_id: Some("S1".into()),
            agent_id: Some("cursor-42".into()),
            decision_id: Some("dec_1".into()),
        }
    }

    #[tokio::test]
    async fn ships_batch_enforces_object_lock_and_recovers_after_outage() {
        let store = InMemoryVaultStore::new();
        let kms = LocalKeyProvider::from_bytes([0x77u8; 32]);
        let cfg = ShipperConfig {
            project: "my-app".into(),
            env: "production".into(),
            key_id: "dk_1".into(),
            object_lock_days: 7,
            batch_size: 100,
            max_retries: 2,
            retry_backoff_ms: 5,
        };
        let mut prev_hash = "sha256:genesis".to_string();
        let records = vec![sample_record(1), sample_record(2)];

        // Simulate vault outage: shipping must fail without advancing prev_hash.
        store.set_available(false);
        let err = ship_records_with_retry(&records, &store, &kms, &cfg, &mut prev_hash)
            .await
            .unwrap_err();
        assert!(matches!(err, VaultError::Storage(_)));
        assert_eq!(prev_hash, "sha256:genesis");

        // Vault recovers: retry succeeds, objects appear in vault, and cannot be deleted.
        store.set_available(true);
        let shipped = ship_records_with_retry(&records, &store, &kms, &cfg, &mut prev_hash)
            .await
            .unwrap();
        assert_eq!(shipped.record_count, 2);
        assert_eq!(prev_hash, shipped.batch_hash);

        let blob = store.get_object(&shipped.batch_key).await.unwrap();
        let wdek = store.get_object(&shipped.wrapped_key_key).await.unwrap();
        let (_hdr, decoded) = decrypt_batch(&blob, "my-app", "production", &wdek, &kms).unwrap();
        assert_eq!(decoded, records);

        // Object Lock prevents early deletion.
        let del_err = store.delete_object(&shipped.batch_key).await.unwrap_err();
        assert!(matches!(del_err, VaultError::RetentionLocked(_)));
    }
}
