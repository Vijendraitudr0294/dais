//! S3 / MinIO write-once vault storage with Object Lock (F-12, ARCHITECTURE §4.2).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use aws_sdk_s3::config::Region;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::ObjectLockMode;
use aws_sdk_s3::Client as S3Client;

use crate::error::VaultError;

/// Build the S3 object key for a `.dais` batch per ARCHITECTURE §4.2:
/// `<project_id>/<env>/changes/<yyyy>/<mm>/<dd>/<batch_id>.dais`.
pub fn batch_object_key(
    project: &str,
    env: &str,
    yyyy: &str,
    mm: &str,
    dd: &str,
    batch_id: &str,
) -> String {
    format!("{project}/{env}/changes/{yyyy}/{mm}/{dd}/{batch_id}.dais")
}

/// Build the S3 object key for a wrapped DEK per ARCHITECTURE §4.2:
/// `<project_id>/<env>/keys/<key_id>.wrapped`.
pub fn wrapped_key_object_key(project: &str, env: &str, key_id: &str) -> String {
    format!("{project}/{env}/keys/{key_id}.wrapped")
}

/// Build the S3 object key for a signed receipt:
/// `<project_id>/<env>/receipts/<yyyy>/<mm>/<dd>/<receipt_id>.json`.
pub fn receipt_object_key(
    project: &str,
    env: &str,
    yyyy: &str,
    mm: &str,
    dd: &str,
    receipt_id: &str,
) -> String {
    format!("{project}/{env}/receipts/{yyyy}/{mm}/{dd}/{receipt_id}.json")
}

/// Abstract S3-compatible write-once vault storage.
#[async_trait]
pub trait VaultStore: Send + Sync {
    /// Upload an encrypted `.dais` batch with Object Lock retention (`retention_days`).
    async fn put_batch(
        &self,
        key: &str,
        body: Vec<u8>,
        retention_days: u32,
    ) -> Result<(), VaultError>;

    /// Upload a wrapped DEK object.
    async fn put_wrapped_key(&self, key: &str, body: Vec<u8>) -> Result<(), VaultError>;

    /// Upload a signed receipt with Object Lock retention (`retention_days`).
    async fn put_receipt(
        &self,
        key: &str,
        body: Vec<u8>,
        retention_days: u32,
    ) -> Result<(), VaultError> {
        self.put_batch(key, body, retention_days).await
    }

    /// Fetch raw object bytes from the vault.
    async fn get_object(&self, key: &str) -> Result<Vec<u8>, VaultError>;

    /// List object keys under `prefix`.
    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, VaultError>;

    /// Attempt to delete an object (used to verify Object Lock rejects early deletion).
    async fn delete_object(&self, key: &str) -> Result<(), VaultError>;
}

/// Production/MinIO S3 vault client using `aws-sdk-s3` with Object Lock.
#[derive(Debug, Clone)]
pub struct S3VaultStore {
    client: S3Client,
    bucket: String,
}

impl S3VaultStore {
    /// Construct an S3 vault store from environment credentials and an optional custom endpoint
    /// (e.g. `http://127.0.0.1:9000` for MinIO).
    pub async fn from_env(bucket: String, region: String, endpoint_url: Option<String>) -> Self {
        let mut loader =
            aws_config::defaults(aws_config::BehaviorVersion::latest()).region(Region::new(region));
        if let Some(ep) = &endpoint_url {
            loader = loader.endpoint_url(ep);
        }
        let sdk_cfg = loader.load().await;
        let mut s3_builder = aws_sdk_s3::config::Builder::from(&sdk_cfg);
        if endpoint_url.is_some() {
            s3_builder = s3_builder.force_path_style(true);
        }
        let client = S3Client::from_conf(s3_builder.build());
        Self { client, bucket }
    }
}

#[async_trait]
impl VaultStore for S3VaultStore {
    async fn put_batch(
        &self,
        key: &str,
        body: Vec<u8>,
        retention_days: u32,
    ) -> Result<(), VaultError> {
        let retain_until =
            SystemTime::now() + Duration::from_secs(u64::from(retention_days.max(1)) * 86_400);
        let retain_dt = aws_sdk_s3::primitives::DateTime::from(retain_until);

        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .body(ByteStream::from(body))
            .object_lock_mode(ObjectLockMode::Governance)
            .object_lock_retain_until_date(retain_dt)
            .send()
            .await
            .map_err(|e| VaultError::Storage(format!("S3 put_batch '{key}' failed: {e}")))?;
        Ok(())
    }

    async fn put_wrapped_key(&self, key: &str, body: Vec<u8>) -> Result<(), VaultError> {
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(key)
            .body(ByteStream::from(body))
            .send()
            .await
            .map_err(|e| VaultError::Storage(format!("S3 put_wrapped_key '{key}' failed: {e}")))?;
        Ok(())
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, VaultError> {
        let resp = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| VaultError::Storage(format!("S3 get_object '{key}' failed: {e}")))?;
        let bytes = resp
            .body
            .collect()
            .await
            .map_err(|e| VaultError::Storage(format!("S3 read body '{key}' failed: {e}")))?;
        Ok(bytes.into_bytes().to_vec())
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, VaultError> {
        let resp = self
            .client
            .list_objects_v2()
            .bucket(&self.bucket)
            .prefix(prefix)
            .send()
            .await
            .map_err(|e| VaultError::Storage(format!("S3 list_keys '{prefix}' failed: {e}")))?;
        Ok(resp
            .contents()
            .iter()
            .filter_map(|o| o.key().map(str::to_string))
            .collect())
    }

    async fn delete_object(&self, key: &str) -> Result<(), VaultError> {
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(key)
            .send()
            .await
            .map_err(|e| VaultError::Storage(format!("S3 delete_object '{key}' failed: {e}")))?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct StoredObject {
    body: Vec<u8>,
    retain_until_unix: Option<u64>,
}

/// In-memory [`VaultStore`] with Object Lock retention enforcement and outage simulation for tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryVaultStore {
    objects: Arc<Mutex<BTreeMap<String, StoredObject>>>,
    available: Arc<AtomicBool>,
}

impl InMemoryVaultStore {
    /// Create a new available in-memory vault store.
    pub fn new() -> Self {
        Self {
            objects: Arc::new(Mutex::new(BTreeMap::new())),
            available: Arc::new(AtomicBool::new(true)),
        }
    }

    /// Simulate vault availability (`false` = vault outage).
    pub fn set_available(&self, up: bool) {
        self.available.store(up, Ordering::Release);
    }

    fn ensure_available(&self) -> Result<(), VaultError> {
        if !self.available.load(Ordering::Acquire) {
            return Err(VaultError::Storage("simulated vault outage".into()));
        }
        Ok(())
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[async_trait]
impl VaultStore for InMemoryVaultStore {
    async fn put_batch(
        &self,
        key: &str,
        body: Vec<u8>,
        retention_days: u32,
    ) -> Result<(), VaultError> {
        self.ensure_available()?;
        let retain_until = now_unix() + u64::from(retention_days.max(1)) * 86_400;
        let mut guard = self
            .objects
            .lock()
            .map_err(|_| VaultError::Storage("lock poisoned".into()))?;
        if let Some(existing) = guard.get(key) {
            if existing.retain_until_unix.is_some_and(|t| t > now_unix()) {
                return Err(VaultError::RetentionLocked(key.to_string()));
            }
        }
        guard.insert(
            key.to_string(),
            StoredObject {
                body,
                retain_until_unix: Some(retain_until),
            },
        );
        Ok(())
    }

    async fn put_wrapped_key(&self, key: &str, body: Vec<u8>) -> Result<(), VaultError> {
        self.ensure_available()?;
        let mut guard = self
            .objects
            .lock()
            .map_err(|_| VaultError::Storage("lock poisoned".into()))?;
        guard.insert(
            key.to_string(),
            StoredObject {
                body,
                retain_until_unix: None,
            },
        );
        Ok(())
    }

    async fn get_object(&self, key: &str) -> Result<Vec<u8>, VaultError> {
        self.ensure_available()?;
        let guard = self
            .objects
            .lock()
            .map_err(|_| VaultError::Storage("lock poisoned".into()))?;
        guard
            .get(key)
            .map(|o| o.body.clone())
            .ok_or_else(|| VaultError::Storage(format!("object not found: '{key}'")))
    }

    async fn list_keys(&self, prefix: &str) -> Result<Vec<String>, VaultError> {
        self.ensure_available()?;
        let guard = self
            .objects
            .lock()
            .map_err(|_| VaultError::Storage("lock poisoned".into()))?;
        Ok(guard
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    async fn delete_object(&self, key: &str) -> Result<(), VaultError> {
        self.ensure_available()?;
        let mut guard = self
            .objects
            .lock()
            .map_err(|_| VaultError::Storage("lock poisoned".into()))?;
        if let Some(existing) = guard.get(key) {
            if existing.retain_until_unix.is_some_and(|t| t > now_unix()) {
                return Err(VaultError::RetentionLocked(key.to_string()));
            }
        }
        guard.remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn object_lock_prevents_early_deletion() {
        let store = InMemoryVaultStore::new();
        let key = batch_object_key("my-app", "production", "2026", "12", "05", "b_1");
        store
            .put_batch(&key, b"encrypted".to_vec(), 7)
            .await
            .unwrap();

        let err = store.delete_object(&key).await.unwrap_err();
        assert!(matches!(err, VaultError::RetentionLocked(_)));
    }
}
