//! Key management interface (KMS) and development local key provider (F-13).

use std::fs;
use std::future::Future;
use std::path::Path;

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};
use aws_sdk_kms::config::Region;
use aws_sdk_kms::error::DisplayErrorContext;
use aws_sdk_kms::primitives::Blob;
use aws_sdk_kms::types::DataKeySpec;
use aws_sdk_kms::Client as KmsClient;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::VaultError;

/// Envelope-encryption key provider interface (cloud KMS in prod, local file in dev).
pub trait KeyProvider: Send + Sync {
    /// Wrap a 256-bit data encryption key (DEK) under `key_id`.
    fn wrap_dek(&self, key_id: &str, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError>;

    /// Unwrap a 256-bit data encryption key (DEK) using `key_id`.
    fn unwrap_dek(&self, key_id: &str, wrapped: &[u8]) -> Result<[u8; 32], VaultError>;
}

/// Local 256-bit AES-GCM key-wrapping provider for development/testing only.
#[derive(Debug, Clone)]
pub struct LocalKeyProvider {
    kek: [u8; 32],
}

impl LocalKeyProvider {
    /// Create a provider from an in-memory 256-bit key-encryption key.
    pub fn from_bytes(kek: [u8; 32]) -> Self {
        Self { kek }
    }

    /// Load a 32-byte key from `path`, or generate and persist one if missing.
    pub fn from_file_or_create(path: impl AsRef<Path>) -> Result<Self, VaultError> {
        let p = path.as_ref();
        if p.exists() {
            let bytes = fs::read(p)?;
            if bytes.len() != 32 {
                return Err(VaultError::KeyManagement(format!(
                    "local key file '{}' must be exactly 32 bytes (got {})",
                    p.display(),
                    bytes.len()
                )));
            }
            let mut kek = [0u8; 32];
            kek.copy_from_slice(&bytes);
            return Ok(Self { kek });
        }

        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let generated = Aes256Gcm::generate_key(OsRng);
        let mut kek = [0u8; 32];
        kek.copy_from_slice(generated.as_slice());
        fs::write(p, kek)?;
        Ok(Self { kek })
    }
}

impl KeyProvider for LocalKeyProvider {
    fn wrap_dek(&self, key_id: &str, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        let key = Key::<Aes256Gcm>::from_slice(&self.kek);
        let cipher = Aes256Gcm::new(key);
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: dek.as_slice(),
                    aad: key_id.as_bytes(),
                },
            )
            .map_err(|e| VaultError::KeyManagement(format!("DEK wrap failed: {e}")))?;

        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(nonce.as_slice());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn unwrap_dek(&self, key_id: &str, wrapped: &[u8]) -> Result<[u8; 32], VaultError> {
        if wrapped.len() < 12 + 16 {
            return Err(VaultError::KeyManagement("wrapped DEK is too short".into()));
        }
        let (nonce_bytes, ct) = wrapped.split_at(12);
        let key = Key::<Aes256Gcm>::from_slice(&self.kek);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(nonce_bytes);
        let pt = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: key_id.as_bytes(),
                },
            )
            .map_err(|e| VaultError::KeyManagement(format!("DEK unwrap failed: {e}")))?;

        if pt.len() != 32 {
            return Err(VaultError::KeyManagement(format!(
                "unwrapped DEK has invalid length {}",
                pt.len()
            )));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&pt);
        Ok(dek)
    }
}

/// Pluggable external KMS/HSM backend for wrapping and unwrapping DEKs (`v0.2.3`).
pub trait CloudKmsBackend: Send + Sync {
    /// Encrypt a plaintext 256-bit DEK under `kms_key_arn` with `aad` context.
    fn kms_encrypt(
        &self,
        kms_key_arn: &str,
        aad: &[u8],
        dek: &[u8; 32],
    ) -> Result<Vec<u8>, VaultError>;

    /// Decrypt a wrapped DEK ciphertext under `kms_key_arn` with `aad` context.
    fn kms_decrypt(
        &self,
        kms_key_arn: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<[u8; 32], VaultError>;
}

/// Configuration for cloud KMS key-wrapping (`AWS KMS` / `GCP KMS` / `Azure Key Vault`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudKmsConfig {
    pub provider: String,
    pub key_arn: String,
    pub require_pqc_transport: bool,
}

/// Envelope [`KeyProvider`] delegating DEK wrap/unwrap to a [`CloudKmsBackend`].
pub struct EnvelopeKmsKeyProvider<B: CloudKmsBackend> {
    config: CloudKmsConfig,
    backend: B,
}

impl<B: CloudKmsBackend> EnvelopeKmsKeyProvider<B> {
    /// Create a new cloud-KMS-backed key provider, failing closed if `key_arn` is empty.
    pub fn new(config: CloudKmsConfig, backend: B) -> Result<Self, VaultError> {
        if config.key_arn.trim().is_empty() {
            return Err(VaultError::KeyManagement(
                "cloud KMS key_arn must not be empty".to_string(),
            ));
        }
        Ok(Self { config, backend })
    }

    /// Return the configured KMS metadata without exposing secrets.
    #[must_use]
    pub fn config(&self) -> &CloudKmsConfig {
        &self.config
    }
}

impl<B: CloudKmsBackend> KeyProvider for EnvelopeKmsKeyProvider<B> {
    fn wrap_dek(&self, key_id: &str, dek: &[u8; 32]) -> Result<Vec<u8>, VaultError> {
        self.backend
            .kms_encrypt(&self.config.key_arn, key_id.as_bytes(), dek)
    }

    fn unwrap_dek(&self, key_id: &str, wrapped: &[u8]) -> Result<[u8; 32], VaultError> {
        self.backend
            .kms_decrypt(&self.config.key_arn, key_id.as_bytes(), wrapped)
    }
}

const KMS_AAD_CONTEXT_KEY: &str = "dais_aad";

/// Plaintext 256-bit DEK and its KMS-wrapped ciphertext returned by
/// [`AwsKmsBackend::generate_data_key`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct GeneratedDataKey {
    /// Plaintext 256-bit data encryption key (zeroized on drop).
    pub plaintext_dek: [u8; 32],
    /// KMS-encrypted DEK ciphertext blob.
    #[zeroize(skip)]
    pub ciphertext_blob: Vec<u8>,
}

impl std::fmt::Debug for GeneratedDataKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedDataKey")
            .field("plaintext_dek", &"[REDACTED]")
            .field("ciphertext_blob_len", &self.ciphertext_blob.len())
            .finish()
    }
}

/// Live AWS KMS backend using `aws-sdk-kms` and `aws-config` (`v0.2.3`).
#[derive(Debug, Clone)]
pub struct AwsKmsBackend {
    client: KmsClient,
    default_key_id: Option<String>,
}

impl AwsKmsBackend {
    /// Construct an [`AwsKmsBackend`] from environment credentials, an optional
    /// AWS region override, and an optional custom endpoint URL (e.g. LocalStack).
    pub async fn from_env(
        region: Option<String>,
        endpoint_url: Option<String>,
    ) -> Result<Self, VaultError> {
        let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
        if let Some(r) = region.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            loader = loader.region(Region::new(r.to_string()));
        }
        if let Some(ep) = endpoint_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            loader = loader.endpoint_url(ep);
        }
        let sdk_cfg = loader.load().await;
        Ok(Self::from_client(KmsClient::new(&sdk_cfg)))
    }

    /// Construct an [`AwsKmsBackend`] from an existing [`aws_sdk_kms::Client`].
    #[must_use]
    pub fn from_client(client: KmsClient) -> Self {
        Self {
            client,
            default_key_id: None,
        }
    }

    /// Configure a default KMS key ARN or alias (`alias/...`) for calls that
    /// pass an empty `kms_key_arn`.
    pub fn with_key_id(mut self, key_id: impl Into<String>) -> Result<Self, VaultError> {
        let trimmed = key_id.into().trim().to_string();
        if trimmed.is_empty() {
            return Err(VaultError::KeyManagement(
                "AWS KMS key ARN or alias must not be empty".to_string(),
            ));
        }
        self.default_key_id = Some(trimmed);
        Ok(self)
    }

    /// Return the configured default KMS key ARN or alias, if any.
    #[must_use]
    pub fn default_key_id(&self) -> Option<&str> {
        self.default_key_id.as_deref()
    }

    /// Generate a fresh 256-bit data encryption key (`AES_256`) via AWS KMS
    /// `GenerateDataKey`, binding `aad` as KMS encryption context when non-empty.
    pub fn generate_data_key(
        &self,
        kms_key_arn: &str,
        aad: &[u8],
    ) -> Result<GeneratedDataKey, VaultError> {
        let key_id = self.resolve_key_id(kms_key_arn)?;
        self.block_on(self.generate_data_key_async(key_id, aad))
    }

    /// Decrypt a KMS-wrapped data key ciphertext, verifying `kms_key_arn` and `aad`.
    pub fn decrypt_data_key(
        &self,
        kms_key_arn: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<[u8; 32], VaultError> {
        self.kms_decrypt(kms_key_arn, aad, ciphertext)
    }

    fn resolve_key_id<'a>(&'a self, kms_key_arn: &'a str) -> Result<&'a str, VaultError> {
        let trimmed = kms_key_arn.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
        self.default_key_id.as_deref().ok_or_else(|| {
            VaultError::KeyManagement("AWS KMS key ARN or alias must not be empty".to_string())
        })
    }

    fn block_on<F, T>(&self, fut: F) -> Result<T, VaultError>
    where
        F: Future<Output = Result<T, VaultError>> + Send,
        T: Send,
    {
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                if matches!(
                    handle.runtime_flavor(),
                    tokio::runtime::RuntimeFlavor::MultiThread
                ) {
                    tokio::task::block_in_place(|| handle.block_on(fut))
                } else {
                    std::thread::scope(|s| {
                        s.spawn(|| run_in_current_thread_rt(fut))
                            .join()
                            .map_err(|_| {
                                VaultError::KeyManagement(
                                    "AWS KMS worker thread panicked".to_string(),
                                )
                            })?
                    })
                }
            }
            Err(_) => run_in_current_thread_rt(fut),
        }
    }

    async fn kms_encrypt_async(
        &self,
        key_id: &str,
        aad: &[u8],
        dek: &[u8; 32],
    ) -> Result<Vec<u8>, VaultError> {
        let mut req = self
            .client
            .encrypt()
            .key_id(key_id)
            .plaintext(Blob::new(dek.as_slice()));
        if !aad.is_empty() {
            req = req.encryption_context(KMS_AAD_CONTEXT_KEY, hex_encode(aad));
        }
        let resp = req.send().await.map_err(|e| {
            VaultError::KeyManagement(format!(
                "AWS KMS encrypt failed for '{key_id}': {}",
                DisplayErrorContext(&e)
            ))
        })?;
        let blob = resp.ciphertext_blob.ok_or_else(|| {
            VaultError::KeyManagement(format!(
                "AWS KMS encrypt returned empty ciphertext_blob for '{key_id}'"
            ))
        })?;
        let bytes = blob.into_inner();
        if bytes.is_empty() {
            return Err(VaultError::KeyManagement(format!(
                "AWS KMS encrypt returned zero-byte ciphertext_blob for '{key_id}'"
            )));
        }
        Ok(bytes)
    }

    async fn kms_decrypt_async(
        &self,
        key_id: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<[u8; 32], VaultError> {
        let mut req = self
            .client
            .decrypt()
            .key_id(key_id)
            .ciphertext_blob(Blob::new(ciphertext));
        if !aad.is_empty() {
            req = req.encryption_context(KMS_AAD_CONTEXT_KEY, hex_encode(aad));
        }
        let resp = req.send().await.map_err(|e| {
            VaultError::KeyManagement(format!(
                "AWS KMS decrypt failed for '{key_id}': {}",
                DisplayErrorContext(&e)
            ))
        })?;
        let pt = resp.plaintext().ok_or_else(|| {
            VaultError::KeyManagement(format!(
                "AWS KMS decrypt returned empty plaintext for '{key_id}'"
            ))
        })?;
        extract_dek_bytes(pt.as_ref(), "decrypt")
    }

    async fn generate_data_key_async(
        &self,
        key_id: &str,
        aad: &[u8],
    ) -> Result<GeneratedDataKey, VaultError> {
        let mut req = self
            .client
            .generate_data_key()
            .key_id(key_id)
            .key_spec(DataKeySpec::Aes256);
        if !aad.is_empty() {
            req = req.encryption_context(KMS_AAD_CONTEXT_KEY, hex_encode(aad));
        }
        let resp = req.send().await.map_err(|e| {
            VaultError::KeyManagement(format!(
                "AWS KMS generate_data_key failed for '{key_id}': {}",
                DisplayErrorContext(&e)
            ))
        })?;
        let pt = resp.plaintext().ok_or_else(|| {
            VaultError::KeyManagement(format!(
                "AWS KMS generate_data_key returned empty plaintext for '{key_id}'"
            ))
        })?;
        let plaintext_dek = extract_dek_bytes(pt.as_ref(), "generate_data_key")?;
        let ciphertext_blob = resp
            .ciphertext_blob
            .ok_or_else(|| {
                VaultError::KeyManagement(format!(
                    "AWS KMS generate_data_key returned empty ciphertext_blob for '{key_id}'"
                ))
            })?
            .into_inner();
        if ciphertext_blob.is_empty() {
            return Err(VaultError::KeyManagement(format!(
                "AWS KMS generate_data_key returned zero-byte ciphertext_blob for '{key_id}'"
            )));
        }
        Ok(GeneratedDataKey {
            plaintext_dek,
            ciphertext_blob,
        })
    }
}

impl CloudKmsBackend for AwsKmsBackend {
    fn kms_encrypt(
        &self,
        kms_key_arn: &str,
        aad: &[u8],
        dek: &[u8; 32],
    ) -> Result<Vec<u8>, VaultError> {
        let key_id = self.resolve_key_id(kms_key_arn)?;
        self.block_on(self.kms_encrypt_async(key_id, aad, dek))
    }

    fn kms_decrypt(
        &self,
        kms_key_arn: &str,
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<[u8; 32], VaultError> {
        let key_id = self.resolve_key_id(kms_key_arn)?;
        if ciphertext.is_empty() {
            return Err(VaultError::KeyManagement(
                "AWS KMS ciphertext must not be empty".to_string(),
            ));
        }
        self.block_on(self.kms_decrypt_async(key_id, aad, ciphertext))
    }
}

fn run_in_current_thread_rt<F, T>(fut: F) -> Result<T, VaultError>
where
    F: Future<Output = Result<T, VaultError>>,
{
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| VaultError::KeyManagement(format!("failed to create AWS KMS runtime: {e}")))?;
    rt.block_on(fut)
}

fn extract_dek_bytes(pt: &[u8], op: &str) -> Result<[u8; 32], VaultError> {
    if pt.len() != 32 {
        return Err(VaultError::KeyManagement(format!(
            "AWS KMS {op} returned DEK with invalid length {}",
            pt.len()
        )));
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(pt);
    Ok(dek)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn local_key_provider_roundtrips_and_binds_key_id() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_path_buf();
        drop(tmp);
        let _ = fs::remove_file(&path);

        let p1 = LocalKeyProvider::from_file_or_create(&path).unwrap();
        let p2 = LocalKeyProvider::from_file_or_create(&path).unwrap();

        let dek = [0x5Au8; 32];
        let wrapped = p1.wrap_dek("dk_test_1", &dek).unwrap();
        let unwrapped = p2.unwrap_dek("dk_test_1", &wrapped).unwrap();
        assert_eq!(unwrapped, dek);

        // Wrong key_id AAD must fail unwrap.
        assert!(p2.unwrap_dek("dk_other", &wrapped).is_err());
        let _ = fs::remove_file(&path);
    }

    struct MockCloudKms(LocalKeyProvider);
    impl CloudKmsBackend for MockCloudKms {
        fn kms_encrypt(
            &self,
            kms_key_arn: &str,
            aad: &[u8],
            dek: &[u8; 32],
        ) -> Result<Vec<u8>, VaultError> {
            let scoped = format!("{kms_key_arn}:{}", String::from_utf8_lossy(aad));
            self.0.wrap_dek(&scoped, dek)
        }

        fn kms_decrypt(
            &self,
            kms_key_arn: &str,
            aad: &[u8],
            ciphertext: &[u8],
        ) -> Result<[u8; 32], VaultError> {
            let scoped = format!("{kms_key_arn}:{}", String::from_utf8_lossy(aad));
            self.0.unwrap_dek(&scoped, ciphertext)
        }
    }

    #[test]
    fn cloud_kms_provider_rejects_empty_arn_and_roundtrips_dek() {
        assert!(EnvelopeKmsKeyProvider::new(
            CloudKmsConfig {
                provider: "aws-kms".into(),
                key_arn: "   ".into(),
                require_pqc_transport: true,
            },
            MockCloudKms(LocalKeyProvider::from_bytes([0x11u8; 32])),
        )
        .is_err());

        let kms = EnvelopeKmsKeyProvider::new(
            CloudKmsConfig {
                provider: "aws-kms".into(),
                key_arn: "arn:aws:kms:us-east-1:000000000000:key/test".into(),
                require_pqc_transport: true,
            },
            MockCloudKms(LocalKeyProvider::from_bytes([0x22u8; 32])),
        )
        .unwrap();

        let dek = [0x99u8; 32];
        let wrapped = kms.wrap_dek("batch-1", &dek).unwrap();
        assert_eq!(kms.unwrap_dek("batch-1", &wrapped).unwrap(), dek);
        assert!(kms.unwrap_dek("batch-other", &wrapped).is_err());
    }

    mod aws_kms_tests {
        use super::*;
        use aws_sdk_kms::config::{BehaviorVersion, Credentials};
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine;
        use std::collections::BTreeMap;
        use std::sync::{Arc, Mutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum MockFailure {
            None,
            ShortPlaintext,
            EmptyCiphertext,
            AccessDenied,
        }

        struct MockKmsState {
            provider: LocalKeyProvider,
            failure: MockFailure,
        }

        struct MockServerGuard {
            endpoint: String,
            shutdown: Option<tokio::sync::oneshot::Sender<()>>,
            thread: Option<std::thread::JoinHandle<()>>,
        }

        impl Drop for MockServerGuard {
            fn drop(&mut self) {
                if let Some(tx) = self.shutdown.take() {
                    let _ = tx.send(());
                }
                if let Some(handle) = self.thread.take() {
                    let _ = handle.join();
                }
            }
        }

        fn spawn_mock_kms_server(failure: MockFailure) -> MockServerGuard {
            let (addr_tx, addr_rx) = std::sync::mpsc::channel::<String>();
            let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();

            let thread = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    let _ = addr_tx.send(format!("http://{addr}"));
                    let state = Arc::new(Mutex::new(MockKmsState {
                        provider: LocalKeyProvider::from_bytes([0x42u8; 32]),
                        failure,
                    }));

                    loop {
                        tokio::select! {
                            _ = &mut shutdown_rx => break,
                            accepted = listener.accept() => {
                                let Ok((mut socket, _)) = accepted else {
                                    break;
                                };
                                let state = Arc::clone(&state);
                                tokio::spawn(async move {
                                    let mut buf = Vec::new();
                                    let mut tmp = [0u8; 4096];
                                    let header_end;
                                    loop {
                                        let n = match socket.read(&mut tmp).await {
                                            Ok(0) | Err(_) => return,
                                            Ok(n) => n,
                                        };
                                        buf.extend_from_slice(&tmp[..n]);
                                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                            header_end = pos + 4;
                                            break;
                                        }
                                    }

                                    let headers_str = String::from_utf8_lossy(&buf[..header_end]).to_string();
                                    let mut content_len = 0usize;
                                    let mut target = String::new();
                                    for line in headers_str.lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            let kl = k.trim().to_ascii_lowercase();
                                            let vv = v.trim();
                                            if kl == "content-length" {
                                                content_len = vv.parse::<usize>().unwrap_or(0);
                                            } else if kl == "x-amz-target" {
                                                target = vv.to_string();
                                            }
                                        }
                                    }

                                    while buf.len() < header_end + content_len {
                                        let n = match socket.read(&mut tmp).await {
                                            Ok(0) | Err(_) => return,
                                            Ok(n) => n,
                                        };
                                        buf.extend_from_slice(&tmp[..n]);
                                    }
                                    let body_bytes = &buf[header_end..header_end + content_len];
                                    let req_json: serde_json::Value =
                                        serde_json::from_slice(body_bytes).unwrap_or_default();

                                    let (status, resp_body) = handle_kms_request(&state, &target, &req_json);
                                    let resp_str = resp_body.to_string();
                                    let http = format!(
                                        "HTTP/1.1 {status}\r\nContent-Type: application/x-amz-json-1.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_str}",
                                        resp_str.len()
                                    );
                                    let _ = socket.write_all(http.as_bytes()).await;
                                });
                            }
                        }
                    }
                });
            });

            let endpoint = addr_rx.recv().unwrap();
            MockServerGuard {
                endpoint,
                shutdown: Some(shutdown_tx),
                thread: Some(thread),
            }
        }

        fn aad_scope(req: &serde_json::Value) -> String {
            let key_id = req["KeyId"].as_str().unwrap_or_default();
            let ctx: BTreeMap<String, String> = req["EncryptionContext"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            let ctx_json = serde_json::to_string(&ctx).unwrap_or_default();
            format!("{key_id}|{ctx_json}")
        }

        fn handle_kms_request(
            state: &Mutex<MockKmsState>,
            target: &str,
            req: &serde_json::Value,
        ) -> (&'static str, serde_json::Value) {
            let guard = state.lock().unwrap();
            match guard.failure {
                MockFailure::AccessDenied => {
                    return (
                        "400 Bad Request",
                        serde_json::json!({
                            "__type": "AccessDeniedException",
                            "message": "User is not authorized to perform kms operation"
                        }),
                    );
                }
                MockFailure::EmptyCiphertext => {
                    return ("200 OK", serde_json::json!({ "KeyId": req["KeyId"] }));
                }
                MockFailure::ShortPlaintext if target == "TrentService.Decrypt" => {
                    return (
                        "200 OK",
                        serde_json::json!({
                            "Plaintext": BASE64.encode([0x11u8; 16]),
                            "KeyId": req["KeyId"]
                        }),
                    );
                }
                MockFailure::ShortPlaintext if target == "TrentService.GenerateDataKey" => {
                    return (
                        "200 OK",
                        serde_json::json!({
                            "Plaintext": BASE64.encode([0x11u8; 16]),
                            "CiphertextBlob": BASE64.encode(b"mock-ct"),
                            "KeyId": req["KeyId"]
                        }),
                    );
                }
                _ => {}
            }

            let scope = aad_scope(req);
            match target {
                "TrentService.Encrypt" => {
                    let pt_b64 = req["Plaintext"].as_str().unwrap_or_default();
                    let pt = BASE64.decode(pt_b64).unwrap_or_default();
                    if pt.len() != 32 {
                        return (
                            "400 Bad Request",
                            serde_json::json!({
                                "__type": "ValidationException",
                                "message": "expected 32-byte DEK"
                            }),
                        );
                    }
                    let mut dek = [0u8; 32];
                    dek.copy_from_slice(&pt);
                    let ct = guard.provider.wrap_dek(&scope, &dek).unwrap();
                    (
                        "200 OK",
                        serde_json::json!({
                            "CiphertextBlob": BASE64.encode(ct),
                            "KeyId": req["KeyId"]
                        }),
                    )
                }
                "TrentService.Decrypt" => {
                    let ct_b64 = req["CiphertextBlob"].as_str().unwrap_or_default();
                    let ct = BASE64.decode(ct_b64).unwrap_or_default();
                    match guard.provider.unwrap_dek(&scope, &ct) {
                        Ok(pt) => (
                            "200 OK",
                            serde_json::json!({
                                "Plaintext": BASE64.encode(pt),
                                "KeyId": req["KeyId"]
                            }),
                        ),
                        Err(_) => (
                            "400 Bad Request",
                            serde_json::json!({
                                "__type": "InvalidCiphertextException",
                                "message": "ciphertext or encryption context mismatch"
                            }),
                        ),
                    }
                }
                "TrentService.GenerateDataKey" => {
                    let dek = [0xA7u8; 32];
                    let ct = guard.provider.wrap_dek(&scope, &dek).unwrap();
                    (
                        "200 OK",
                        serde_json::json!({
                            "Plaintext": BASE64.encode(dek),
                            "CiphertextBlob": BASE64.encode(ct),
                            "KeyId": req["KeyId"]
                        }),
                    )
                }
                _ => (
                    "400 Bad Request",
                    serde_json::json!({
                        "__type": "UnknownOperationException",
                        "message": "unsupported target"
                    }),
                ),
            }
        }

        fn test_kms_client(endpoint_url: &str) -> KmsClient {
            let cfg = aws_sdk_kms::Config::builder()
                .behavior_version(BehaviorVersion::latest())
                .region(Region::new("us-east-1"))
                .endpoint_url(endpoint_url)
                .credentials_provider(Credentials::new(
                    "AKIAIOSFODNN7EXAMPLE",
                    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                    None,
                    None,
                    "dais-test",
                ))
                .build();
            KmsClient::from_conf(cfg)
        }

        #[tokio::test]
        async fn aws_kms_envelope_roundtrip_and_aad_binding() {
            let server = spawn_mock_kms_server(MockFailure::None);
            let backend = AwsKmsBackend::from_client(test_kms_client(&server.endpoint));

            let provider = EnvelopeKmsKeyProvider::new(
                CloudKmsConfig {
                    provider: "aws-kms".into(),
                    key_arn: "arn:aws:kms:us-east-1:123456789012:key/test-key".into(),
                    require_pqc_transport: true,
                },
                backend,
            )
            .unwrap();

            let dek = [0x5Cu8; 32];
            let wrapped = provider.wrap_dek("dk_prod_1", &dek).unwrap();
            assert_eq!(provider.unwrap_dek("dk_prod_1", &wrapped).unwrap(), dek);

            // Mismatched key_id (AAD) must fail unwrap.
            assert!(provider.unwrap_dek("dk_prod_2", &wrapped).is_err());
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn aws_kms_generate_and_decrypt_data_key_roundtrip_with_alias() {
            let server = spawn_mock_kms_server(MockFailure::None);
            let backend = AwsKmsBackend::from_client(test_kms_client(&server.endpoint))
                .with_key_id("alias/dais-vault-test")
                .unwrap();

            assert_eq!(backend.default_key_id(), Some("alias/dais-vault-test"));

            // Empty kms_key_arn falls back to configured default alias.
            let generated = backend.generate_data_key("", b"project-a:prod").unwrap();
            let debug_repr = format!("{generated:?}");
            assert!(debug_repr.contains("[REDACTED]"));

            let decrypted = backend
                .decrypt_data_key("", b"project-a:prod", &generated.ciphertext_blob)
                .unwrap();
            assert_eq!(decrypted, generated.plaintext_dek);

            // Different AAD or different key ARN must fail decryption.
            assert!(backend
                .decrypt_data_key("", b"project-a:staging", &generated.ciphertext_blob)
                .is_err());
            assert!(backend
                .decrypt_data_key(
                    "alias/other-key",
                    b"project-a:prod",
                    &generated.ciphertext_blob
                )
                .is_err());
        }

        #[test]
        fn aws_kms_sync_caller_and_input_validation() {
            let server = spawn_mock_kms_server(MockFailure::None);
            let backend = AwsKmsBackend::from_client(test_kms_client(&server.endpoint));

            // Reject empty key ARN/alias when no default is configured.
            assert!(backend.with_key_id("   ").is_err());

            let backend = AwsKmsBackend::from_client(test_kms_client(&server.endpoint));
            assert!(backend.kms_encrypt("  ", b"aad", &[0x11u8; 32]).is_err());
            assert!(backend.kms_decrypt("alias/k", b"aad", &[]).is_err());
            assert!(backend.generate_data_key("", b"aad").is_err());

            // Sync call outside any Tokio runtime succeeds.
            let dek = [0x33u8; 32];
            let ct = backend.kms_encrypt("alias/sync-key", b"", &dek).unwrap();
            let pt = backend.kms_decrypt("alias/sync-key", b"", &ct).unwrap();
            assert_eq!(pt, dek);
        }

        #[tokio::test]
        async fn aws_kms_error_paths_fail_closed_without_leaking_secrets() {
            // 1. Service AccessDenied error
            let s1 = spawn_mock_kms_server(MockFailure::AccessDenied);
            let b_denied = AwsKmsBackend::from_client(test_kms_client(&s1.endpoint));
            let secret_dek = [0xABu8; 32];
            let err = b_denied
                .kms_encrypt("alias/denied", b"aad", &secret_dek)
                .unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("AWS KMS encrypt failed"));
            assert!(!msg.contains("ababab"));

            // 2. Empty CiphertextBlob returned by KMS
            let s2 = spawn_mock_kms_server(MockFailure::EmptyCiphertext);
            let b_empty = AwsKmsBackend::from_client(test_kms_client(&s2.endpoint));
            assert!(b_empty
                .kms_encrypt("alias/empty", b"aad", &secret_dek)
                .is_err());
            assert!(b_empty.generate_data_key("alias/empty", b"aad").is_err());

            // 3. Wrong-length plaintext returned by KMS (16 bytes instead of 32)
            let s3 = spawn_mock_kms_server(MockFailure::ShortPlaintext);
            let b_short = AwsKmsBackend::from_client(test_kms_client(&s3.endpoint));
            let err_dec = b_short
                .kms_decrypt("alias/short", b"aad", b"fake-ct")
                .unwrap_err();
            assert!(err_dec.to_string().contains("invalid length 16"));
            let err_gen = b_short
                .generate_data_key("alias/short", b"aad")
                .unwrap_err();
            assert!(err_gen.to_string().contains("invalid length 16"));
        }
    }
}
