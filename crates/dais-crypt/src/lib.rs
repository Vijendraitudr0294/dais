//! Encryption-as-a-Service (EaaS) engine and HTTP daemon for DAIS (`Beta`).
//!
//! Provides versioned AES-256-GCM encryption/decryption, AAD binding, atomic per-key
//! 96-bit nonce uniqueness, per-version usage limits, key rotation, and optional
//! hash-chained Ed25519 receipts (`X-Dais-Receipt: true`).

pub mod http;
pub mod provider;

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use dais_core::{Mode, Receipt, ReceiptAction, ReceiptActor, ReceiptDecision, ReceiptRecovery};
use dais_receipts::{parse_signing_key, ReceiptChainBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

pub use provider::{CryptError, CryptKeyProvider, KmsKeyProvider, LocalKeyProvider, ProviderKind};

/// Symmetric cipher algorithm used by `dais-crypt`.
pub const ALGORITHM_AES_256_GCM: &str = "AES-256-GCM";

/// Default maximum encryptions per key version (`2^32`) before rotation is required.
pub const DEFAULT_MAX_ENCRYPTIONS: u64 = 1u64 << 32;

/// Maximum allowed key name length.
const MAX_KEY_NAME_LEN: usize = 128;

/// Validate a key name for URL/context safety.
///
/// # Errors
/// Returns [`CryptError::InvalidInput`] if `name` is empty, too long, `.` / `..`,
/// or contains characters outside `[A-Za-z0-9._-]`.
pub fn validate_key_name(name: &str) -> Result<(), CryptError> {
    if name.is_empty() || name.len() > MAX_KEY_NAME_LEN {
        return Err(CryptError::InvalidInput(
            "key name must be 1..=128 characters".to_string(),
        ));
    }
    if name == "." || name == ".." {
        return Err(CryptError::InvalidInput(
            "key name must not be '.' or '..'".to_string(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CryptError::InvalidInput(
            "key name may only contain ASCII letters, digits, '-', '_', and '.'".to_string(),
        ));
    }
    Ok(())
}

/// Encrypt `plaintext` with AES-256-GCM using an explicit 256-bit `key`, 96-bit `nonce`, and `aad`.
///
/// # Errors
/// Returns [`CryptError::CryptoFailed`] if AEAD encryption fails.
pub fn aes256_gcm_encrypt_with_nonce(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptError::CryptoFailed("AES-256-GCM encryption failed".to_string()))
}

/// Decrypt `ciphertext` with AES-256-GCM using a 256-bit `key`, 96-bit `nonce`, and `aad`.
///
/// # Errors
/// Returns [`CryptError::CryptoFailed`] if authentication tag verification or decryption fails.
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptError> {
    if ciphertext.len() < 16 {
        return Err(CryptError::CryptoFailed(
            "decryption failed: ciphertext shorter than authentication tag".to_string(),
        ));
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            CryptError::CryptoFailed(
                "decryption failed: authentication tag mismatch or invalid key/AAD".to_string(),
            )
        })
}

/// Result of an `encrypt` operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptResult {
    pub key_name: String,
    pub key_version: u32,
    pub algorithm: String,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub receipt: Option<Receipt>,
}

/// Result of a `decrypt` operation.
#[derive(Clone, Serialize, Deserialize)]
pub struct DecryptResult {
    pub key_name: String,
    pub key_version: u32,
    pub plaintext: Vec<u8>,
    pub receipt: Option<Receipt>,
}

impl std::fmt::Debug for DecryptResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptResult")
            .field("key_name", &self.key_name)
            .field("key_version", &self.key_version)
            .field("plaintext", &"[REDACTED]")
            .field("receipt", &self.receipt.as_ref().map(|r| &r.id))
            .finish()
    }
}

/// Result of a `rotate` operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateResult {
    pub key_name: String,
    pub key_version: u32,
    pub previous_version: Option<u32>,
    pub algorithm: String,
    pub receipt: Option<Receipt>,
}

/// Per-version non-secret key metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyVersionMetadata {
    pub version: u32,
    pub algorithm: String,
    pub encrypt_count: u64,
    pub max_encryptions: u64,
    pub active: bool,
}

/// Non-secret metadata for a named key (`GET /v1/keys/{name}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyMetadata {
    pub key_name: String,
    pub current_version: u32,
    pub provider: String,
    pub versions: Vec<KeyVersionMetadata>,
}

struct KeyVersionEntry {
    version: u32,
    wrapped_dek: Vec<u8>,
    nonce_salt: [u8; 4],
    encrypt_count: AtomicU64,
    max_encryptions: u64,
}

impl KeyVersionEntry {
    fn next_nonce(&self, key_name: &str) -> Result<[u8; 12], CryptError> {
        let seq = self
            .encrypt_count
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                if cur < self.max_encryptions {
                    cur.checked_add(1)
                } else {
                    None
                }
            })
            .map_err(|_| CryptError::UsageLimitExceeded {
                key_name: key_name.to_string(),
                version: self.version,
            })?;

        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.nonce_salt);
        nonce[4..12].copy_from_slice(&seq.to_be_bytes());
        Ok(nonce)
    }
}

struct KeyVersionsState {
    current_version: u32,
    versions: BTreeMap<u32, Arc<KeyVersionEntry>>,
}

struct KeyRecord {
    state: RwLock<KeyVersionsState>,
}

struct ReceiptState {
    builder: ReceiptChainBuilder,
    seq: u64,
}

/// Thread-safe Encryption-as-a-Service engine managing versioned DEKs and receipts.
pub struct CryptEngine {
    provider: Arc<dyn CryptKeyProvider>,
    max_encryptions: u64,
    keys: RwLock<HashMap<String, Arc<KeyRecord>>>,
    receipts: Option<Mutex<ReceiptState>>,
}

impl CryptEngine {
    /// Create a new [`CryptEngine`] backed by `provider` with per-version `max_encryptions`.
    #[must_use]
    pub fn new(provider: Arc<dyn CryptKeyProvider>, max_encryptions: u64) -> Self {
        Self {
            provider,
            max_encryptions: max_encryptions.max(1),
            keys: RwLock::new(HashMap::new()),
            receipts: None,
        }
    }

    /// Attach an Ed25519 receipt signer from a base64-encoded 32-byte seed.
    ///
    /// # Errors
    /// Returns [`CryptError::Receipt`] if the signing key cannot be parsed.
    pub fn with_receipt_signer(
        mut self,
        signing_key_b64: &str,
        key_id: impl Into<String>,
    ) -> Result<Self, CryptError> {
        let sk = parse_signing_key(signing_key_b64)
            .map_err(|e| CryptError::Receipt(format!("invalid receipt signing key: {e}")))?;
        self.receipts = Some(Mutex::new(ReceiptState {
            builder: ReceiptChainBuilder::new(sk, key_id, None),
            seq: 0,
        }));
        Ok(self)
    }

    /// Attach an ephemeral random Ed25519 receipt signer (for development/testing).
    ///
    /// # Errors
    /// Returns [`CryptError::Receipt`] if key initialization fails.
    pub fn with_ephemeral_receipt_signer(self) -> Result<Self, CryptError> {
        let random_key = Aes256Gcm::generate_key(OsRng);
        let b64 = BASE64_STANDARD.encode(random_key.as_slice());
        self.with_receipt_signer(&b64, "rk_eaas_ephemeral")
    }

    /// Return the configured provider kind.
    #[must_use]
    pub fn provider_kind(&self) -> ProviderKind {
        self.provider.kind()
    }

    /// Return whether the underlying provider is ready.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.provider.is_ready()
    }

    /// Encrypt `plaintext` under the current version of `key_name` (auto-creating v1 if absent).
    ///
    /// # Errors
    /// Returns [`CryptError`] on invalid key name, usage limit exceeded, provider failure, or AEAD error.
    pub fn encrypt(
        &self,
        key_name: &str,
        plaintext: &[u8],
        aad: Option<&[u8]>,
        issue_receipt: bool,
    ) -> Result<EncryptResult, CryptError> {
        validate_key_name(key_name)?;
        let record = self.get_or_create_key(key_name)?;
        let entry = {
            let guard = record
                .state
                .read()
                .map_err(|_| CryptError::CryptoFailed("key state lock poisoned".to_string()))?;
            let cur = guard.current_version;
            guard
                .versions
                .get(&cur)
                .cloned()
                .ok_or_else(|| CryptError::KeyNotFound(key_name.to_string()))?
        };

        let nonce = entry.next_nonce(key_name)?;
        let ctx = key_context(key_name, entry.version);
        let dek = self.provider.unwrap_dek(&ctx, &entry.wrapped_dek)?;
        let ciphertext =
            aes256_gcm_encrypt_with_nonce(&dek, &nonce, plaintext, aad.unwrap_or(&[]))?;

        let receipt = if issue_receipt {
            Some(self.sign_operation_receipt("ENCRYPT", key_name, entry.version)?)
        } else {
            None
        };

        Ok(EncryptResult {
            key_name: key_name.to_string(),
            key_version: entry.version,
            algorithm: ALGORITHM_AES_256_GCM.to_string(),
            nonce,
            ciphertext,
            receipt,
        })
    }

    /// Decrypt `ciphertext` under `key_name` and `key_version` (defaults to current version).
    ///
    /// # Errors
    /// Returns [`CryptError`] if the key/version is missing, nonce is not 12 bytes,
    /// provider fails, or AEAD authentication fails.
    pub fn decrypt(
        &self,
        key_name: &str,
        ciphertext: &[u8],
        nonce: &[u8],
        key_version: Option<u32>,
        aad: Option<&[u8]>,
        issue_receipt: bool,
    ) -> Result<DecryptResult, CryptError> {
        validate_key_name(key_name)?;
        if nonce.len() != 12 {
            return Err(CryptError::InvalidInput(format!(
                "nonce must be 12 bytes (96 bits), got {}",
                nonce.len()
            )));
        }
        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(nonce);

        let record = self.get_existing_key(key_name)?;
        let entry = {
            let guard = record
                .state
                .read()
                .map_err(|_| CryptError::CryptoFailed("key state lock poisoned".to_string()))?;
            let target_ver = key_version.unwrap_or(guard.current_version);
            guard.versions.get(&target_ver).cloned().ok_or_else(|| {
                CryptError::KeyNotFound(format!("{key_name} version {target_ver}"))
            })?
        };

        let ctx = key_context(key_name, entry.version);
        let dek = self.provider.unwrap_dek(&ctx, &entry.wrapped_dek)?;
        let plaintext = aes256_gcm_decrypt(&dek, &nonce_arr, ciphertext, aad.unwrap_or(&[]))?;

        let receipt = if issue_receipt {
            Some(self.sign_operation_receipt("DECRYPT", key_name, entry.version)?)
        } else {
            None
        };

        Ok(DecryptResult {
            key_name: key_name.to_string(),
            key_version: entry.version,
            plaintext,
            receipt,
        })
    }

    /// Rotate `key_name` to a new version (or create v1 if the key does not yet exist).
    ///
    /// # Errors
    /// Returns [`CryptError`] if `key_name` is invalid or key wrapping fails.
    pub fn rotate(&self, key_name: &str, issue_receipt: bool) -> Result<RotateResult, CryptError> {
        validate_key_name(key_name)?;

        let existing = {
            let guard = self
                .keys
                .read()
                .map_err(|_| CryptError::CryptoFailed("key map lock poisoned".to_string()))?;
            guard.get(key_name).cloned()
        };

        let (new_version, previous_version) = if let Some(record) = existing {
            let mut guard = record
                .state
                .write()
                .map_err(|_| CryptError::CryptoFailed("key state lock poisoned".to_string()))?;
            let prev = guard.current_version;
            let next = prev
                .checked_add(1)
                .ok_or_else(|| CryptError::InvalidInput("key version overflow".to_string()))?;
            let entry = self.create_version_entry(key_name, next)?;
            guard.versions.insert(next, Arc::new(entry));
            guard.current_version = next;
            (next, Some(prev))
        } else {
            let mut guard = self
                .keys
                .write()
                .map_err(|_| CryptError::CryptoFailed("key map lock poisoned".to_string()))?;
            if let Some(record) = guard.get(key_name).cloned() {
                drop(guard);
                let mut state = record
                    .state
                    .write()
                    .map_err(|_| CryptError::CryptoFailed("key state lock poisoned".to_string()))?;
                let prev = state.current_version;
                let next = prev
                    .checked_add(1)
                    .ok_or_else(|| CryptError::InvalidInput("key version overflow".to_string()))?;
                let entry = self.create_version_entry(key_name, next)?;
                state.versions.insert(next, Arc::new(entry));
                state.current_version = next;
                (next, Some(prev))
            } else {
                let entry = self.create_version_entry(key_name, 1)?;
                let mut versions = BTreeMap::new();
                versions.insert(1, Arc::new(entry));
                let record = Arc::new(KeyRecord {
                    state: RwLock::new(KeyVersionsState {
                        current_version: 1,
                        versions,
                    }),
                });
                guard.insert(key_name.to_string(), record);
                (1, None)
            }
        };

        let receipt = if issue_receipt {
            Some(self.sign_operation_receipt("ROTATE", key_name, new_version)?)
        } else {
            None
        };

        Ok(RotateResult {
            key_name: key_name.to_string(),
            key_version: new_version,
            previous_version,
            algorithm: ALGORITHM_AES_256_GCM.to_string(),
            receipt,
        })
    }

    /// Return non-secret metadata for `key_name`.
    ///
    /// # Errors
    /// Returns [`CryptError::KeyNotFound`] if the key does not exist.
    pub fn key_metadata(&self, key_name: &str) -> Result<KeyMetadata, CryptError> {
        validate_key_name(key_name)?;
        let record = self.get_existing_key(key_name)?;
        let guard = record
            .state
            .read()
            .map_err(|_| CryptError::CryptoFailed("key state lock poisoned".to_string()))?;
        let versions = guard
            .versions
            .values()
            .map(|v| KeyVersionMetadata {
                version: v.version,
                algorithm: ALGORITHM_AES_256_GCM.to_string(),
                encrypt_count: v.encrypt_count.load(Ordering::SeqCst),
                max_encryptions: v.max_encryptions,
                active: v.version == guard.current_version,
            })
            .collect();

        Ok(KeyMetadata {
            key_name: key_name.to_string(),
            current_version: guard.current_version,
            provider: self.provider.kind().as_str().to_string(),
            versions,
        })
    }

    fn get_existing_key(&self, key_name: &str) -> Result<Arc<KeyRecord>, CryptError> {
        let guard = self
            .keys
            .read()
            .map_err(|_| CryptError::CryptoFailed("key map lock poisoned".to_string()))?;
        guard
            .get(key_name)
            .cloned()
            .ok_or_else(|| CryptError::KeyNotFound(key_name.to_string()))
    }

    fn get_or_create_key(&self, key_name: &str) -> Result<Arc<KeyRecord>, CryptError> {
        {
            let guard = self
                .keys
                .read()
                .map_err(|_| CryptError::CryptoFailed("key map lock poisoned".to_string()))?;
            if let Some(rec) = guard.get(key_name) {
                return Ok(Arc::clone(rec));
            }
        }

        let mut guard = self
            .keys
            .write()
            .map_err(|_| CryptError::CryptoFailed("key map lock poisoned".to_string()))?;
        if let Some(rec) = guard.get(key_name) {
            return Ok(Arc::clone(rec));
        }

        let entry = self.create_version_entry(key_name, 1)?;
        let mut versions = BTreeMap::new();
        versions.insert(1, Arc::new(entry));
        let rec = Arc::new(KeyRecord {
            state: RwLock::new(KeyVersionsState {
                current_version: 1,
                versions,
            }),
        });
        guard.insert(key_name.to_string(), Arc::clone(&rec));
        Ok(rec)
    }

    fn create_version_entry(
        &self,
        key_name: &str,
        version: u32,
    ) -> Result<KeyVersionEntry, CryptError> {
        let generated = Aes256Gcm::generate_key(OsRng);
        let mut dek = Zeroizing::new([0u8; 32]);
        dek.copy_from_slice(generated.as_slice());

        let ctx = key_context(key_name, version);
        let wrapped_dek = self.provider.wrap_dek(&ctx, &dek)?;

        // Derive a 4-byte random salt per key version using CSPRNG output.
        let salt_src = Aes256Gcm::generate_key(OsRng);
        let mut nonce_salt = [0u8; 4];
        nonce_salt.copy_from_slice(&salt_src.as_slice()[..4]);

        Ok(KeyVersionEntry {
            version,
            wrapped_dek,
            nonce_salt,
            encrypt_count: AtomicU64::new(0),
            max_encryptions: self.max_encryptions,
        })
    }

    fn sign_operation_receipt(
        &self,
        op_kind: &str,
        key_name: &str,
        version: u32,
    ) -> Result<Receipt, CryptError> {
        let receipts_mutex = self.receipts.as_ref().ok_or_else(|| {
            CryptError::Receipt("receipt signing is not configured on this server".to_string())
        })?;
        let mut state = receipts_mutex
            .lock()
            .map_err(|_| CryptError::Receipt("receipt state lock poisoned".to_string()))?;
        state.seq = state.seq.saturating_add(1);
        let seq = state.seq;

        let op_digest = Sha256::digest(format!("{op_kind}:{key_name}:v{version}:{seq}").as_bytes());
        let mut op_hash = String::with_capacity("sha256:".len() + 64);
        op_hash.push_str("sha256:");
        for b in op_digest {
            let _ = write!(op_hash, "{b:02x}");
        }

        let ts_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let unsigned = Receipt {
            v: 1,
            id: format!("rcpt_crypt_{seq:08}"),
            ts: unix_secs_to_rfc3339(ts_secs),
            project: "dais-crypt".to_string(),
            env: "eaas".to_string(),
            actor: ReceiptActor {
                agent: "dais-crypt".to_string(),
                human: None,
                session: "eaas-http".to_string(),
            },
            action: ReceiptAction {
                kind: op_kind.to_string(),
                tables: vec![format!("key:{key_name}:v{version}")],
                rows: 1,
                sql_hash: op_hash,
            },
            decision: ReceiptDecision {
                result: "allowed".to_string(),
                rule: "eaas-key-policy".to_string(),
                approver: None,
                mode: Mode::Enforce,
            },
            recovery: ReceiptRecovery {
                batch_ids: vec![],
                undo_handle: format!("key:{key_name}:v{version}"),
            },
            prev: String::new(),
            alg: String::new(),
            key_id: String::new(),
            sig: String::new(),
        };

        state
            .builder
            .append(unsigned)
            .map_err(|e| CryptError::Receipt(format!("failed to sign receipt: {e}")))
    }
}

fn key_context(key_name: &str, version: u32) -> String {
    format!("dais-crypt:{key_name}:v{version}")
}

fn unix_secs_to_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (epoch 1970-01-01).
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn decode_hex(hex: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(hex.len() / 2);
        let bytes = hex.as_bytes();
        let mut i = 0;
        while i + 1 < bytes.len() {
            let part = std::str::from_utf8(&bytes[i..i + 2]).expect("utf8");
            out.push(u8::from_str_radix(part, 16).expect("hex"));
            i += 2;
        }
        out
    }

    #[test]
    fn aes_256_gcm_nist_kat_vector_empty_aad_and_with_aad() {
        // NIST SP 800-38D / CAVP AES-256-GCM Test Case 15 (Key=256b, IV=96b, PT=128b, AAD=0)
        let key_bytes =
            decode_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let nonce_bytes = decode_hex("cafebabefacedbaddecaf888");
        let pt = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        );
        let expected_ct_and_tag = decode_hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad\
             b094dac5d93471bdec1a502270e3cc6c",
        );

        let key: [u8; 32] = key_bytes.try_into().expect("32B key");
        let nonce: [u8; 12] = nonce_bytes.try_into().expect("12B nonce");

        let ct = aes256_gcm_encrypt_with_nonce(&key, &nonce, &pt, &[]).expect("kat encrypt");
        assert_eq!(ct, expected_ct_and_tag);

        let decrypted = aes256_gcm_decrypt(&key, &nonce, &ct, &[]).expect("kat decrypt");
        assert_eq!(decrypted, pt);

        // NIST Test Case 16 (with 20-byte AAD)
        let aad = decode_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let pt16 = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let expected_ct16 = decode_hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662\
             76fc6ece0f4e1768cddf8853bb2d551b",
        );
        let ct16 = aes256_gcm_encrypt_with_nonce(&key, &nonce, &pt16, &aad).expect("kat16 enc");
        assert_eq!(ct16, expected_ct16);
        let dec16 = aes256_gcm_decrypt(&key, &nonce, &ct16, &aad).expect("kat16 dec");
        assert_eq!(dec16, pt16);
    }

    #[test]
    fn wrong_key_wrong_aad_and_rotation_behavior() {
        let provider = Arc::new(LocalKeyProvider::from_bytes([0x2A; 32]));
        let engine = CryptEngine::new(provider, 100);

        let enc_v1 = engine
            .encrypt(
                "customer-pii",
                b"alice@example.com",
                Some(b"tenant:42"),
                false,
            )
            .expect("encrypt v1");
        assert_eq!(enc_v1.key_version, 1);

        // Wrong AAD fails.
        let wrong_aad = engine.decrypt(
            "customer-pii",
            &enc_v1.ciphertext,
            &enc_v1.nonce,
            Some(1),
            Some(b"tenant:99"),
            false,
        );
        assert!(matches!(wrong_aad, Err(CryptError::CryptoFailed(_))));

        // Wrong key fails.
        let wrong_key = engine.decrypt(
            "other-key",
            &enc_v1.ciphertext,
            &enc_v1.nonce,
            Some(1),
            Some(b"tenant:42"),
            false,
        );
        assert!(matches!(wrong_key, Err(CryptError::KeyNotFound(_))));

        // Rotate to v2.
        let rot = engine.rotate("customer-pii", false).expect("rotate");
        assert_eq!(rot.key_version, 2);
        assert_eq!(rot.previous_version, Some(1));

        // Old v1 ciphertext still decrypts when specifying version 1.
        let dec_v1 = engine
            .decrypt(
                "customer-pii",
                &enc_v1.ciphertext,
                &enc_v1.nonce,
                Some(1),
                Some(b"tenant:42"),
                false,
            )
            .expect("decrypt v1 after rotation");
        assert_eq!(dec_v1.plaintext, b"alice@example.com");

        // Attempting to decrypt v1 ciphertext using v2 (wrong key version) fails.
        let wrong_ver = engine.decrypt(
            "customer-pii",
            &enc_v1.ciphertext,
            &enc_v1.nonce,
            Some(2),
            Some(b"tenant:42"),
            false,
        );
        assert!(matches!(wrong_ver, Err(CryptError::CryptoFailed(_))));

        // New encryptions use v2.
        let enc_v2 = engine
            .encrypt(
                "customer-pii",
                b"bob@example.com",
                Some(b"tenant:42"),
                false,
            )
            .expect("encrypt v2");
        assert_eq!(enc_v2.key_version, 2);
    }

    #[tokio::test]
    async fn t38_concurrent_nonce_uniqueness_and_usage_limit() {
        let provider = Arc::new(LocalKeyProvider::from_bytes([0x3C; 32]));
        let engine = Arc::new(CryptEngine::new(provider, 250));

        // Spawn 16 concurrent tasks each performing 15 encryptions = 240 total.
        let mut handles = Vec::new();
        for t in 0..16 {
            let eng = Arc::clone(&engine);
            handles.push(tokio::spawn(async move {
                let mut nonces = Vec::with_capacity(15);
                for i in 0..15 {
                    let msg = format!("payload-{t}-{i}");
                    let res = eng
                        .encrypt("concurrent-key", msg.as_bytes(), None, false)
                        .expect("encrypt within limit");
                    nonces.push(res.nonce);
                }
                nonces
            }));
        }

        let mut seen = HashSet::new();
        for h in handles {
            let nonces = h.await.expect("task join");
            for n in nonces {
                assert!(seen.insert(n), "duplicate 96-bit nonce detected!");
            }
        }
        assert_eq!(seen.len(), 240);

        // Burn remaining 10 encryptions to hit 250 limit.
        for _ in 0..10 {
            engine
                .encrypt("concurrent-key", b"x", None, false)
                .expect("within limit");
        }

        // 251st encryption must fail with UsageLimitExceeded.
        let over = engine
            .encrypt("concurrent-key", b"over-limit", None, false)
            .expect_err("must enforce usage limit");
        assert!(matches!(
            over,
            CryptError::UsageLimitExceeded { version: 1, .. }
        ));

        // Rotating resets usage counter on new version 2.
        let rot = engine.rotate("concurrent-key", false).expect("rotate");
        assert_eq!(rot.key_version, 2);
        let after_rot = engine
            .encrypt("concurrent-key", b"fresh-v2", None, false)
            .expect("v2 encrypt succeeds");
        assert_eq!(after_rot.key_version, 2);
    }
}
