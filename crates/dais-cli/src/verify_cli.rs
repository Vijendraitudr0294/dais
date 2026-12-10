//! Offline receipt chain verification CLI handler (`dais verify`, including `--require-hybrid`).

use std::env;
use std::fs;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use dais_crypto::signatures::SignatureAlgorithm;
use dais_receipts::hybrid::{hybrid_receipt_hash, verify_hybrid_receipt, HybridReceipt};
use dais_receipts::{
    parse_receipts_jsonl, parse_verifying_key, verify_chain, ChainVerificationReport, GENESIS_PREV,
};

const MLDSA65_VERIFYING_KEY_LEN: usize = 1952;

const USAGE: &str = "usage: dais verify <receipts.jsonl> --pubkey <hex_or_b64_or_file> [--mldsa-pubkey <hex_or_b64_or_file>] [--initial-prev <sha256:...>] [--require-hybrid]";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifyArgs {
    pub path: PathBuf,
    pub pubkey: Option<String>,
    pub mldsa_pubkey: Option<String>,
    pub initial_prev: Option<String>,
    pub require_hybrid: bool,
}

/// Runs `dais verify` from CLI arguments.
pub(crate) fn run_verify(args: &[String]) -> Result<(), String> {
    let parsed = parse_verify_args(args)?;
    let contents = fs::read_to_string(&parsed.path)
        .map_err(|e| format!("failed to read '{}': {e}", parsed.path.display()))?;

    let pubkey_raw = load_key_material(
        parsed.pubkey.as_deref(),
        "DAIS_RECEIPT_PUBKEY",
        "pass --pubkey <hex_or_b64_or_file> or set DAIS_RECEIPT_PUBKEY",
    )?;
    let ed_vk = parse_verifying_key(&pubkey_raw).map_err(|e| e.to_string())?;

    if parsed.require_hybrid {
        let mldsa_raw = load_key_material(
            parsed.mldsa_pubkey.as_deref(),
            "DAIS_RECEIPT_MLDSA_PUBKEY",
            "hybrid verification requires --mldsa-pubkey <hex_or_b64_or_file> or DAIS_RECEIPT_MLDSA_PUBKEY",
        )?;
        let mldsa_vk = parse_mldsa65_verifying_key(&mldsa_raw)?;
        let report = verify_hybrid_jsonl(
            &contents,
            ed_vk.as_bytes(),
            &mldsa_vk,
            parsed.initial_prev.as_deref(),
        )?;
        println!(
            "Verified {} hybrid receipt(s). Head hash: {}",
            report.verified_count, report.head_hash
        );
    } else {
        let receipts = parse_receipts_jsonl(&contents).map_err(|e| e.to_string())?;
        let report = verify_chain(&receipts, |_| Some(ed_vk), parsed.initial_prev.as_deref())
            .map_err(|e| e.to_string())?;
        println!(
            "Verified {} receipt(s). Head hash: {}",
            report.verified_count, report.head_hash
        );
    }

    Ok(())
}

pub(crate) fn parse_verify_args(args: &[String]) -> Result<VerifyArgs, String> {
    if args.is_empty() {
        return Err(USAGE.to_string());
    }

    let mut path: Option<PathBuf> = None;
    let mut pubkey: Option<String> = None;
    let mut mldsa_pubkey: Option<String> = None;
    let mut initial_prev: Option<String> = None;
    let mut require_hybrid = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--pubkey" => {
                i += 1;
                pubkey = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            "--pubkey requires a hex, base64, or file path value".to_string()
                        })?
                        .clone(),
                );
            }
            "--mldsa-pubkey" | "--pq-pubkey" => {
                i += 1;
                mldsa_pubkey = Some(
                    args.get(i)
                        .ok_or_else(|| {
                            "--mldsa-pubkey requires a hex, base64, or file path value".to_string()
                        })?
                        .clone(),
                );
            }
            "--initial-prev" => {
                i += 1;
                initial_prev = Some(
                    args.get(i)
                        .ok_or_else(|| "--initial-prev requires a sha256:... value".to_string())?
                        .clone(),
                );
            }
            "--require-hybrid" => {
                require_hybrid = true;
            }
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option '{flag}'"));
            }
            positional => {
                if path.is_some() {
                    return Err(format!("unexpected extra argument '{positional}'; {USAGE}"));
                }
                path = Some(PathBuf::from(positional));
            }
        }
        i += 1;
    }

    let path = path.ok_or_else(|| USAGE.to_string())?;

    Ok(VerifyArgs {
        path,
        pubkey,
        mldsa_pubkey,
        initial_prev,
        require_hybrid,
    })
}

fn load_key_material(
    arg: Option<&str>,
    env_var: &str,
    missing_msg: &str,
) -> Result<String, String> {
    match arg {
        Some(raw) => {
            if fs::metadata(raw).is_ok() {
                fs::read_to_string(raw)
                    .map_err(|e| format!("failed to read pubkey file '{raw}': {e}"))
            } else {
                Ok(raw.to_string())
            }
        }
        None => env::var(env_var).map_err(|_| missing_msg.to_string()),
    }
}

pub(crate) fn parse_mldsa65_verifying_key(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("invalid ML-DSA-65 public key: input is empty".to_string());
    }

    let bytes = if trimmed.len().is_multiple_of(2) && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        decode_hex(trimmed)?
    } else {
        BASE64_STANDARD.decode(trimmed).map_err(|e| {
            format!("invalid ML-DSA-65 public key: expected hex or base64 encoding ({e})")
        })?
    };

    if bytes.len() != MLDSA65_VERIFYING_KEY_LEN {
        return Err(format!(
            "invalid ML-DSA-65 public key length: expected {MLDSA65_VERIFYING_KEY_LEN} bytes, got {}",
            bytes.len()
        ));
    }

    Ok(bytes)
}

fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() / 2);
    for chunk in input.as_bytes().as_chunks::<2>().0 {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex digit in public key".to_string()),
    }
}

pub(crate) fn parse_hybrid_receipts_jsonl(contents: &str) -> Result<Vec<HybridReceipt>, String> {
    let mut receipts = Vec::new();
    for (idx, line) in contents.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let receipt = serde_json::from_str::<HybridReceipt>(trimmed).map_err(|e| {
            format!(
                "line {}: failed to parse hybrid receipt (hybrid verification required): {e}",
                idx + 1
            )
        })?;
        receipts.push(receipt);
    }
    Ok(receipts)
}

pub(crate) fn verify_hybrid_jsonl(
    contents: &str,
    ed25519_vk: &[u8],
    mldsa65_vk: &[u8],
    expected_initial_prev: Option<&str>,
) -> Result<ChainVerificationReport, String> {
    let receipts = parse_hybrid_receipts_jsonl(contents)?;
    let mut expected_prev = expected_initial_prev.unwrap_or(GENESIS_PREV).to_string();

    let resolver = |_key_id: &str, alg: SignatureAlgorithm| match alg {
        SignatureAlgorithm::Ed25519 => Some(ed25519_vk.to_vec()),
        SignatureAlgorithm::MlDsa65 => Some(mldsa65_vk.to_vec()),
        SignatureAlgorithm::MlDsa87 => None,
    };

    for (index, receipt) in receipts.iter().enumerate() {
        if receipt.previous_receipt_hash != expected_prev {
            return Err(format!(
                "hybrid receipt hash chain broken at index {index} ({}): expected previous_receipt_hash '{expected_prev}', got '{}'",
                receipt.receipt_id, receipt.previous_receipt_hash
            ));
        }

        verify_hybrid_receipt(receipt, resolver).map_err(|e| {
            format!(
                "hybrid receipt verification failed at index {index} ({}): {e}",
                receipt.receipt_id
            )
        })?;

        expected_prev = hybrid_receipt_hash(receipt).map_err(|e| e.to_string())?;
    }

    Ok(ChainVerificationReport {
        verified_count: receipts.len(),
        head_hash: expected_prev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use dais_core::{Mode, Receipt, ReceiptAction, ReceiptActor, ReceiptDecision, ReceiptRecovery};
    use dais_crypto::signatures::SigningKeyPair;
    use dais_crypto::CryptoSuiteId;
    use dais_receipts::hybrid::{sign_hybrid_receipt, HybridSigningKeys};
    use dais_receipts::ReceiptChainBuilder;
    use ed25519_dalek::SigningKey;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_v1_receipt(id: &str) -> Receipt {
        Receipt {
            v: 1,
            id: id.to_string(),
            ts: "2026-12-10T00:00:00Z".to_string(),
            project: "demo".to_string(),
            env: "dev".to_string(),
            actor: ReceiptActor {
                agent: "claude-code".to_string(),
                human: None,
                session: "sess-1".to_string(),
            },
            action: ReceiptAction {
                kind: "DELETE".to_string(),
                tables: vec!["orders".to_string()],
                rows: 10,
                sql_hash: "sha256:abc".to_string(),
            },
            decision: ReceiptDecision {
                result: "approved".to_string(),
                rule: "r-1".to_string(),
                approver: Some("operator".to_string()),
                mode: Mode::Enforce,
            },
            recovery: ReceiptRecovery {
                batch_ids: vec!["batch-1".to_string()],
                undo_handle: "sess-1".to_string(),
            },
            prev: String::new(),
            alg: String::new(),
            key_id: String::new(),
            sig: String::new(),
        }
    }

    fn make_hybrid_receipt(
        id: &str,
        seq: u64,
        prev_hash: &str,
        keys: HybridSigningKeys<'_>,
    ) -> HybridReceipt {
        let mut receipt = HybridReceipt {
            schema_version: 2,
            receipt_id: id.to_string(),
            sequence_number: seq,
            timestamp: "2026-12-10T00:00:00Z".to_string(),
            agent_id: "claude-code".to_string(),
            database_id: "prod-pg".to_string(),
            operation_digest: format!("sha256:op-{seq}"),
            policy_digest: "sha256:pol".to_string(),
            decision: "approved".to_string(),
            execution_status: "committed".to_string(),
            approval_reference: Some("apr-1".to_string()),
            before_image_digest: Some("sha256:img".to_string()),
            previous_receipt_hash: prev_hash.to_string(),
            crypto_suite: CryptoSuiteId::DaisHybrid01.as_str().to_string(),
            signatures: Vec::new(),
        };
        sign_hybrid_receipt(&mut receipt, keys).expect("sign hybrid receipt");
        receipt
    }

    fn encode_hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    fn temp_file(name: &str, contents: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let path = env::temp_dir().join(format!("dais_verify_cli_{name}_{nanos}.tmp"));
        fs::write(&path, contents).expect("write temp file");
        path
    }

    #[test]
    fn parse_verify_args_supports_v1_and_hybrid_flags() {
        let args = vec![
            "receipts.jsonl".to_string(),
            "--pubkey".to_string(),
            "ed.pub".to_string(),
            "--mldsa-pubkey".to_string(),
            "pq.pub".to_string(),
            "--initial-prev".to_string(),
            "sha256:1234".to_string(),
            "--require-hybrid".to_string(),
        ];
        let parsed = parse_verify_args(&args).expect("parse args");
        assert_eq!(parsed.path, PathBuf::from("receipts.jsonl"));
        assert_eq!(parsed.pubkey.as_deref(), Some("ed.pub"));
        assert_eq!(parsed.mldsa_pubkey.as_deref(), Some("pq.pub"));
        assert_eq!(parsed.initial_prev.as_deref(), Some("sha256:1234"));
        assert!(parsed.require_hybrid);
    }

    #[test]
    fn parse_verify_args_rejects_empty_and_unknown_flags() {
        assert!(parse_verify_args(&[]).is_err());
        assert!(parse_verify_args(&["receipts.jsonl".into(), "--bogus".into()]).is_err());
        assert!(parse_verify_args(&["--require-hybrid".into()]).is_err());
    }

    #[test]
    fn v1_ed25519_verification_remains_backward_compatible() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk_b64 = BASE64_STANDARD.encode(sk.verifying_key().to_bytes());
        let mut builder = ReceiptChainBuilder::new(sk, "ed-v1", None);
        let r1 = builder
            .append(sample_v1_receipt("rcpt-1"))
            .expect("append r1");
        let r2 = builder
            .append(sample_v1_receipt("rcpt-2"))
            .expect("append r2");
        let jsonl = format!(
            "{}\n{}\n",
            serde_json::to_string(&r1).expect("ser r1"),
            serde_json::to_string(&r2).expect("ser r2")
        );

        let receipts_path = temp_file("v1_ok", &jsonl);
        let args = vec![
            receipts_path.to_string_lossy().into_owned(),
            "--pubkey".to_string(),
            vk_b64,
        ];
        let res = run_verify(&args);
        let _ = fs::remove_file(&receipts_path);
        assert!(res.is_ok(), "v1 verify should succeed: {res:?}");
    }

    #[test]
    fn hybrid_verification_succeeds_for_valid_chain_with_b64_and_hex_keys() {
        let ed = SigningKeyPair::generate(SignatureAlgorithm::Ed25519);
        let pq = SigningKeyPair::generate(SignatureAlgorithm::MlDsa65);
        let keys = HybridSigningKeys {
            ed25519_key_id: "ed-01",
            ed25519_sk_seed: ed.signing_key_bytes(),
            mldsa_key_id: "pq-01",
            mldsa_sk_seed: pq.signing_key_bytes(),
        };

        let r1 = make_hybrid_receipt("rcpt-v2-1", 1, GENESIS_PREV, keys);
        let r1_hash = hybrid_receipt_hash(&r1).expect("hash r1");
        let r2 = make_hybrid_receipt("rcpt-v2-2", 2, &r1_hash, keys);
        let jsonl = format!(
            "{}\n{}\n",
            serde_json::to_string(&r1).expect("ser r1"),
            serde_json::to_string(&r2).expect("ser r2")
        );

        let receipts_path = temp_file("hybrid_ok", &jsonl);
        let ed_hex = encode_hex(&ed.verifying_key);
        let pq_b64 = BASE64_STANDARD.encode(&pq.verifying_key);
        let pq_file = temp_file("pq_hex", &encode_hex(&pq.verifying_key));

        // Base64 ML-DSA key inline
        let args_b64 = vec![
            receipts_path.to_string_lossy().into_owned(),
            "--pubkey".to_string(),
            ed_hex.clone(),
            "--mldsa-pubkey".to_string(),
            pq_b64,
            "--require-hybrid".to_string(),
        ];
        assert!(run_verify(&args_b64).is_ok());

        // Hex ML-DSA key from file
        let args_file = vec![
            receipts_path.to_string_lossy().into_owned(),
            "--pubkey".to_string(),
            ed_hex,
            "--mldsa-pubkey".to_string(),
            pq_file.to_string_lossy().into_owned(),
            "--require-hybrid".to_string(),
        ];
        let res_file = run_verify(&args_file);

        let _ = fs::remove_file(&receipts_path);
        let _ = fs::remove_file(&pq_file);
        assert!(res_file.is_ok(), "file key verify failed: {res_file:?}");
    }

    #[test]
    fn require_hybrid_fails_closed_when_mldsa_pubkey_missing() {
        let ed = SigningKeyPair::generate(SignatureAlgorithm::Ed25519);
        let pq = SigningKeyPair::generate(SignatureAlgorithm::MlDsa65);
        let keys = HybridSigningKeys {
            ed25519_key_id: "ed-01",
            ed25519_sk_seed: ed.signing_key_bytes(),
            mldsa_key_id: "pq-01",
            mldsa_sk_seed: pq.signing_key_bytes(),
        };
        let r1 = make_hybrid_receipt("rcpt-v2-1", 1, GENESIS_PREV, keys);
        let receipts_path = temp_file(
            "hybrid_missing_pq_key",
            &serde_json::to_string(&r1).expect("ser r1"),
        );

        let args = vec![
            receipts_path.to_string_lossy().into_owned(),
            "--pubkey".to_string(),
            BASE64_STANDARD.encode(&ed.verifying_key),
            "--require-hybrid".to_string(),
        ];
        let res = run_verify(&args);
        let _ = fs::remove_file(&receipts_path);
        assert!(res.is_err());
    }

    #[test]
    fn require_hybrid_fails_closed_on_v1_receipt_or_missing_mldsa_signature() {
        let ed = SigningKeyPair::generate(SignatureAlgorithm::Ed25519);
        let pq = SigningKeyPair::generate(SignatureAlgorithm::MlDsa65);

        // Case 1: v1 receipt passed to --require-hybrid
        let sk_arr: [u8; 32] = ed.signing_key_bytes().try_into().expect("32-byte seed");
        let mut builder = ReceiptChainBuilder::new(SigningKey::from_bytes(&sk_arr), "ed-v1", None);
        let v1_r = builder.append(sample_v1_receipt("rcpt-1")).expect("append");
        let v1_jsonl = serde_json::to_string(&v1_r).expect("ser v1");
        let err_v1 = verify_hybrid_jsonl(&v1_jsonl, &ed.verifying_key, &pq.verifying_key, None)
            .expect_err("v1 receipt must fail when hybrid is required");
        assert!(err_v1.contains("failed to parse hybrid receipt"));

        // Case 2: HybridReceipt with ML-DSA-65 signature stripped
        let keys = HybridSigningKeys {
            ed25519_key_id: "ed-01",
            ed25519_sk_seed: ed.signing_key_bytes(),
            mldsa_key_id: "pq-01",
            mldsa_sk_seed: pq.signing_key_bytes(),
        };
        let mut stripped = make_hybrid_receipt("rcpt-v2-stripped", 1, GENESIS_PREV, keys);
        stripped.signatures.retain(|s| s.algorithm == "Ed25519");
        let stripped_jsonl = serde_json::to_string(&stripped).expect("ser stripped");
        let err_stripped =
            verify_hybrid_jsonl(&stripped_jsonl, &ed.verifying_key, &pq.verifying_key, None)
                .expect_err("missing ML-DSA signature must fail closed");
        assert!(err_stripped.contains("ML-DSA-65"));
    }

    #[test]
    fn require_hybrid_fails_closed_on_tampered_receipt_wrong_key_and_broken_chain() {
        let ed = SigningKeyPair::generate(SignatureAlgorithm::Ed25519);
        let pq = SigningKeyPair::generate(SignatureAlgorithm::MlDsa65);
        let other_pq = SigningKeyPair::generate(SignatureAlgorithm::MlDsa65);
        let keys = HybridSigningKeys {
            ed25519_key_id: "ed-01",
            ed25519_sk_seed: ed.signing_key_bytes(),
            mldsa_key_id: "pq-01",
            mldsa_sk_seed: pq.signing_key_bytes(),
        };

        let r1 = make_hybrid_receipt("rcpt-v2-1", 1, GENESIS_PREV, keys);
        let r1_jsonl = serde_json::to_string(&r1).expect("ser r1");

        // Wrong ML-DSA key
        assert!(
            verify_hybrid_jsonl(&r1_jsonl, &ed.verifying_key, &other_pq.verifying_key, None)
                .is_err()
        );

        // Tampered decision
        let mut tampered = r1.clone();
        tampered.decision = "blocked".to_string();
        let tampered_jsonl = serde_json::to_string(&tampered).expect("ser tampered");
        assert!(
            verify_hybrid_jsonl(&tampered_jsonl, &ed.verifying_key, &pq.verifying_key, None)
                .is_err()
        );

        // Broken previous_receipt_hash chain on second receipt
        let r2_bad_prev = make_hybrid_receipt("rcpt-v2-2", 2, "sha256:wrong", keys);
        let broken_jsonl = format!(
            "{}\n{}\n",
            r1_jsonl,
            serde_json::to_string(&r2_bad_prev).expect("ser r2")
        );
        let err_chain =
            verify_hybrid_jsonl(&broken_jsonl, &ed.verifying_key, &pq.verifying_key, None)
                .expect_err("broken chain must fail");
        assert!(err_chain.contains("hash chain broken"));
    }

    #[test]
    fn parse_mldsa65_verifying_key_validates_length_and_encoding() {
        assert!(parse_mldsa65_verifying_key("").is_err());
        assert!(parse_mldsa65_verifying_key("deadbeef").is_err());
        assert!(parse_mldsa65_verifying_key("not-valid-b64!@#").is_err());
    }
}
