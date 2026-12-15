//! `dais-crypt` — Encryption-as-a-Service (EaaS) HTTP daemon (`Beta`).

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use aes_gcm::aead::OsRng;
use aes_gcm::{Aes256Gcm, KeyInit};
use dais_crypt::http::{serve, HttpState};
use dais_crypt::{
    CryptEngine, CryptKeyProvider, KmsKeyProvider, LocalKeyProvider, DEFAULT_MAX_ENCRYPTIONS,
};
use dais_vault::kms::{AwsKmsBackend, CloudKmsConfig};
use tokio::net::TcpListener;

struct CliConfig {
    listen: String,
    provider: String,
    local_key_file: Option<PathBuf>,
    kms_key_arn: Option<String>,
    kms_region: Option<String>,
    kms_endpoint: Option<String>,
    auth_token: Option<String>,
    max_encryptions: u64,
    receipt_signing_key: Option<String>,
}

impl CliConfig {
    fn from_env_and_args() -> Result<Option<Self>, String> {
        let mut cfg = Self {
            listen: env_non_empty("DAIS_CRYPT_LISTEN")
                .unwrap_or_else(|| "127.0.0.1:8443".to_string()),
            provider: env_non_empty("DAIS_CRYPT_PROVIDER").unwrap_or_else(|| "local".to_string()),
            local_key_file: env_non_empty("DAIS_CRYPT_LOCAL_KEY_FILE").map(PathBuf::from),
            kms_key_arn: env_non_empty("DAIS_CRYPT_KMS_KEY_ARN"),
            kms_region: env_non_empty("DAIS_CRYPT_KMS_REGION"),
            kms_endpoint: env_non_empty("DAIS_CRYPT_KMS_ENDPOINT"),
            auth_token: env_non_empty("DAIS_CRYPT_AUTH_TOKEN"),
            max_encryptions: match env_non_empty("DAIS_CRYPT_MAX_ENCRYPTIONS") {
                Some(raw) => raw
                    .parse::<u64>()
                    .map_err(|_| "DAIS_CRYPT_MAX_ENCRYPTIONS must be an integer".to_string())?,
                None => DEFAULT_MAX_ENCRYPTIONS,
            },
            receipt_signing_key: env_non_empty("DAIS_CRYPT_RECEIPT_SIGNING_KEY"),
        };

        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_help();
                    return Ok(None);
                }
                "--listen" => {
                    cfg.listen = next_arg(&mut args, "--listen")?;
                }
                "--provider" => {
                    cfg.provider = next_arg(&mut args, "--provider")?;
                }
                "--local-key-file" => {
                    cfg.local_key_file =
                        Some(PathBuf::from(next_arg(&mut args, "--local-key-file")?));
                }
                "--kms-key-arn" => {
                    cfg.kms_key_arn = Some(next_arg(&mut args, "--kms-key-arn")?);
                }
                "--kms-region" => {
                    cfg.kms_region = Some(next_arg(&mut args, "--kms-region")?);
                }
                "--kms-endpoint" => {
                    cfg.kms_endpoint = Some(next_arg(&mut args, "--kms-endpoint")?);
                }
                "--auth-token" => {
                    cfg.auth_token = Some(next_arg(&mut args, "--auth-token")?);
                }
                "--max-encryptions" => {
                    let raw = next_arg(&mut args, "--max-encryptions")?;
                    cfg.max_encryptions = raw
                        .parse::<u64>()
                        .map_err(|_| "--max-encryptions must be an integer".to_string())?;
                }
                "--receipt-signing-key" => {
                    cfg.receipt_signing_key = Some(next_arg(&mut args, "--receipt-signing-key")?);
                }
                unknown => {
                    return Err(format!(
                        "unknown argument '{unknown}'; pass --help for usage"
                    ));
                }
            }
        }

        Ok(Some(cfg))
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn next_arg(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn print_help() {
    println!(
        "dais-crypt {} (Encryption-as-a-Service, Beta)\n\n\
         USAGE:\n  dais-crypt [OPTIONS]\n\n\
         OPTIONS:\n  \
           --listen <addr>               Bind address (env: DAIS_CRYPT_LISTEN, default: 127.0.0.1:8443)\n  \
           --provider <local|kms>        Key provider (env: DAIS_CRYPT_PROVIDER, default: local)\n  \
           --local-key-file <path>       Local 32-byte KEK file (env: DAIS_CRYPT_LOCAL_KEY_FILE)\n  \
           --kms-key-arn <arn>           AWS KMS key ARN/alias (env: DAIS_CRYPT_KMS_KEY_ARN)\n  \
           --kms-region <region>         AWS KMS region (env: DAIS_CRYPT_KMS_REGION)\n  \
           --kms-endpoint <url>          Custom KMS endpoint URL (env: DAIS_CRYPT_KMS_ENDPOINT)\n  \
           --auth-token <token>          Bearer token for /v1/* (env: DAIS_CRYPT_AUTH_TOKEN)\n  \
           --max-encryptions <count>     Max encryptions per key version (env: DAIS_CRYPT_MAX_ENCRYPTIONS)\n  \
           --receipt-signing-key <b64>   Ed25519 receipt signing seed (env: DAIS_CRYPT_RECEIPT_SIGNING_KEY)\n  \
           -h, --help                    Print help",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let cfg = match CliConfig::from_env_and_args() {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("dais-crypt configuration error: {msg}");
            return ExitCode::FAILURE;
        }
    };

    let provider: Arc<dyn CryptKeyProvider> = match cfg.provider.to_ascii_lowercase().as_str() {
        "local" => match cfg.local_key_file {
            Some(path) => match LocalKeyProvider::from_file_or_create(&path) {
                Ok(p) => Arc::new(p),
                Err(e) => {
                    eprintln!("dais-crypt startup error: {e}");
                    return ExitCode::FAILURE;
                }
            },
            None => {
                let key = Aes256Gcm::generate_key(OsRng);
                let mut kek = [0u8; 32];
                kek.copy_from_slice(key.as_slice());
                Arc::new(LocalKeyProvider::from_bytes(kek))
            }
        },
        "kms" => {
            let Some(key_arn) = cfg.kms_key_arn else {
                eprintln!(
                    "dais-crypt startup error: --kms-key-arn / DAIS_CRYPT_KMS_KEY_ARN is required when provider=kms (no local fallback)"
                );
                return ExitCode::FAILURE;
            };
            let backend = match AwsKmsBackend::from_env(cfg.kms_region, cfg.kms_endpoint).await {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("dais-crypt KMS initialization error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let kms_cfg = CloudKmsConfig {
                provider: "aws-kms".to_string(),
                key_arn,
                require_pqc_transport: false,
            };
            match KmsKeyProvider::new(kms_cfg, backend) {
                Ok(p) => Arc::new(p),
                Err(e) => {
                    eprintln!("dais-crypt KMS provider error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        other => {
            eprintln!("dais-crypt configuration error: unsupported provider '{other}' (expected 'local' or 'kms')");
            return ExitCode::FAILURE;
        }
    };

    let engine = CryptEngine::new(provider, cfg.max_encryptions);
    let engine = match cfg.receipt_signing_key {
        Some(b64) => match engine.with_receipt_signer(&b64, "rk_eaas") {
            Ok(e) => e,
            Err(e) => {
                eprintln!("dais-crypt receipt signer error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => match engine.with_ephemeral_receipt_signer() {
            Ok(e) => e,
            Err(e) => {
                eprintln!("dais-crypt receipt signer error: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let listener = match TcpListener::bind(&cfg.listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("dais-crypt failed to bind '{}': {e}", cfg.listen);
            return ExitCode::FAILURE;
        }
    };

    eprintln!(
        "dais-crypt listening on {} (provider={})",
        cfg.listen,
        engine.provider_kind()
    );

    let state = HttpState {
        engine: Arc::new(engine),
        auth_token: cfg.auth_token,
    };

    tokio::select! {
        res = serve(listener, state) => {
            if let Err(e) = res {
                eprintln!("dais-crypt server error: {e}");
                return ExitCode::FAILURE;
            }
        }
        _ = tokio::signal::ctrl_c() => {
            eprintln!("dais-crypt shutting down");
        }
    }

    ExitCode::SUCCESS
}
