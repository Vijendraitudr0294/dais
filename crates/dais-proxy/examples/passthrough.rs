//! Pass-through and optional policy-enforcing proxy runner (T-011, T-015).

use std::env;
use std::sync::Arc;

use dais_core::DaisConfig;
use dais_policy::PolicyEngine;
use dais_proxy::{PolicySettings, ProxyConfig, ProxyServer, SslMode};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listen_addr = env::var("DAIS_LISTEN").unwrap_or_else(|_| "127.0.0.1:5435".to_string());
    let upstream_addr = env::var("DAIS_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:5433".to_string());
    let upstream_host = env::var("DAIS_UPSTREAM_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());

    let policy = if env::var("DAIS_ENFORCE").as_deref() == Ok("1") {
        let yaml = r#"
version: 1
project: dev-local
environments:
  production:
    database_url_env: DATABASE_URL_DIRECT
    mode: enforce
    protected_tables: ["*"]
    rules:
      block: [truncate, delete_without_where, update_without_where, drop_database]
      hold: [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: false
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  local_key_file: /tmp/dev.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#;
        let cfg = DaisConfig::from_yaml_str(yaml)?;
        let env_cfg = cfg
            .environments
            .get("production")
            .expect("production env exists");
        Some(Arc::new(PolicySettings {
            engine: PolicyEngine::from_env_config(env_cfg)?,
            env_name: "production".into(),
            env_is_production: true,
            actor_id: "dev-agent".into(),
            is_agent: true,
            agent_write_allowed: true,
            shadow_sink: None,
            session_tagging: true,
            receipt_shipper: None,
            approval_queue: None,
            approval_timeout_secs: 300,
            control: None,
        }))
    } else {
        None
    };

    let server = ProxyServer::bind(ProxyConfig {
        listen_addr: listen_addr.clone(),
        upstream_addr: upstream_addr.clone(),
        upstream_host,
        ssl_mode: SslMode::Prefer,
        policy,
    })
    .await?;

    println!("dais-proxy listening on {listen_addr} -> {upstream_addr}");
    server
        .run(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
