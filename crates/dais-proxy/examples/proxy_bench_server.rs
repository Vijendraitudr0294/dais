//! Minimal DAIS proxy server for performance benchmarking (`T-051`).
//!
//! Reads `DAIS_BENCH_LISTEN` (default `127.0.0.1:5439`), `DAIS_BENCH_UPSTREAM_ADDR`,
//! and `DAIS_BENCH_UPSTREAM_HOST` from the environment and runs `ProxyServer` in
//! enforce mode with `sslmode=require` toward upstream PostgreSQL.

use std::sync::Arc;

use dais_core::config::{ApprovalsConfig, EnvironmentConfig, RulesConfig};
use dais_core::types::Mode;
use dais_policy::PolicyEngine;
use dais_proxy::{PolicySettings, ProxyConfig, ProxyServer, SslMode};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listen_addr =
        std::env::var("DAIS_BENCH_LISTEN").unwrap_or_else(|_| "127.0.0.1:5439".to_string());
    let upstream_addr = std::env::var("DAIS_BENCH_UPSTREAM_ADDR")?;
    let upstream_host = std::env::var("DAIS_BENCH_UPSTREAM_HOST")?;

    let env_cfg = EnvironmentConfig {
        database_url_env: "DATABASE_URL_DIRECT".to_string(),
        mode: Mode::Enforce,
        protected_tables: vec!["*".to_string()],
        rules: RulesConfig {
            block: Vec::new(),
            hold: Vec::new(),
            mass_write_threshold_rows: 1000,
            soft_drop_retention_days: 7,
        },
        agents_read_only_by_default: false,
        approvals: ApprovalsConfig::default(),
    };
    let engine = PolicyEngine::from_env_config(&env_cfg)?;

    let policy = PolicySettings {
        engine,
        env_name: "bench".to_string(),
        env_is_production: false,
        actor_id: "bench-client".to_string(),
        is_agent: false,
        agent_write_allowed: true,
        shadow_sink: None,
        session_tagging: false,
        receipt_shipper: None,
        approval_queue: None,
        approval_timeout_secs: 30,
        control: None,
    };

    let server = ProxyServer::bind(ProxyConfig {
        listen_addr,
        upstream_addr,
        upstream_host,
        ssl_mode: SslMode::Require,
        policy: Some(Arc::new(policy)),
    })
    .await?;

    let local = server.local_addr()?;
    println!("DAIS_BENCH_READY {local}");

    server
        .run(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;

    Ok(())
}
