//! Minimal pass-through proxy runner for local verification (T-011).

use dais_proxy::{ProxyConfig, ProxyServer, SslMode};
use std::env;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let listen_addr = env::var("DAIS_LISTEN").unwrap_or_else(|_| "127.0.0.1:5435".to_string());
    let upstream_addr = env::var("DAIS_UPSTREAM").unwrap_or_else(|_| "127.0.0.1:5433".to_string());
    let upstream_host = env::var("DAIS_UPSTREAM_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());

    let server = ProxyServer::bind(ProxyConfig {
        listen_addr: listen_addr.clone(),
        upstream_addr: upstream_addr.clone(),
        upstream_host,
        ssl_mode: SslMode::Prefer,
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
