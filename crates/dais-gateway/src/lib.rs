//! Paired hybrid post-quantum TLS tunnel gateway (`v0.2.3`).
//!
//! Wraps local legacy TCP traffic in a verified `X25519MLKEM768` TLS 1.3 tunnel
//! toward a remote gateway or PQC-capable endpoint without allowing silent fallback
//! in [`PqcTlsMode::Strict`].

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use dais_proxy::tls::{evaluate_negotiated_tls, is_hybrid_pqc_group_name, TlsNegotiationReport};
use dais_proxy::PqcTlsMode;
use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs as aws_lc_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use thiserror::Error;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tracing::warn;

/// Errors returned by [`PqcGateway`].
#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("gateway I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("gateway TLS error: {0}")]
    Tls(String),
}

/// Configuration for [`PqcGateway`].
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub listen_addr: String,
    pub upstream_addr: String,
    pub upstream_host: String,
    pub pqc_mode: PqcTlsMode,
}

/// Async TCP-to-hybrid-PQC-TLS tunnel gateway.
pub struct PqcGateway {
    listener: TcpListener,
    config: Arc<GatewayConfig>,
}

impl PqcGateway {
    /// Bind the local gateway listener.
    pub async fn bind(config: GatewayConfig) -> Result<Self, GatewayError> {
        let listener = TcpListener::bind(&config.listen_addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
        })
    }

    /// Return the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, GatewayError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept local connections and tunnel them over verified PQC TLS until `shutdown` resolves.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), GatewayError> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => break,
                accept_res = self.listener.accept() => {
                    let (mut client, peer) = accept_res?;
                    let cfg = Arc::clone(&self.config);
                    tokio::spawn(async move {
                        if let Err(err) = tunnel_connection(&mut client, &cfg).await {
                            warn!(%peer, error = %err, "gateway tunnel ended with error");
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

async fn tunnel_connection(
    client: &mut TcpStream,
    cfg: &GatewayConfig,
) -> Result<(), GatewayError> {
    let tcp = TcpStream::connect(&cfg.upstream_addr).await?;
    tcp.set_nodelay(true)?;

    let mut root_store = RootCertStore::empty();
    let certs_result = rustls_native_certs::load_native_certs();
    for cert in certs_result.certs {
        let _ = root_store.add(cert);
    }

    let provider = Arc::new(aws_lc_provider::default_provider());
    let mut tls_cfg = match cfg.pqc_mode {
        PqcTlsMode::Strict => ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| GatewayError::Tls(e.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        PqcTlsMode::Observe | PqcTlsMode::Compatible => {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| GatewayError::Tls(e.to_string()))?
                .with_root_certificates(root_store)
                .with_no_client_auth()
        }
    };
    tls_cfg.enable_early_data = false;
    if cfg.pqc_mode == PqcTlsMode::Strict {
        tls_cfg.resumption = Resumption::disabled();
    }

    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from(cfg.upstream_host.clone())
        .map_err(|e| GatewayError::Tls(format!("invalid host '{}': {e}", cfg.upstream_host)))?;
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| GatewayError::Tls(e.to_string()))?;

    let (_, conn) = tls.get_ref();
    let kex = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "unknown".to_string());
    let report = TlsNegotiationReport {
        protocol_version: conn
            .protocol_version()
            .map(|v| format!("{v:?}"))
            .unwrap_or_else(|| "unknown".to_string()),
        cipher_suite: conn
            .negotiated_cipher_suite()
            .map(|c| format!("{:?}", c.suite()))
            .unwrap_or_else(|| "unknown".to_string()),
        key_exchange_group: kex.clone(),
        is_hybrid_pqc: is_hybrid_pqc_group_name(&kex),
        classical_fallback: !is_hybrid_pqc_group_name(&kex),
    };
    evaluate_negotiated_tls(&report, cfg.pqc_mode).map_err(|e| GatewayError::Tls(e.to_string()))?;

    let _ = copy_bidirectional(client, &mut tls).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn binds_gateway_listener_in_strict_pqc_mode() {
        let gw = PqcGateway::bind(GatewayConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            upstream_addr: "127.0.0.1:5432".to_string(),
            upstream_host: "db.example.internal".to_string(),
            pqc_mode: PqcTlsMode::Strict,
        })
        .await
        .unwrap();
        assert!(gw.local_addr().unwrap().port() > 0);
    }
}
