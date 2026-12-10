//! Upstream PostgreSQL connection with optional hybrid post-quantum TLS (`tokio-rustls` + `aws-lc-rs`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs as aws_lc_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::{info, warn};

use crate::error::ProxyError;
use crate::wire::SSL_REQUEST_CODE;

/// Upstream TLS negotiation mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SslMode {
    /// Do not attempt TLS.
    Disable,
    /// Attempt PostgreSQL `SSLRequest`; fall back to plaintext if server replies `'N'`.
    #[default]
    Prefer,
    /// Require TLS; fail if server refuses `SSLRequest`.
    Require,
}

/// Post-quantum TLS enforcement mode (`V2-004`, `V2-005`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqcTlsMode {
    /// Inspect and report negotiated TLS parameters without blocking classical connections.
    Observe,
    /// Prefer hybrid PQC (`X25519MLKEM768`); explicitly report any classical fallback.
    #[default]
    Compatible,
    /// Reject any connection that does not negotiate TLS 1.3 with an approved hybrid PQC group.
    Strict,
}

/// Captured TLS handshake parameters for audit logging and downgrade checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsNegotiationReport {
    pub protocol_version: String,
    pub cipher_suite: String,
    pub key_exchange_group: String,
    pub is_hybrid_pqc: bool,
    pub classical_fallback: bool,
}

/// Return `true` when `group_name` identifies an approved hybrid post-quantum key exchange.
#[must_use]
pub fn is_hybrid_pqc_group_name(group_name: &str) -> bool {
    let upper = group_name.to_ascii_uppercase();
    upper.contains("MLKEM")
}

/// Evaluate a completed TLS handshake against `pqc_mode`.
pub fn evaluate_negotiated_tls(
    report: &TlsNegotiationReport,
    pqc_mode: PqcTlsMode,
) -> Result<(), ProxyError> {
    match pqc_mode {
        PqcTlsMode::Observe => {
            info!(
                tls_version = %report.protocol_version,
                kex_group = %report.key_exchange_group,
                hybrid_pqc = report.is_hybrid_pqc,
                "TLS handshake observed"
            );
            Ok(())
        }
        PqcTlsMode::Compatible => {
            if !report.is_hybrid_pqc {
                warn!(
                    tls_version = %report.protocol_version,
                    kex_group = %report.key_exchange_group,
                    "TLS negotiated classical key exchange (fallback); PQC hybrid group not used"
                );
            }
            Ok(())
        }
        PqcTlsMode::Strict => {
            if !(report.protocol_version.contains("1.3") || report.protocol_version.contains("1_3"))
            {
                return Err(ProxyError::Tls(format!(
                    "strict PQC TLS requires TLS 1.3, got {}",
                    report.protocol_version
                )));
            }
            if !report.is_hybrid_pqc {
                return Err(ProxyError::Tls(format!(
                    "strict PQC TLS rejected classical key exchange group '{}'",
                    report.key_exchange_group
                )));
            }
            Ok(())
        }
    }
}

/// Upstream stream wrapping either plaintext TCP or a `tokio-rustls` TLS stream.
pub enum UpstreamStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

fn build_tls_client_config(
    root_store: RootCertStore,
    pqc_mode: PqcTlsMode,
) -> Result<ClientConfig, ProxyError> {
    let provider = Arc::new(aws_lc_provider::default_provider());
    let mut cfg = match pqc_mode {
        PqcTlsMode::Strict => ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| ProxyError::Tls(format!("TLS 1.3 config failed: {e}")))?
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        PqcTlsMode::Observe | PqcTlsMode::Compatible => {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ProxyError::Tls(format!("TLS config failed: {e}")))?
                .with_root_certificates(root_store)
                .with_no_client_auth()
        }
    };

    cfg.enable_early_data = false;
    if pqc_mode == PqcTlsMode::Strict {
        cfg.resumption = Resumption::disabled();
    }
    Ok(cfg)
}

/// Connect to upstream PostgreSQL and negotiate TLS according to `ssl_mode` (compatible PQC mode).
pub async fn connect_upstream(
    addr: &str,
    server_host: &str,
    ssl_mode: SslMode,
) -> Result<UpstreamStream, ProxyError> {
    let (stream, _report) =
        connect_upstream_with_pqc(addr, server_host, ssl_mode, PqcTlsMode::Compatible).await?;
    Ok(stream)
}

/// Probe any raw TLS endpoint (API, website, DB) and report negotiated protocol & PQC group (`V2-009`).
pub async fn inspect_tls_endpoint(
    addr: &str,
    server_host: &str,
) -> Result<TlsNegotiationReport, ProxyError> {
    let tcp = TcpStream::connect(addr).await?;
    tcp.set_nodelay(true)?;

    let mut root_store = RootCertStore::empty();
    let certs_result = rustls_native_certs::load_native_certs();
    for cert in certs_result.certs {
        let _ = root_store.add(cert);
    }

    let tls_cfg = build_tls_client_config(root_store, PqcTlsMode::Observe)?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let sni = ServerName::try_from(server_host.to_string())
        .map_err(|e| ProxyError::Tls(format!("invalid server name '{server_host}': {e}")))?;
    let tls = connector
        .connect(sni, tcp)
        .await
        .map_err(|e| ProxyError::Tls(format!("TLS handshake failed: {e}")))?;

    let (_, conn) = tls.get_ref();
    let protocol_version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".to_string());
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "unknown".to_string());
    let key_exchange_group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "unknown".to_string());
    let is_hybrid_pqc = is_hybrid_pqc_group_name(&key_exchange_group);
    Ok(TlsNegotiationReport {
        protocol_version,
        cipher_suite,
        key_exchange_group,
        is_hybrid_pqc,
        classical_fallback: !is_hybrid_pqc,
    })
}

/// Connect to upstream PostgreSQL, enforce `pqc_mode`, and return the negotiation report.
pub async fn connect_upstream_with_pqc(
    addr: &str,
    server_host: &str,
    ssl_mode: SslMode,
    pqc_mode: PqcTlsMode,
) -> Result<(UpstreamStream, Option<TlsNegotiationReport>), ProxyError> {
    if pqc_mode == PqcTlsMode::Strict && ssl_mode != SslMode::Require {
        return Err(ProxyError::Tls(
            "strict PQC TLS requires ssl_mode=Require".to_string(),
        ));
    }

    let mut tcp = TcpStream::connect(addr).await?;
    tcp.set_nodelay(true)?;

    if ssl_mode == SslMode::Disable {
        return Ok((UpstreamStream::Plain(tcp), None));
    }

    let mut ssl_req = [0u8; 8];
    ssl_req[0..4].copy_from_slice(&8i32.to_be_bytes());
    ssl_req[4..8].copy_from_slice(&SSL_REQUEST_CODE.to_be_bytes());
    tcp.write_all(&ssl_req).await?;
    tcp.flush().await?;

    let mut reply = [0u8; 1];
    tcp.read_exact(&mut reply).await?;

    match reply[0] {
        b'S' => {
            let mut root_store = RootCertStore::empty();
            let certs_result = rustls_native_certs::load_native_certs();
            for cert in certs_result.certs {
                let _ = root_store.add(cert);
            }

            let tls_cfg = build_tls_client_config(root_store, pqc_mode)?;
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(server_host.to_string()).map_err(|e| {
                ProxyError::Tls(format!("invalid upstream server name '{server_host}': {e}"))
            })?;
            let tls = connector
                .connect(sni, tcp)
                .await
                .map_err(|e| ProxyError::Tls(format!("TLS handshake failed: {e}")))?;

            let (_, conn) = tls.get_ref();
            let protocol_version = conn
                .protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_else(|| "unknown".to_string());
            let cipher_suite = conn
                .negotiated_cipher_suite()
                .map(|c| format!("{:?}", c.suite()))
                .unwrap_or_else(|| "unknown".to_string());
            let key_exchange_group = conn
                .negotiated_key_exchange_group()
                .map(|g| format!("{:?}", g.name()))
                .unwrap_or_else(|| "unknown".to_string());
            let is_hybrid_pqc = is_hybrid_pqc_group_name(&key_exchange_group);
            let report = TlsNegotiationReport {
                protocol_version,
                cipher_suite,
                key_exchange_group,
                is_hybrid_pqc,
                classical_fallback: !is_hybrid_pqc,
            };

            evaluate_negotiated_tls(&report, pqc_mode)?;

            Ok((UpstreamStream::Tls(Box::new(tls)), Some(report)))
        }
        b'N' => {
            if ssl_mode == SslMode::Require {
                Err(ProxyError::Tls(
                    "upstream PostgreSQL server refused TLS, but sslmode=require is configured"
                        .into(),
                ))
            } else {
                Ok((UpstreamStream::Plain(tcp), None))
            }
        }
        other => Err(ProxyError::Protocol(format!(
            "unexpected SSLRequest response byte: 0x{other:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_mode_rejects_classical_and_tls12_and_accepts_x25519mlkem768() {
        let hybrid = TlsNegotiationReport {
            protocol_version: "TLSv1_3".to_string(),
            cipher_suite: "TLS13_AES_256_GCM_SHA384".to_string(),
            key_exchange_group: "X25519MLKEM768".to_string(),
            is_hybrid_pqc: true,
            classical_fallback: false,
        };
        assert!(evaluate_negotiated_tls(&hybrid, PqcTlsMode::Strict).is_ok());

        let classical = TlsNegotiationReport {
            protocol_version: "TLSv1_3".to_string(),
            cipher_suite: "TLS13_AES_256_GCM_SHA384".to_string(),
            key_exchange_group: "X25519".to_string(),
            is_hybrid_pqc: false,
            classical_fallback: true,
        };
        assert!(evaluate_negotiated_tls(&classical, PqcTlsMode::Observe).is_ok());
        assert!(evaluate_negotiated_tls(&classical, PqcTlsMode::Compatible).is_ok());
        assert!(evaluate_negotiated_tls(&classical, PqcTlsMode::Strict).is_err());

        let tls12 = TlsNegotiationReport {
            protocol_version: "TLSv1_2".to_string(),
            cipher_suite: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string(),
            key_exchange_group: "X25519MLKEM768".to_string(),
            is_hybrid_pqc: true,
            classical_fallback: false,
        };
        assert!(evaluate_negotiated_tls(&tls12, PqcTlsMode::Strict).is_err());
    }

    #[test]
    fn aws_lc_provider_exposes_x25519mlkem768() {
        let provider = aws_lc_provider::default_provider();
        assert!(provider
            .kx_groups
            .iter()
            .any(|g| is_hybrid_pqc_group_name(&format!("{:?}", g.name()))));
    }
}
