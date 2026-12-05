//! Upstream PostgreSQL connection with optional TLS (`tokio-rustls`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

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

/// Connect to upstream PostgreSQL and negotiate TLS according to `ssl_mode`.
pub async fn connect_upstream(
    addr: &str,
    server_host: &str,
    ssl_mode: SslMode,
) -> Result<UpstreamStream, ProxyError> {
    let mut tcp = TcpStream::connect(addr).await?;
    tcp.set_nodelay(true)?;

    if ssl_mode == SslMode::Disable {
        return Ok(UpstreamStream::Plain(tcp));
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

            let tls_cfg = ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let sni = ServerName::try_from(server_host.to_string()).map_err(|e| {
                ProxyError::Tls(format!("invalid upstream server name '{server_host}': {e}"))
            })?;
            let tls = connector
                .connect(sni, tcp)
                .await
                .map_err(|e| ProxyError::Tls(format!("TLS handshake failed: {e}")))?;
            Ok(UpstreamStream::Tls(Box::new(tls)))
        }
        b'N' => {
            if ssl_mode == SslMode::Require {
                Err(ProxyError::Tls(
                    "upstream PostgreSQL server refused TLS, but sslmode=require is configured"
                        .into(),
                ))
            } else {
                Ok(UpstreamStream::Plain(tcp))
            }
        }
        other => Err(ProxyError::Protocol(format!(
            "unexpected SSLRequest response byte: 0x{other:02x}"
        ))),
    }
}
