//! Pass-through PostgreSQL proxy server (F-01).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{split, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, warn};

use crate::error::ProxyError;
use crate::tls::{connect_upstream, SslMode};
use crate::wire::{read_frame, read_startup_packet, write_frame, StartupPacket};

/// Configuration for [`ProxyServer`].
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Local address to bind (e.g. `127.0.0.1:5435`).
    pub listen_addr: String,
    /// Upstream PostgreSQL address (e.g. `127.0.0.1:5433`).
    pub upstream_addr: String,
    /// Upstream hostname for TLS SNI verification.
    pub upstream_host: String,
    /// Upstream TLS mode.
    pub ssl_mode: SslMode,
}

/// Async PostgreSQL wire-protocol pass-through proxy.
pub struct ProxyServer {
    listener: TcpListener,
    config: Arc<ProxyConfig>,
}

impl ProxyServer {
    /// Bind the proxy listener on `config.listen_addr`.
    pub async fn bind(config: ProxyConfig) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(&config.listen_addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
        })
    }

    /// Return the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept and proxy connections until `shutdown` resolves.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), ProxyError> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    debug!("proxy shutting down");
                    break;
                }
                accept_res = self.listener.accept() => {
                    let (client, peer) = accept_res?;
                    let cfg = Arc::clone(&self.config);
                    tokio::spawn(async move {
                        if let Err(err) = handle_connection(client, cfg).await {
                            warn!(%peer, error = %err, "proxy connection ended with error");
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_connection(
    mut client: TcpStream,
    config: Arc<ProxyConfig>,
) -> Result<(), ProxyError> {
    client.set_nodelay(true)?;

    let startup_bytes = loop {
        match read_startup_packet(&mut client).await? {
            None => return Ok(()),
            Some(StartupPacket::SslRequest) => {
                // Decline client-side TLS on local proxy; upstream TLS is handled separately.
                client.write_all(b"N").await?;
                client.flush().await?;
            }
            Some(StartupPacket::CancelRequest(raw)) => {
                let mut upstream = TcpStream::connect(&config.upstream_addr).await?;
                upstream.write_all(&raw).await?;
                upstream.flush().await?;
                return Ok(());
            }
            Some(StartupPacket::Startup(raw)) => break raw,
        }
    };

    let mut upstream = connect_upstream(
        &config.upstream_addr,
        &config.upstream_host,
        config.ssl_mode,
    )
    .await?;
    upstream.write_all(&startup_bytes).await?;
    upstream.flush().await?;

    let (mut c_read, mut c_write) = client.into_split();
    let (mut u_read, mut u_write) = split(upstream);

    let c_to_u = async {
        while let Some(frame) = read_frame(&mut c_read).await? {
            let is_terminate = frame.tag == b'X';
            write_frame(&mut u_write, &frame).await?;
            u_write.flush().await?;
            if is_terminate {
                break;
            }
        }
        Ok::<(), ProxyError>(())
    };

    let u_to_c = async {
        while let Some(frame) = read_frame(&mut u_read).await? {
            write_frame(&mut c_write, &frame).await?;
            c_write.flush().await?;
        }
        Ok::<(), ProxyError>(())
    };

    tokio::try_join!(c_to_u, u_to_c)?;
    Ok(())
}
