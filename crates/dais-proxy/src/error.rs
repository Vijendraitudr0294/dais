//! Error types for `dais-proxy`.

use thiserror::Error;

/// Errors produced by the PostgreSQL wire-protocol proxy.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// I/O failure on client or upstream socket.
    #[error("proxy I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Malformed or oversized PostgreSQL wire-protocol frame.
    #[error("invalid PostgreSQL wire frame: {0}")]
    Protocol(String),

    /// Upstream TLS handshake or configuration error.
    #[error("upstream TLS error: {0}")]
    Tls(String),
}
