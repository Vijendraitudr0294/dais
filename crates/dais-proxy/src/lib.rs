//! PostgreSQL wire-protocol proxy for DAIS (F-01, F-03).

pub mod error;
pub mod proxy;
pub mod tls;
pub mod wire;

pub use error::ProxyError;
pub use proxy::{check_sql_policy, PolicySettings, ProxyConfig, ProxyServer, ShadowEvent};
pub use tls::SslMode;
