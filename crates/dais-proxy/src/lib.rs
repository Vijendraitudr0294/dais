//! PostgreSQL wire-protocol proxy for DAIS (F-01, F-03).

pub mod detect;
pub mod error;
pub mod proxy;
pub mod session;
pub mod tls;
pub mod wire;

pub use detect::{detect_agent_identity, is_production_target, parse_startup_params};
pub use error::ProxyError;
pub use proxy::{check_sql_policy, PolicySettings, ProxyConfig, ProxyServer, ShadowEvent};
pub use session::{build_set_local_sql, escape_sql_literal, SessionTags};
pub use tls::SslMode;
