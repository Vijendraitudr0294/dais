//! PostgreSQL wire-protocol proxy for DAIS (F-01, F-03).

pub mod alerts;
pub mod control;
pub mod detect;
pub mod error;
pub mod metrics;
pub mod proxy;
pub mod quarantine;
pub mod session;
pub mod tls;
pub mod wire;

pub use alerts::{
    AlertEvent, AlertHook, AlertKind, AlertSeverity, CompositeAlertHook, InMemoryAlertSink,
    TracingAlertHook,
};
pub use control::{build_kill_backends_sql, ControlState};
pub use detect::{detect_agent_identity, is_production_target, parse_startup_params};
pub use error::ProxyError;
pub use metrics::{MetricsServer, MetricsSnapshot, ProxyMetrics, TlsDirection};
pub use proxy::{check_sql_policy, PolicySettings, ProxyConfig, ProxyServer, ShadowEvent};
pub use quarantine::{
    current_unix_ts, parse_quarantined_name, restore_table_sql, rewrite_drop_table_sql,
    QUARANTINE_SCHEMA,
};
pub use session::{build_set_local_sql, escape_sql_literal, SessionTags};
pub use tls::{InboundStream, InboundTlsConfig, PqcTlsMode, SslMode, TlsNegotiationReport};
