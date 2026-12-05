//! Pass-through and policy-enforcing PostgreSQL proxy server (F-01, F-03).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use dais_classify::classify_sql;
use dais_core::{Decision, DecisionAction};
use dais_policy::{PolicyEngine, PolicyInput};
use tokio::io::{split, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tracing::{debug, warn};

use crate::detect::{detect_agent_identity, is_production_target, parse_startup_params};
use crate::error::ProxyError;
use crate::tls::{connect_upstream, SslMode};
use crate::wire::{
    build_error_frame, read_frame, read_startup_packet, write_frame, StartupPacket, WireFrame,
};

/// Shadow-mode decision label logged when `mode: shadow` is active (F-09).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowEvent {
    /// `"would_block"` or `"would_hold"`.
    pub label: &'static str,
    /// Rule identifier that would have triggered in enforce mode.
    pub rule: String,
    /// Environment name.
    pub env_name: String,
    /// Actor identifier.
    pub actor_id: String,
}

/// Optional policy enforcement settings for [`ProxyConfig`].
#[derive(Debug)]
pub struct PolicySettings {
    /// Compiled Cedar policy engine.
    pub engine: PolicyEngine,
    /// Environment name (e.g. `production`).
    pub env_name: String,
    /// Whether this environment is production.
    pub env_is_production: bool,
    /// Actor identifier for the proxied connection.
    pub actor_id: String,
    /// Whether the connected actor is an AI agent.
    pub is_agent: bool,
    /// Whether the agent has an explicit write allow rule.
    pub agent_write_allowed: bool,
    /// Optional sink for shadow-mode events (used in tests and telemetry).
    pub shadow_sink: Option<Arc<Mutex<Vec<ShadowEvent>>>>,
}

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
    /// Optional policy engine; when `None`, proxy runs in pure pass-through mode.
    pub policy: Option<Arc<PolicySettings>>,
}

/// Async PostgreSQL wire-protocol proxy.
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

/// Evaluate SQL text against [`PolicySettings`] and return the first blocking [`Decision`], if any.
///
/// In shadow mode (`decision.shadow == true`), nothing is blocked; instead a
/// `would_block` / `would_hold` event is logged (without row values or SQL literals).
pub async fn check_sql_policy(sql: &str, settings: &PolicySettings) -> Option<Decision> {
    let stmts = match classify_sql(sql) {
        Ok(s) => s,
        Err(_) => return None, // Let PostgreSQL return its native syntax error.
    };

    for stmt in &stmts {
        let input = PolicyInput {
            actor_id: &settings.actor_id,
            is_agent: settings.is_agent,
            agent_write_allowed: settings.agent_write_allowed,
            env_name: &settings.env_name,
            env_is_production: settings.env_is_production,
            statement: stmt,
            estimated_rows: None,
        };
        if let Ok(decision) = settings.engine.evaluate(&input) {
            if decision.shadow {
                let label = match decision.action {
                    DecisionAction::Block => Some("would_block"),
                    DecisionAction::Hold | DecisionAction::Quarantine => Some("would_hold"),
                    DecisionAction::Allow => None,
                };
                if let Some(label) = label {
                    let rule = decision
                        .rule
                        .clone()
                        .unwrap_or_else(|| "unknown_rule".to_string());
                    warn!(
                        decision = label,
                        rule = %rule,
                        env = %settings.env_name,
                        actor = %settings.actor_id,
                        kind = ?stmt.kind,
                        tables_count = stmt.tables.len(),
                        "shadow mode policy match (allowed through)"
                    );
                    if let Some(sink) = &settings.shadow_sink {
                        sink.lock().await.push(ShadowEvent {
                            label,
                            rule,
                            env_name: settings.env_name.clone(),
                            actor_id: settings.actor_id.clone(),
                        });
                    }
                }
                continue;
            }

            if decision.action == DecisionAction::Block {
                return Some(decision);
            }
        }
    }
    None
}

fn extract_query_sql(frame: &WireFrame) -> Option<&str> {
    match frame.tag {
        b'Q' => {
            let raw = frame.payload.strip_suffix(&[0]).unwrap_or(&frame.payload);
            std::str::from_utf8(raw).ok()
        }
        b'P' => {
            // Parse payload: stmt_name\0sql\0...
            let first_nul = frame.payload.iter().position(|&b| b == 0)?;
            let rest = &frame.payload[first_nul + 1..];
            let second_nul = rest.iter().position(|&b| b == 0)?;
            std::str::from_utf8(&rest[..second_nul]).ok()
        }
        _ => None,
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

    let startup_params = parse_startup_params(&startup_bytes);
    let (detected_agent, detected_actor) = detect_agent_identity(&startup_params);

    let mut upstream = connect_upstream(
        &config.upstream_addr,
        &config.upstream_host,
        config.ssl_mode,
    )
    .await?;
    upstream.write_all(&startup_bytes).await?;
    upstream.flush().await?;

    let (mut c_read, c_write) = client.into_split();
    let c_write = Arc::new(Mutex::new(c_write));
    let (mut u_read, mut u_write) = split(upstream);

    let policy = config.policy.as_ref().map(|p| {
        Arc::new(PolicySettings {
            engine: p.engine.clone(),
            env_name: p.env_name.clone(),
            env_is_production: p.env_is_production
                || is_production_target(&p.env_name, &config.upstream_host, None),
            actor_id: detected_actor.unwrap_or_else(|| p.actor_id.clone()),
            is_agent: p.is_agent || detected_agent,
            agent_write_allowed: p.agent_write_allowed,
            shadow_sink: p.shadow_sink.clone(),
        })
    });
    let c_write_c2u = Arc::clone(&c_write);

    let c_to_u = async move {
        let mut blocked_extended_pipeline: Option<Decision> = None;

        while let Some(frame) = read_frame(&mut c_read).await? {
            let is_terminate = frame.tag == b'X';

            if let Some(settings) = &policy {
                if frame.tag == b'S' {
                    if let Some(decision) = blocked_extended_pipeline.take() {
                        send_blocked_error(&c_write_c2u, &decision).await?;
                        continue;
                    }
                } else if blocked_extended_pipeline.is_some() {
                    // Drop Bind/Describe/Execute frames in a blocked extended pipeline until Sync.
                    continue;
                } else if let Some(sql) = extract_query_sql(&frame) {
                    if let Some(decision) = check_sql_policy(sql, settings).await {
                        if frame.tag == b'Q' {
                            send_blocked_error(&c_write_c2u, &decision).await?;
                        } else {
                            blocked_extended_pipeline = Some(decision);
                        }
                        continue;
                    }
                }
            }

            write_frame(&mut u_write, &frame).await?;
            u_write.flush().await?;
            if is_terminate {
                break;
            }
        }
        Ok::<(), ProxyError>(())
    };

    let u_to_c = async move {
        while let Some(frame) = read_frame(&mut u_read).await? {
            let mut guard = c_write.lock().await;
            write_frame(&mut *guard, &frame).await?;
            guard.flush().await?;
        }
        Ok::<(), ProxyError>(())
    };

    tokio::try_join!(c_to_u, u_to_c)?;
    Ok(())
}

async fn send_blocked_error(
    c_write: &Mutex<tokio::net::tcp::OwnedWriteHalf>,
    decision: &Decision,
) -> Result<(), ProxyError> {
    let rule = decision.rule.as_deref().unwrap_or("policy_block");
    let msg = format!("DAIS blocked statement [rule: {rule}]: {}", decision.reason);
    let err_frame = build_error_frame("42501", &msg);
    let ready_frame = WireFrame {
        tag: b'Z',
        payload: Bytes::from_static(b"I"),
    };

    let mut guard = c_write.lock().await;
    write_frame(&mut *guard, &err_frame).await?;
    write_frame(&mut *guard, &ready_frame).await?;
    guard.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use dais_core::DaisConfig;

    fn settings_with_mode(
        mode: &str,
        sink: Option<Arc<Mutex<Vec<ShadowEvent>>>>,
    ) -> PolicySettings {
        let yaml = format!(
            r#"
version: 1
project: test-app
environments:
  production:
    database_url_env: DATABASE_URL_DIRECT
    mode: {mode}
    protected_tables: ["*"]
    rules:
      block: [truncate, delete_without_where, update_without_where, drop_database]
      hold: [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: false
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  local_key_file: /tmp/test.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#
        );
        let cfg = DaisConfig::from_yaml_str(&yaml).unwrap();
        let env = cfg.environments.get("production").unwrap();
        PolicySettings {
            engine: PolicyEngine::from_env_config(env).unwrap(),
            env_name: "production".into(),
            env_is_production: true,
            actor_id: "cursor-42".into(),
            is_agent: true,
            agent_write_allowed: true,
            shadow_sink: sink,
        }
    }

    #[tokio::test]
    async fn blocks_truncate_and_delete_without_where_with_rule_id() {
        let settings = settings_with_mode("enforce", None);

        let trunc = check_sql_policy("TRUNCATE TABLE orders;", &settings)
            .await
            .unwrap();
        assert_eq!(trunc.action, DecisionAction::Block);
        assert_eq!(trunc.rule.as_deref(), Some("truncate"));

        let del = check_sql_policy("DELETE FROM customers;", &settings)
            .await
            .unwrap();
        assert_eq!(del.action, DecisionAction::Block);
        assert_eq!(del.rule.as_deref(), Some("delete_without_where"));

        let smuggled = check_sql_policy("SELECT 1; DELETE FROM customers;", &settings)
            .await
            .unwrap();
        assert_eq!(smuggled.rule.as_deref(), Some("delete_without_where"));

        assert!(
            check_sql_policy("SELECT count(*) FROM customers;", &settings)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn shadow_mode_allows_through_and_logs_would_block_and_would_hold() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let settings = settings_with_mode("shadow", Some(Arc::clone(&sink)));

        assert!(check_sql_policy("TRUNCATE TABLE orders;", &settings)
            .await
            .is_none());
        assert!(check_sql_policy("DELETE FROM customers;", &settings)
            .await
            .is_none());
        assert!(check_sql_policy("DROP TABLE invoices;", &settings)
            .await
            .is_none());
        assert!(check_sql_policy(
            "ALTER TABLE customers DROP COLUMN stripe_customer_id;",
            &settings
        )
        .await
        .is_none());

        let events = sink.lock().await;
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].label, "would_block");
        assert_eq!(events[0].rule, "truncate");
        assert_eq!(events[1].label, "would_block");
        assert_eq!(events[1].rule, "delete_without_where");
        assert_eq!(events[2].label, "would_hold");
        assert_eq!(events[2].rule, "drop_table");
        assert_eq!(events[3].label, "would_hold");
        assert_eq!(events[3].rule, "drop_column");
    }

    #[tokio::test]
    async fn agent_cannot_write_in_production_without_allow_rule() {
        let yaml = r#"
version: 1
project: test-app
environments:
  production:
    database_url_env: DATABASE_URL_DIRECT
    mode: enforce
    protected_tables: ["*"]
    rules:
      block: [truncate, delete_without_where, update_without_where, drop_database]
      hold: [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: true
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  local_key_file: /tmp/test.key
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
"#;
        let cfg = DaisConfig::from_yaml_str(yaml).unwrap();
        let env = cfg.environments.get("production").unwrap();
        let settings = PolicySettings {
            engine: PolicyEngine::from_env_config(env).unwrap(),
            env_name: "production".into(),
            env_is_production: is_production_target("production", "ep-prod.neon.tech", None),
            actor_id: "cursor-42".into(),
            is_agent: true,
            agent_write_allowed: false,
            shadow_sink: None,
        };

        assert!(
            check_sql_policy("SELECT count(*) FROM customers;", &settings)
                .await
                .is_none()
        );

        let ins = check_sql_policy(
            "INSERT INTO customers (email) VALUES ('x@y.com');",
            &settings,
        )
        .await
        .unwrap();
        assert_eq!(ins.action, DecisionAction::Block);
        assert_eq!(ins.rule.as_deref(), Some("agent_read_only_default"));

        let del = check_sql_policy("DELETE FROM customers WHERE id = 1;", &settings)
            .await
            .unwrap();
        assert_eq!(del.action, DecisionAction::Block);
        assert_eq!(del.rule.as_deref(), Some("agent_read_only_default"));
    }
}
