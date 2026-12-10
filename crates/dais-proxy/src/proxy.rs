//! Pass-through and policy-enforcing PostgreSQL proxy server (F-01, F-03).

use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use dais_approvals::{ApprovalOutcome, ApprovalQueue, NewApprovalRequest};
use dais_classify::hardening::{self, HardeningAction};
use dais_classify::{classify_sql, summarize_sql, ClassifiedStatement, StatementKind};
use dais_core::{Decision, DecisionAction, Mode};
use dais_policy::{PolicyEngine, PolicyInput};
use dais_receipts::shipper::{hash_sql_normalized, DecisionReceiptParams, ReceiptShipper};
use tokio::io::{split, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::alerts::{AlertEvent, AlertHook, AlertKind, AlertSeverity, TracingAlertHook};
use crate::control::ControlState;
use crate::detect::{detect_agent_identity, is_production_target, parse_startup_params};
use crate::error::ProxyError;
use crate::metrics::{ProxyMetrics, TlsDirection};
use crate::quarantine::{current_unix_ts, rewrite_drop_table_sql};
use crate::session::{build_query_frame, build_set_local_sql, SessionTags};
use crate::tls::{
    accept_inbound_tls, build_inbound_tls_acceptor, connect_upstream_with_pqc, InboundStream,
    InboundTlsConfig, PqcTlsMode, SslMode,
};
use crate::wire::{
    build_error_frame, read_frame, read_startup_packet, write_frame, StartupPacket, WireFrame,
};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_DECISION_ID: AtomicU64 = AtomicU64::new(1);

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
    /// Inject `SET LOCAL dais.session / dais.agent / dais.decision` into write transactions.
    pub session_tagging: bool,
    /// Optional receipt shipper for signing and shipping decision receipts to the vault.
    pub receipt_shipper: Option<Arc<ReceiptShipper>>,
    /// Optional pending approval queue for held statements (F-17).
    pub approval_queue: Option<Arc<ApprovalQueue>>,
    /// Timeout in seconds for held statement approvals (defaults to 300s).
    pub approval_timeout_secs: u64,
    /// Optional kill switch & emergency lockdown controller (F-07, F-08).
    pub control: Option<Arc<ControlState>>,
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
    pqc_mode: PqcTlsMode,
    inbound_tls: Option<(TlsAcceptor, InboundTlsConfig)>,
    metrics: Arc<ProxyMetrics>,
    alert_hook: Arc<dyn AlertHook>,
}

impl ProxyServer {
    /// Bind the proxy listener on `config.listen_addr` with [`PqcTlsMode::Compatible`].
    pub async fn bind(config: ProxyConfig) -> Result<Self, ProxyError> {
        Self::bind_with_pqc(config, PqcTlsMode::Compatible).await
    }

    /// Bind the proxy listener with an explicit [`PqcTlsMode`] enforcement policy.
    pub async fn bind_with_pqc(
        config: ProxyConfig,
        pqc_mode: PqcTlsMode,
    ) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(&config.listen_addr).await?;
        Ok(Self {
            listener,
            config: Arc::new(config),
            pqc_mode,
            inbound_tls: None,
            metrics: Arc::new(ProxyMetrics::new()),
            alert_hook: Arc::new(TracingAlertHook),
        })
    }

    /// Enable PostgreSQL inbound `SslRequest` TLS termination using `tls_config`.
    pub fn with_inbound_tls(mut self, tls_config: InboundTlsConfig) -> Result<Self, ProxyError> {
        let acceptor = build_inbound_tls_acceptor(&tls_config)?;
        self.inbound_tls = Some((acceptor, tls_config));
        Ok(self)
    }

    /// Attach a shared [`ProxyMetrics`] registry to this server.
    #[must_use]
    pub fn with_metrics(mut self, metrics: Arc<ProxyMetrics>) -> Self {
        self.metrics = metrics;
        self
    }

    /// Attach a structured [`AlertHook`] for blocked, held, and TLS downgrade events.
    #[must_use]
    pub fn with_alert_hook(mut self, alert_hook: Arc<dyn AlertHook>) -> Self {
        self.alert_hook = alert_hook;
        self
    }

    /// Return the shared [`ProxyMetrics`] registry for this server.
    #[must_use]
    pub fn metrics(&self) -> Arc<ProxyMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Return the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept and proxy connections until `shutdown` resolves.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), ProxyError> {
        tokio::pin!(shutdown);
        let inbound_tls = self
            .inbound_tls
            .map(|(acceptor, cfg)| (acceptor, cfg.pqc_mode, cfg.require_tls));
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    debug!("proxy shutting down");
                    break;
                }
                accept_res = self.listener.accept() => {
                    let (client, peer) = accept_res?;
                    let cfg = Arc::clone(&self.config);
                    let pqc_mode = self.pqc_mode;
                    let inbound_tls = inbound_tls.clone();
                    let metrics = Arc::clone(&self.metrics);
                    let alert_hook = Arc::clone(&self.alert_hook);
                    tokio::spawn(async move {
                        if let Err(err) = handle_connection(
                            client,
                            cfg,
                            pqc_mode,
                            inbound_tls,
                            metrics,
                            alert_hook,
                        )
                        .await
                        {
                            warn!(%peer, error = %err, "proxy connection ended with error");
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

/// Evaluate SQL text against [`PolicySettings`] and return the first non-allow enforced [`Decision`], if any.
///
/// In shadow mode (`decision.shadow == true`), nothing is blocked or quarantined; instead a
/// `would_block` / `would_hold` event is logged (without row values or SQL literals).
pub async fn check_sql_policy(sql: &str, settings: &PolicySettings) -> Option<Decision> {
    check_sql_policy_with_observability(sql, settings, None, None).await
}

async fn check_sql_policy_with_observability(
    sql: &str,
    settings: &PolicySettings,
    metrics: Option<&ProxyMetrics>,
    alert_hook: Option<&dyn AlertHook>,
) -> Option<Decision> {
    let mut recorded_non_allow = false;
    if let Some(finding) = hardening::inspect_hardened_sql(sql, settings.is_agent) {
        let shadow = is_shadow_mode(settings);
        let action = match finding.action {
            HardeningAction::Block => DecisionAction::Block,
            HardeningAction::Hold => DecisionAction::Hold,
        };
        let decision = Decision {
            action,
            shadow,
            rule: Some(finding.rule.to_string()),
            reason: finding.reason,
        };

        if let Some(shipper) = &settings.receipt_shipper {
            let mode = if shadow { Mode::Shadow } else { Mode::Enforce };
            if let Err(err) = shipper
                .record_decision(DecisionReceiptParams {
                    agent: settings.actor_id.clone(),
                    human: None,
                    session: "proxy".to_string(),
                    kind: finding.statement_kind.to_string(),
                    tables: Vec::new(),
                    rows: 0,
                    sql_hash: hash_sql_normalized(sql),
                    decision: decision.clone(),
                    approver: None,
                    mode,
                    batch_ids: Vec::new(),
                    undo_handle: "proxy".to_string(),
                })
                .await
            {
                warn!(error = %err, "failed to ship hardening decision receipt to vault");
            }
        }

        if shadow {
            recorded_non_allow = true;
            if let Some(m) = metrics {
                m.record_query_decision(&decision);
            }
            let label = match decision.action {
                DecisionAction::Block => "would_block",
                DecisionAction::Hold | DecisionAction::Quarantine => "would_hold",
                DecisionAction::Allow => "would_block",
            };
            let rule = decision
                .rule
                .clone()
                .unwrap_or_else(|| "hardening_rule".to_string());
            if let Some(hook) = alert_hook {
                let kind = match decision.action {
                    DecisionAction::Block => AlertKind::ShadowWouldBlock,
                    _ => AlertKind::ShadowWouldHold,
                };
                let ev = AlertEvent::new(
                    kind,
                    AlertSeverity::Info,
                    &rule,
                    &settings.env_name,
                    &settings.actor_id,
                    "shadow mode hardening match (allowed through)",
                );
                emit_alert(hook, metrics, &ev);
            }
            warn!(
                decision = label,
                rule = %rule,
                env = %settings.env_name,
                actor = %settings.actor_id,
                kind = finding.statement_kind,
                "shadow mode hardening match (allowed through)"
            );
            if let Some(sink) = &settings.shadow_sink {
                sink.lock().await.push(ShadowEvent {
                    label,
                    rule,
                    env_name: settings.env_name.clone(),
                    actor_id: settings.actor_id.clone(),
                });
            }
        } else if matches!(
            decision.action,
            DecisionAction::Block | DecisionAction::Hold
        ) {
            record_enforced_decision(&decision, settings, metrics, alert_hook);
            return Some(decision);
        }
    }

    let stmts = match classify_sql(sql) {
        Ok(s) => s,
        Err(_) => return None, // Let PostgreSQL return its native syntax error.
    };

    for stmt in &stmts {
        if settings
            .control
            .as_ref()
            .is_some_and(|c| c.is_locked_down())
            && stmt.kind.is_write_or_ddl()
        {
            let dec = Decision {
                action: DecisionAction::Block,
                shadow: false,
                rule: Some("emergency_lockdown".to_string()),
                reason: "blocked: emergency lockdown is active (run `dais lockdown off` to resume)"
                    .to_string(),
            };
            if let Some(shipper) = &settings.receipt_shipper {
                let _ = shipper
                    .record_decision(DecisionReceiptParams {
                        agent: settings.actor_id.clone(),
                        human: None,
                        session: "proxy".to_string(),
                        kind: format!("{:?}", stmt.kind).to_ascii_uppercase(),
                        tables: stmt.tables.clone(),
                        rows: 0,
                        sql_hash: hash_sql_normalized(sql),
                        decision: dec.clone(),
                        approver: None,
                        mode: Mode::Enforce,
                        batch_ids: Vec::new(),
                        undo_handle: "proxy".to_string(),
                    })
                    .await;
            }
            record_enforced_decision(&dec, settings, metrics, alert_hook);
            return Some(dec);
        }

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
            if let Some(shipper) = &settings.receipt_shipper {
                if stmt.kind.is_write_or_ddl() || decision.action != DecisionAction::Allow {
                    let mode = if decision.shadow {
                        Mode::Shadow
                    } else {
                        Mode::Enforce
                    };
                    if let Err(err) = shipper
                        .record_decision(DecisionReceiptParams {
                            agent: settings.actor_id.clone(),
                            human: None,
                            session: "proxy".to_string(),
                            kind: format!("{:?}", stmt.kind).to_ascii_uppercase(),
                            tables: stmt.tables.clone(),
                            rows: 0,
                            sql_hash: hash_sql_normalized(sql),
                            decision: decision.clone(),
                            approver: None,
                            mode,
                            batch_ids: Vec::new(),
                            undo_handle: "proxy".to_string(),
                        })
                        .await
                    {
                        warn!(error = %err, "failed to ship decision receipt to vault");
                    }
                }
            }

            if decision.shadow {
                let label = match decision.action {
                    DecisionAction::Block => Some("would_block"),
                    DecisionAction::Hold | DecisionAction::Quarantine => Some("would_hold"),
                    DecisionAction::Allow => None,
                };
                if let Some(label) = label {
                    recorded_non_allow = true;
                    if let Some(m) = metrics {
                        m.record_query_decision(&decision);
                    }
                    let rule = decision
                        .rule
                        .clone()
                        .unwrap_or_else(|| "unknown_rule".to_string());
                    if let Some(hook) = alert_hook {
                        let kind = match decision.action {
                            DecisionAction::Block => AlertKind::ShadowWouldBlock,
                            _ => AlertKind::ShadowWouldHold,
                        };
                        let ev = AlertEvent::new(
                            kind,
                            AlertSeverity::Info,
                            &rule,
                            &settings.env_name,
                            &settings.actor_id,
                            "shadow mode policy match (allowed through)",
                        );
                        emit_alert(hook, metrics, &ev);
                    }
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

            if decision.action == DecisionAction::Hold {
                if let Some(queue) = &settings.approval_queue {
                    let timeout = Duration::from_secs(settings.approval_timeout_secs.max(1));
                    let summary = summarize_sql(sql, None)
                        .ok()
                        .and_then(|v| v.into_iter().next())
                        .unwrap_or_else(|| {
                            format!("Executes {:?} on {:?}", stmt.kind, stmt.tables)
                        });
                    let rule_id = decision
                        .rule
                        .clone()
                        .unwrap_or_else(|| "hold_rule".to_string());
                    if let Some(m) = metrics {
                        m.record_query_decision(&decision);
                    }
                    if let Some(hook) = alert_hook {
                        let ev = AlertEvent::new(
                            AlertKind::QueryHeld,
                            AlertSeverity::Warning,
                            &rule_id,
                            &settings.env_name,
                            &settings.actor_id,
                            "statement held pending human approval",
                        );
                        emit_alert(hook, metrics, &ev);
                    }
                    match queue
                        .submit(
                            NewApprovalRequest {
                                actor_id: settings.actor_id.clone(),
                                env_name: settings.env_name.clone(),
                                rule: rule_id.clone(),
                                summary,
                                estimated_rows: None,
                                tables: stmt.tables.clone(),
                                sql_hash: hash_sql_normalized(sql),
                            },
                            timeout,
                        )
                        .await
                    {
                        Ok(req) => match queue.wait_for_resolution(&req.id, timeout).await {
                            Ok(ApprovalOutcome::Approved { .. }) => continue,
                            Ok(ApprovalOutcome::Rejected { reason, .. }) => {
                                let dec = Decision {
                                    action: DecisionAction::Block,
                                    shadow: false,
                                    rule: Some(rule_id),
                                    reason,
                                };
                                record_enforced_decision(&dec, settings, metrics, alert_hook);
                                return Some(dec);
                            }
                            Err(err) => {
                                let dec = Decision {
                                    action: DecisionAction::Block,
                                    shadow: false,
                                    rule: Some(rule_id),
                                    reason: format!("approval wait failed: {err}"),
                                };
                                record_enforced_decision(&dec, settings, metrics, alert_hook);
                                return Some(dec);
                            }
                        },
                        Err(err) => {
                            let dec = Decision {
                                action: DecisionAction::Block,
                                shadow: false,
                                rule: Some(rule_id),
                                reason: format!("approval queue error: {err}"),
                            };
                            record_enforced_decision(&dec, settings, metrics, alert_hook);
                            return Some(dec);
                        }
                    }
                }
            }

            if matches!(
                decision.action,
                DecisionAction::Block | DecisionAction::Quarantine
            ) {
                record_enforced_decision(&decision, settings, metrics, alert_hook);
                return Some(decision);
            }
        }
    }
    if !recorded_non_allow {
        if let Some(m) = metrics {
            m.record_query_allow();
        }
    }
    None
}

fn is_shadow_mode(settings: &PolicySettings) -> bool {
    let probe = ClassifiedStatement {
        kind: StatementKind::Select,
        tables: Vec::new(),
        has_where: false,
        functions: Vec::new(),
        ddl_type: None,
        touches_dais_internal: false,
    };
    let input = PolicyInput {
        actor_id: &settings.actor_id,
        is_agent: settings.is_agent,
        agent_write_allowed: settings.agent_write_allowed,
        env_name: &settings.env_name,
        env_is_production: settings.env_is_production,
        statement: &probe,
        estimated_rows: None,
    };
    settings
        .engine
        .evaluate(&input)
        .map(|d| d.shadow)
        .unwrap_or(false)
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

fn emit_alert(hook: &dyn AlertHook, metrics: Option<&ProxyMetrics>, event: &AlertEvent) {
    hook.on_alert(event);
    if let Some(m) = metrics {
        m.record_alert_emitted();
    }
}

fn record_enforced_decision(
    decision: &Decision,
    settings: &PolicySettings,
    metrics: Option<&ProxyMetrics>,
    alert_hook: Option<&dyn AlertHook>,
) {
    if let Some(m) = metrics {
        m.record_query_decision(decision);
    }
    if let Some(hook) = alert_hook {
        let (kind, severity, summary) = match decision.action {
            DecisionAction::Block => (
                AlertKind::QueryBlocked,
                AlertSeverity::Critical,
                "statement blocked by policy",
            ),
            DecisionAction::Hold => (
                AlertKind::QueryHeld,
                AlertSeverity::Warning,
                "statement held for human approval",
            ),
            DecisionAction::Quarantine => (
                AlertKind::QueryQuarantined,
                AlertSeverity::Warning,
                "destructive DROP TABLE rewritten to quarantine",
            ),
            DecisionAction::Allow => return,
        };
        let rule = decision.rule.as_deref().unwrap_or("policy_rule");
        let ev = AlertEvent::new(
            kind,
            severity,
            rule,
            &settings.env_name,
            &settings.actor_id,
            summary,
        );
        emit_alert(hook, metrics, &ev);
    }
}

async fn handle_connection(
    client: TcpStream,
    config: Arc<ProxyConfig>,
    pqc_mode: PqcTlsMode,
    inbound_tls: Option<(TlsAcceptor, PqcTlsMode, bool)>,
    metrics: Arc<ProxyMetrics>,
    alert_hook: Arc<dyn AlertHook>,
) -> Result<(), ProxyError> {
    let _conn_guard = metrics.track_connection();
    client.set_nodelay(true)?;
    let env_name = config
        .policy
        .as_ref()
        .map(|p| p.env_name.as_str())
        .unwrap_or("unknown");

    let mut client = InboundStream::Plain(client);
    let startup_bytes = loop {
        match read_startup_packet(&mut client).await? {
            None => return Ok(()),
            Some(StartupPacket::SslRequest) => {
                client = match client {
                    InboundStream::Plain(mut tcp) => {
                        if let Some((acceptor, tls_pqc_mode, _)) = &inbound_tls {
                            tcp.write_all(b"S").await?;
                            tcp.flush().await?;
                            match accept_inbound_tls(tcp, acceptor, *tls_pqc_mode).await {
                                Ok((tls_stream, report)) => {
                                    metrics.record_tls_handshake(
                                        TlsDirection::Inbound,
                                        Some(&report),
                                        true,
                                    );
                                    if report.classical_fallback {
                                        let ev = AlertEvent::new(
                                            AlertKind::TlsClassicalFallback,
                                            AlertSeverity::Warning,
                                            "pqc_tls_fallback",
                                            env_name,
                                            "unauthenticated",
                                            "inbound TLS negotiated classical key exchange instead of hybrid PQC",
                                        )
                                        .with_tls_context(
                                            "inbound",
                                            &report.protocol_version,
                                            &report.key_exchange_group,
                                        );
                                        emit_alert(&*alert_hook, Some(&metrics), &ev);
                                    }
                                    tls_stream
                                }
                                Err(err) => {
                                    metrics.record_tls_handshake(
                                        TlsDirection::Inbound,
                                        None,
                                        false,
                                    );
                                    let ev = AlertEvent::new(
                                        AlertKind::TlsDowngradeRejected,
                                        AlertSeverity::Critical,
                                        "inbound_tls_policy",
                                        env_name,
                                        "unauthenticated",
                                        "inbound TLS handshake failed or rejected by PQC/TLS policy",
                                    );
                                    emit_alert(&*alert_hook, Some(&metrics), &ev);
                                    return Err(err);
                                }
                            }
                        } else {
                            tcp.write_all(b"N").await?;
                            tcp.flush().await?;
                            InboundStream::Plain(tcp)
                        }
                    }
                    InboundStream::Tls(_) => {
                        return Err(ProxyError::Protocol(
                            "unexpected SslRequest on already-encrypted connection".into(),
                        ));
                    }
                };
            }
            Some(StartupPacket::CancelRequest(raw)) => {
                let mut upstream = TcpStream::connect(&config.upstream_addr).await?;
                upstream.write_all(&raw).await?;
                upstream.flush().await?;
                return Ok(());
            }
            Some(StartupPacket::Startup(raw)) => {
                if let Some((_, _, true)) = inbound_tls {
                    if !client.is_tls() {
                        metrics.record_plaintext_rejected();
                        let err_frame = build_error_frame(
                            "28000",
                            "TLS is required by DAIS proxy (send PostgreSQL SSLRequest)",
                        );
                        let _ = write_frame(&mut client, &err_frame).await;
                        let _ = client.flush().await;
                        let ev = AlertEvent::new(
                            AlertKind::PlaintextRejected,
                            AlertSeverity::Critical,
                            "require_inbound_tls",
                            env_name,
                            "unauthenticated",
                            "plaintext PostgreSQL startup rejected because inbound TLS is required",
                        );
                        emit_alert(&*alert_hook, Some(&metrics), &ev);
                        return Err(ProxyError::Tls(
                            "plaintext startup rejected: inbound TLS is required".into(),
                        ));
                    }
                }
                break raw;
            }
        }
    };

    metrics.record_inbound_transport(client.is_tls());

    let startup_params = parse_startup_params(&startup_bytes);
    let (detected_agent, detected_actor) = detect_agent_identity(&startup_params);

    let (mut upstream, tls_report) = match connect_upstream_with_pqc(
        &config.upstream_addr,
        &config.upstream_host,
        config.ssl_mode,
        pqc_mode,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            if matches!(err, ProxyError::Tls(_)) {
                metrics.record_tls_handshake(TlsDirection::Upstream, None, false);
                let ev = AlertEvent::new(
                    AlertKind::TlsDowngradeRejected,
                    AlertSeverity::Critical,
                    "upstream_tls_policy",
                    env_name,
                    detected_actor.as_deref().unwrap_or("unknown"),
                    "upstream TLS handshake failed or rejected by PQC/TLS policy",
                );
                emit_alert(&*alert_hook, Some(&metrics), &ev);
            }
            return Err(err);
        }
    };
    if let Some(report) = &tls_report {
        metrics.record_tls_handshake(TlsDirection::Upstream, Some(report), true);
        if report.classical_fallback {
            let ev = AlertEvent::new(
                AlertKind::TlsClassicalFallback,
                AlertSeverity::Warning,
                "pqc_tls_fallback",
                env_name,
                detected_actor.as_deref().unwrap_or("unknown"),
                "upstream TLS negotiated classical key exchange instead of hybrid PQC",
            )
            .with_tls_context(
                "upstream",
                &report.protocol_version,
                &report.key_exchange_group,
            );
            emit_alert(&*alert_hook, Some(&metrics), &ev);
        }
        debug!(
            tls_version = %report.protocol_version,
            cipher_suite = %report.cipher_suite,
            kex_group = %report.key_exchange_group,
            hybrid_pqc = report.is_hybrid_pqc,
            "upstream TLS negotiated"
        );
    }
    upstream.write_all(&startup_bytes).await?;
    upstream.flush().await?;

    let (mut c_read, c_write) = split(client);
    let c_write = Arc::new(Mutex::new(c_write));
    let (mut u_read, u_write) = split(upstream);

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
            session_tagging: p.session_tagging,
            receipt_shipper: p.receipt_shipper.clone(),
            approval_queue: p.approval_queue.clone(),
            approval_timeout_secs: p.approval_timeout_secs,
            control: p.control.clone(),
        })
    });

    let session_id = format!("S{}", NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed));
    let u_write = Arc::new(Mutex::new(u_write));
    let tx_status = Arc::new(AtomicU8::new(b'I'));
    let suppress_ready = Arc::new(Mutex::new(None::<oneshot::Sender<u8>>));
    let pending_auto_commit = Arc::new(Mutex::new(false));

    let c_write_c2u = Arc::clone(&c_write);
    let u_write_c2u = Arc::clone(&u_write);
    let tx_status_c2u = Arc::clone(&tx_status);
    let suppress_c2u = Arc::clone(&suppress_ready);
    let pending_commit_c2u = Arc::clone(&pending_auto_commit);
    let metrics_c2u = Arc::clone(&metrics);
    let alert_hook_c2u = Arc::clone(&alert_hook);

    let c_to_u = async move {
        let mut blocked_extended_pipeline: Option<Decision> = None;

        while let Some(mut frame) = read_frame(&mut c_read).await? {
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
                } else if let Some(sql) = extract_query_sql(&frame).map(str::to_string) {
                    if let Some(decision) = check_sql_policy_with_observability(
                        &sql,
                        settings,
                        Some(&metrics_c2u),
                        Some(&*alert_hook_c2u),
                    )
                    .await
                    {
                        if decision.action == DecisionAction::Quarantine && frame.tag == b'Q' {
                            if let Ok(rewritten) = rewrite_drop_table_sql(&sql, current_unix_ts()) {
                                frame = build_query_frame(&rewritten);
                            } else {
                                send_blocked_error(&c_write_c2u, &decision).await?;
                                continue;
                            }
                        } else if frame.tag == b'Q' {
                            send_blocked_error(&c_write_c2u, &decision).await?;
                            continue;
                        } else {
                            blocked_extended_pipeline = Some(decision);
                            continue;
                        }
                    }

                    if settings.session_tagging && should_tag_statement(&sql) {
                        let decision_id =
                            format!("dec_{}", NEXT_DECISION_ID.fetch_add(1, Ordering::Relaxed));
                        let tags = SessionTags {
                            session_id: session_id.clone(),
                            agent_id: settings.actor_id.clone(),
                            decision_id,
                        };
                        let cur_tx = tx_status_c2u.load(Ordering::Acquire);
                        let opened_tx = cur_tx == b'I';
                        let prefix_sql = if opened_tx {
                            format!("BEGIN; {}", build_set_local_sql(&tags))
                        } else {
                            build_set_local_sql(&tags)
                        };

                        let (tx, rx) = oneshot::channel();
                        *suppress_c2u.lock().await = Some(tx);
                        {
                            let mut u_guard = u_write_c2u.lock().await;
                            write_frame(&mut *u_guard, &build_query_frame(&prefix_sql)).await?;
                            u_guard.flush().await?;
                        }
                        let _ = rx.await;

                        if opened_tx {
                            *pending_commit_c2u.lock().await = true;
                        }
                    }
                }
            } else if extract_query_sql(&frame).is_some() {
                metrics_c2u.record_query_allow();
            }

            {
                let mut u_guard = u_write_c2u.lock().await;
                write_frame(&mut *u_guard, &frame).await?;
                u_guard.flush().await?;
            }
            if is_terminate {
                break;
            }
        }
        Ok::<(), ProxyError>(())
    };

    let u_to_c = async move {
        let mut draining_auto_commit = false;

        while let Some(mut frame) = read_frame(&mut u_read).await? {
            if frame.tag == b'R' {
                frame = strip_channel_binding_sasl(frame);
            } else if frame.tag == b'Z' {
                let status = frame.payload.first().copied().unwrap_or(b'I');
                tx_status.store(status, Ordering::Release);

                if draining_auto_commit {
                    draining_auto_commit = false;
                    let mut guard = c_write.lock().await;
                    write_frame(&mut *guard, &frame).await?;
                    guard.flush().await?;
                    continue;
                }

                if let Some(tx) = suppress_ready.lock().await.take() {
                    let _ = tx.send(status);
                    continue;
                }

                let should_commit = {
                    let mut pc = pending_auto_commit.lock().await;
                    let v = *pc;
                    *pc = false;
                    v
                };
                if should_commit {
                    let end_sql = if status == b'E' {
                        "ROLLBACK;"
                    } else {
                        "COMMIT;"
                    };
                    draining_auto_commit = true;
                    let mut u_guard = u_write.lock().await;
                    write_frame(&mut *u_guard, &build_query_frame(end_sql)).await?;
                    u_guard.flush().await?;
                    continue;
                }
            } else if draining_auto_commit || suppress_ready.lock().await.is_some() {
                // Suppress synthetic BEGIN/SET LOCAL/COMMIT responses from reaching client.
                continue;
            }

            let mut guard = c_write.lock().await;
            write_frame(&mut *guard, &frame).await?;
            guard.flush().await?;
        }
        Ok::<(), ProxyError>(())
    };

    tokio::try_join!(c_to_u, u_to_c)?;
    Ok(())
}

fn should_tag_statement(sql: &str) -> bool {
    let Ok(stmts) = classify_sql(sql) else {
        return false;
    };
    stmts
        .iter()
        .any(|s| s.kind.is_write_or_ddl() && s.kind != StatementKind::Transaction)
}

async fn send_blocked_error<W: AsyncWrite + Unpin>(
    c_write: &Mutex<W>,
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

/// Strip `SCRAM-SHA-256-PLUS` from `AuthenticationSASL` when forwarding over a non-TLS client leg,
/// provided at least one non-channel-binding mechanism (e.g. `SCRAM-SHA-256`) remains.
fn strip_channel_binding_sasl(frame: WireFrame) -> WireFrame {
    const AUTH_SASL_TYPE: [u8; 4] = 10i32.to_be_bytes();
    if frame.tag != b'R' || frame.payload.len() <= 4 || frame.payload[..4] != AUTH_SASL_TYPE {
        return frame;
    }

    let mechs: Vec<&[u8]> = frame.payload[4..]
        .split(|&b| b == 0)
        .filter(|m| !m.is_empty())
        .collect();
    let remaining: Vec<&[u8]> = mechs
        .iter()
        .copied()
        .filter(|&m| m != b"SCRAM-SHA-256-PLUS")
        .collect();
    if remaining.is_empty() || remaining.len() == mechs.len() {
        return frame;
    }

    let mut out = Vec::with_capacity(frame.payload.len());
    out.extend_from_slice(&AUTH_SASL_TYPE);
    for mech in remaining {
        out.extend_from_slice(mech);
        out.push(0);
    }
    out.push(0);

    WireFrame {
        tag: b'R',
        payload: Bytes::from(out),
    }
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
            session_tagging: true,
            receipt_shipper: None,
            approval_queue: None,
            approval_timeout_secs: 300,
            control: None,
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
            session_tagging: true,
            receipt_shipper: None,
            approval_queue: None,
            approval_timeout_secs: 300,
            control: None,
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

    #[tokio::test]
    async fn agent_cannot_drop_triggers_or_edit_capture_table_through_proxy() {
        let settings = settings_with_mode("enforce", None);

        for sql in [
            "DROP TRIGGER dais_capture_trg ON public.customers;",
            "ALTER TABLE public.customers DISABLE TRIGGER dais_capture_trg;",
            "ALTER TABLE public.customers DISABLE TRIGGER ALL;",
            "DROP SCHEMA dais_capture CASCADE;",
            "DROP FUNCTION dais_capture.capture_row_change();",
            "DELETE FROM dais_capture.changes WHERE id = 1;",
            "UPDATE dais_capture.changes SET agent_id = 'human' WHERE id = 1;",
            "INSERT INTO dais_capture.changes (table_name, op, pk) VALUES ('x', 'D', '{}');",
        ] {
            let dec = check_sql_policy(sql, &settings)
                .await
                .unwrap_or_else(|| panic!("expected block for: {sql}"));
            assert_eq!(dec.action, DecisionAction::Block, "sql: {sql}");
            assert_eq!(
                dec.rule.as_deref(),
                Some("dais_schema_protect"),
                "sql: {sql}"
            );
        }
    }

    #[tokio::test]
    async fn writes_signed_receipt_chain_to_vault_on_proxy_decisions() {
        use dais_receipts::shipper::{verify_vault_receipts, UndoReceiptParams};
        use dais_vault::InMemoryVaultStore;
        use ed25519_dalek::SigningKey;

        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let vk = sk.verifying_key();
        let vault = Arc::new(InMemoryVaultStore::new());
        let shipper = Arc::new(ReceiptShipper::new(
            sk,
            "rk_proxy_01",
            vault.clone(),
            "test-app",
            "production",
            7,
            None,
        ));

        let mut settings = settings_with_mode("enforce", None);
        settings.receipt_shipper = Some(shipper.clone());

        assert!(
            check_sql_policy("DELETE FROM orders WHERE id = 1;", &settings)
                .await
                .is_none()
        );
        assert!(check_sql_policy("TRUNCATE TABLE orders;", &settings)
            .await
            .is_some());

        shipper
            .record_undo(UndoReceiptParams {
                agent: "dais-cli".into(),
                human: Some("alice@example.com".into()),
                session: "U1".into(),
                tables: vec!["orders".into()],
                rows: 1,
                batch_ids: vec!["b1".into()],
                undo_handle: "proxy".into(),
                mode: Mode::Enforce,
            })
            .await
            .unwrap();

        let (receipts, report) = verify_vault_receipts(
            vault.as_ref(),
            &shipper.vault_prefix(),
            |kid| (kid == "rk_proxy_01").then_some(vk),
            None,
        )
        .await
        .unwrap();

        assert_eq!(report.verified_count, 3);
        assert_eq!(receipts[0].decision.result, "allowed");
        assert_eq!(receipts[1].decision.result, "blocked");
        assert_eq!(receipts[2].decision.result, "undone");
    }

    #[tokio::test]
    async fn held_statement_proceeds_only_after_approval_and_rejects_with_reason() {
        let queue = Arc::new(ApprovalQueue::default());
        let mut settings = settings_with_mode("enforce", None);
        settings.approval_queue = Some(queue.clone());
        settings.approval_timeout_secs = 2;

        let q_approve = queue.clone();
        tokio::spawn(async move {
            loop {
                let pending = q_approve.list_pending().await;
                if let Some(req) = pending.first() {
                    q_approve
                        .approve(&req.id, "alice@example.com")
                        .await
                        .unwrap();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let approved_res = check_sql_policy(
            "ALTER TABLE customers DROP COLUMN stripe_customer_id;",
            &settings,
        )
        .await;
        assert!(
            approved_res.is_none(),
            "approved held statement should proceed"
        );

        let q_reject = queue.clone();
        tokio::spawn(async move {
            loop {
                let pending = q_reject.list_pending().await;
                if let Some(req) = pending.first() {
                    q_reject
                        .reject(&req.id, "bob@example.com", "not during peak hours")
                        .await
                        .unwrap();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let rejected_res =
            check_sql_policy("DO $$ BEGIN DELETE FROM customers; END $$;", &settings)
                .await
                .expect("rejected held statement must block");
        assert_eq!(rejected_res.action, DecisionAction::Block);
        assert_eq!(rejected_res.reason, "not during peak hours");
    }

    #[tokio::test]
    async fn emergency_lockdown_refuses_writes_and_ddl_and_writes_receipt() {
        use dais_receipts::shipper::verify_vault_receipts;
        use dais_vault::InMemoryVaultStore;
        use ed25519_dalek::SigningKey;

        let ctrl = Arc::new(ControlState::default());
        ctrl.set_lockdown(true).unwrap();

        let sk = SigningKey::from_bytes(&[77u8; 32]);
        let vk = sk.verifying_key();
        let vault = Arc::new(InMemoryVaultStore::new());
        let shipper = Arc::new(ReceiptShipper::new(
            sk,
            "rk_lockdown",
            vault.clone(),
            "test-app",
            "production",
            7,
            None,
        ));

        let mut settings = settings_with_mode("enforce", None);
        settings.control = Some(ctrl.clone());
        settings.receipt_shipper = Some(shipper.clone());

        assert!(check_sql_policy("SELECT 1;", &settings).await.is_none());

        let del = check_sql_policy("DELETE FROM orders WHERE id = 1;", &settings)
            .await
            .expect("write must be blocked during lockdown");
        assert_eq!(del.action, DecisionAction::Block);
        assert_eq!(del.rule.as_deref(), Some("emergency_lockdown"));

        let ddl = check_sql_policy("CREATE TABLE tmp_x (id int);", &settings)
            .await
            .expect("DDL must be blocked during lockdown");
        assert_eq!(ddl.action, DecisionAction::Block);
        assert_eq!(ddl.rule.as_deref(), Some("emergency_lockdown"));

        let (receipts, report) = verify_vault_receipts(
            vault.as_ref(),
            &shipper.vault_prefix(),
            |kid| (kid == "rk_lockdown").then_some(vk),
            None,
        )
        .await
        .unwrap();
        assert_eq!(report.verified_count, 2);
        assert_eq!(receipts[0].decision.rule, "emergency_lockdown");
        assert_eq!(receipts[1].decision.rule, "emergency_lockdown");

        ctrl.set_lockdown(false).unwrap();
        assert!(
            check_sql_policy("DELETE FROM orders WHERE id = 1;", &settings)
                .await
                .is_none()
        );
    }

    #[test]
    fn strips_scram_plus_from_sasl_auth_frame() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&10i32.to_be_bytes());
        payload.extend_from_slice(b"SCRAM-SHA-256-PLUS\0SCRAM-SHA-256\0\0");
        let frame = WireFrame {
            tag: b'R',
            payload: Bytes::from(payload),
        };

        let stripped = strip_channel_binding_sasl(frame);
        let mut expected = Vec::new();
        expected.extend_from_slice(&10i32.to_be_bytes());
        expected.extend_from_slice(b"SCRAM-SHA-256\0\0");
        assert_eq!(stripped.tag, b'R');
        assert_eq!(stripped.payload.as_ref(), expected.as_slice());
    }

    #[tokio::test]
    async fn blocks_hardened_sql_and_replication_in_enforce_mode_with_receipts() {
        use dais_receipts::shipper::verify_vault_receipts;
        use dais_vault::InMemoryVaultStore;
        use ed25519_dalek::SigningKey;

        let sk = SigningKey::from_bytes(&[99u8; 32]);
        let vk = sk.verifying_key();
        let vault = Arc::new(InMemoryVaultStore::new());
        let shipper = Arc::new(ReceiptShipper::new(
            sk,
            "rk_harden_01",
            vault.clone(),
            "test-app",
            "production",
            7,
            None,
        ));

        let mut settings = settings_with_mode("enforce", None);
        settings.receipt_shipper = Some(shipper.clone());

        let cases = [
            ("COPY users FROM PROGRAM 'id';", "copy_program_blocked"),
            ("COPY users TO '/tmp/users.csv';", "copy_file_blocked"),
            (
                "CREATE FOREIGN DATA WRAPPER postgres_fdw;",
                "fdw_ddl_blocked",
            ),
            (
                "ALTER ROLE app_user SUPERUSER;",
                "privilege_escalation_blocked",
            ),
            (
                "GRANT postgres TO app_user;",
                "privilege_escalation_blocked",
            ),
            ("IDENTIFY_SYSTEM", "replication_protocol_blocked"),
            (
                "START_REPLICATION SLOT s1 LOGICAL 0/0",
                "replication_protocol_blocked",
            ),
        ];

        for (sql, expected_rule) in cases {
            let dec = check_sql_policy(sql, &settings)
                .await
                .unwrap_or_else(|| panic!("expected block for: {sql}"));
            assert_eq!(dec.action, DecisionAction::Block, "sql: {sql}");
            assert_eq!(dec.rule.as_deref(), Some(expected_rule), "sql: {sql}");
        }

        let (receipts, report) = verify_vault_receipts(
            vault.as_ref(),
            &shipper.vault_prefix(),
            |kid| (kid == "rk_harden_01").then_some(vk),
            None,
        )
        .await
        .unwrap();
        assert_eq!(report.verified_count, cases.len());
        assert!(receipts.iter().all(|r| r.decision.result == "blocked"));
    }

    #[tokio::test]
    async fn shadow_mode_allows_hardened_sql_and_logs_would_block() {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let settings = settings_with_mode("shadow", Some(Arc::clone(&sink)));

        assert!(check_sql_policy("COPY users FROM PROGRAM 'id';", &settings)
            .await
            .is_none());
        assert!(check_sql_policy("IDENTIFY_SYSTEM", &settings)
            .await
            .is_none());

        let events = sink.lock().await;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].label, "would_block");
        assert_eq!(events[0].rule, "copy_program_blocked");
        assert_eq!(events[1].label, "would_block");
        assert_eq!(events[1].rule, "replication_protocol_blocked");
    }

    #[tokio::test]
    async fn non_agent_allows_copy_and_replication_but_blocks_fdw_and_priv_esc() {
        let mut settings = settings_with_mode("enforce", None);
        settings.is_agent = false;

        assert!(
            check_sql_policy("COPY users TO '/tmp/users.csv';", &settings)
                .await
                .is_none()
        );
        assert!(check_sql_policy("IDENTIFY_SYSTEM", &settings)
            .await
            .is_none());

        let fdw = check_sql_policy(
            "CREATE SERVER s1 FOREIGN DATA WRAPPER postgres_fdw;",
            &settings,
        )
        .await
        .expect("FDW DDL must be blocked");
        assert_eq!(fdw.rule.as_deref(), Some("fdw_ddl_blocked"));

        let role = check_sql_policy("CREATE ROLE admin SUPERUSER;", &settings)
            .await
            .expect("privilege escalation must be blocked");
        assert_eq!(role.rule.as_deref(), Some("privilege_escalation_blocked"));
    }
}
