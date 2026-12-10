//! Prometheus-compatible metrics and lightweight HTTP `/metrics` exporter for `dais-proxy`.

use std::fmt::Write as _;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use dais_core::{Decision, DecisionAction};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tracing::{debug, warn};

use crate::error::ProxyError;
use crate::tls::TlsNegotiationReport;

/// Direction of a TLS handshake observed by the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsDirection {
    /// Client-to-proxy inbound PostgreSQL `SslRequest` TLS termination.
    Inbound,
    /// Proxy-to-upstream PostgreSQL `SslRequest` TLS connection.
    Upstream,
}

/// Point-in-time snapshot of all [`ProxyMetrics`] counters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MetricsSnapshot {
    pub connections_total: u64,
    pub connections_active: u64,
    pub connections_tls_inbound: u64,
    pub connections_plaintext_inbound: u64,
    pub connections_rejected_plaintext: u64,
    pub queries_allow: u64,
    pub queries_block: u64,
    pub queries_hold: u64,
    pub queries_quarantine: u64,
    pub queries_shadow_would_block: u64,
    pub queries_shadow_would_hold: u64,
    pub tls_inbound_hybrid_pqc: u64,
    pub tls_inbound_classical: u64,
    pub tls_inbound_rejected: u64,
    pub tls_upstream_hybrid_pqc: u64,
    pub tls_upstream_classical: u64,
    pub tls_upstream_rejected: u64,
    pub alerts_emitted_total: u64,
}

/// Lock-free atomic metrics registry for [`crate::ProxyServer`].
#[derive(Debug, Default)]
pub struct ProxyMetrics {
    connections_total: AtomicU64,
    connections_active: AtomicU64,
    connections_tls_inbound: AtomicU64,
    connections_plaintext_inbound: AtomicU64,
    connections_rejected_plaintext: AtomicU64,
    queries_allow: AtomicU64,
    queries_block: AtomicU64,
    queries_hold: AtomicU64,
    queries_quarantine: AtomicU64,
    queries_shadow_would_block: AtomicU64,
    queries_shadow_would_hold: AtomicU64,
    tls_inbound_hybrid_pqc: AtomicU64,
    tls_inbound_classical: AtomicU64,
    tls_inbound_rejected: AtomicU64,
    tls_upstream_hybrid_pqc: AtomicU64,
    tls_upstream_classical: AtomicU64,
    tls_upstream_rejected: AtomicU64,
    alerts_emitted_total: AtomicU64,
}

/// RAII guard that increments `connections_active` on creation and decrements it on drop.
pub struct ActiveConnectionGuard {
    metrics: Arc<ProxyMetrics>,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.metrics
            .connections_active
            .fetch_sub(1, Ordering::Relaxed);
    }
}

impl ProxyMetrics {
    /// Create a zeroed [`ProxyMetrics`] registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a new accepted TCP connection and return an [`ActiveConnectionGuard`].
    #[must_use]
    pub fn track_connection(self: &Arc<Self>) -> ActiveConnectionGuard {
        self.connections_total.fetch_add(1, Ordering::Relaxed);
        self.connections_active.fetch_add(1, Ordering::Relaxed);
        ActiveConnectionGuard {
            metrics: Arc::clone(self),
        }
    }

    /// Record whether the inbound PostgreSQL session used TLS or plaintext.
    pub fn record_inbound_transport(&self, is_tls: bool) {
        if is_tls {
            self.connections_tls_inbound.fetch_add(1, Ordering::Relaxed);
        } else {
            self.connections_plaintext_inbound
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Record a rejected plaintext startup when inbound TLS was required.
    pub fn record_plaintext_rejected(&self) {
        self.connections_rejected_plaintext
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Record an allowed query decision.
    pub fn record_query_allow(&self) {
        self.queries_allow.fetch_add(1, Ordering::Relaxed);
    }

    /// Record a policy [`Decision`] outcome.
    pub fn record_query_decision(&self, decision: &Decision) {
        if decision.shadow {
            match decision.action {
                DecisionAction::Block => {
                    self.queries_shadow_would_block
                        .fetch_add(1, Ordering::Relaxed);
                }
                DecisionAction::Hold | DecisionAction::Quarantine => {
                    self.queries_shadow_would_hold
                        .fetch_add(1, Ordering::Relaxed);
                }
                DecisionAction::Allow => {
                    self.queries_allow.fetch_add(1, Ordering::Relaxed);
                }
            }
            return;
        }

        match decision.action {
            DecisionAction::Allow => {
                self.queries_allow.fetch_add(1, Ordering::Relaxed);
            }
            DecisionAction::Block => {
                self.queries_block.fetch_add(1, Ordering::Relaxed);
            }
            DecisionAction::Hold => {
                self.queries_hold.fetch_add(1, Ordering::Relaxed);
            }
            DecisionAction::Quarantine => {
                self.queries_quarantine.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Record the outcome of an inbound or upstream TLS handshake.
    pub fn record_tls_handshake(
        &self,
        direction: TlsDirection,
        report: Option<&TlsNegotiationReport>,
        ok: bool,
    ) {
        match (direction, ok, report.map(|r| r.is_hybrid_pqc)) {
            (TlsDirection::Inbound, true, Some(true)) => {
                self.tls_inbound_hybrid_pqc.fetch_add(1, Ordering::Relaxed);
            }
            (TlsDirection::Inbound, true, _) => {
                self.tls_inbound_classical.fetch_add(1, Ordering::Relaxed);
            }
            (TlsDirection::Inbound, false, _) => {
                self.tls_inbound_rejected.fetch_add(1, Ordering::Relaxed);
            }
            (TlsDirection::Upstream, true, Some(true)) => {
                self.tls_upstream_hybrid_pqc.fetch_add(1, Ordering::Relaxed);
            }
            (TlsDirection::Upstream, true, _) => {
                self.tls_upstream_classical.fetch_add(1, Ordering::Relaxed);
            }
            (TlsDirection::Upstream, false, _) => {
                self.tls_upstream_rejected.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Record that a structured security alert was emitted.
    pub fn record_alert_emitted(&self) {
        self.alerts_emitted_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Capture a consistent point-in-time [`MetricsSnapshot`].
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        MetricsSnapshot {
            connections_total: self.connections_total.load(Ordering::Relaxed),
            connections_active: self.connections_active.load(Ordering::Relaxed),
            connections_tls_inbound: self.connections_tls_inbound.load(Ordering::Relaxed),
            connections_plaintext_inbound: self
                .connections_plaintext_inbound
                .load(Ordering::Relaxed),
            connections_rejected_plaintext: self
                .connections_rejected_plaintext
                .load(Ordering::Relaxed),
            queries_allow: self.queries_allow.load(Ordering::Relaxed),
            queries_block: self.queries_block.load(Ordering::Relaxed),
            queries_hold: self.queries_hold.load(Ordering::Relaxed),
            queries_quarantine: self.queries_quarantine.load(Ordering::Relaxed),
            queries_shadow_would_block: self.queries_shadow_would_block.load(Ordering::Relaxed),
            queries_shadow_would_hold: self.queries_shadow_would_hold.load(Ordering::Relaxed),
            tls_inbound_hybrid_pqc: self.tls_inbound_hybrid_pqc.load(Ordering::Relaxed),
            tls_inbound_classical: self.tls_inbound_classical.load(Ordering::Relaxed),
            tls_inbound_rejected: self.tls_inbound_rejected.load(Ordering::Relaxed),
            tls_upstream_hybrid_pqc: self.tls_upstream_hybrid_pqc.load(Ordering::Relaxed),
            tls_upstream_classical: self.tls_upstream_classical.load(Ordering::Relaxed),
            tls_upstream_rejected: self.tls_upstream_rejected.load(Ordering::Relaxed),
            alerts_emitted_total: self.alerts_emitted_total.load(Ordering::Relaxed),
        }
    }

    /// Render all metrics in Prometheus text exposition format (`0.0.4`).
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let s = self.snapshot();
        let mut out = String::with_capacity(1536);

        let _ = writeln!(
            out,
            "# HELP dais_proxy_connections_total Total accepted proxy client connections."
        );
        let _ = writeln!(out, "# TYPE dais_proxy_connections_total counter");
        let _ = writeln!(out, "dais_proxy_connections_total {}", s.connections_total);

        let _ = writeln!(
            out,
            "# HELP dais_proxy_connections_active Currently active proxy client connections."
        );
        let _ = writeln!(out, "# TYPE dais_proxy_connections_active gauge");
        let _ = writeln!(
            out,
            "dais_proxy_connections_active {}",
            s.connections_active
        );

        let _ = writeln!(
            out,
            "# HELP dais_proxy_inbound_transport_total Inbound client sessions by transport security."
        );
        let _ = writeln!(out, "# TYPE dais_proxy_inbound_transport_total counter");
        let _ = writeln!(
            out,
            "dais_proxy_inbound_transport_total{{transport=\"tls\"}} {}",
            s.connections_tls_inbound
        );
        let _ = writeln!(
            out,
            "dais_proxy_inbound_transport_total{{transport=\"plaintext\"}} {}",
            s.connections_plaintext_inbound
        );
        let _ = writeln!(
            out,
            "dais_proxy_inbound_transport_total{{transport=\"rejected_plaintext\"}} {}",
            s.connections_rejected_plaintext
        );

        let _ = writeln!(
            out,
            "# HELP dais_proxy_queries_total Total SQL queries evaluated by policy decision."
        );
        let _ = writeln!(out, "# TYPE dais_proxy_queries_total counter");
        let _ = writeln!(
            out,
            "dais_proxy_queries_total{{decision=\"allow\"}} {}",
            s.queries_allow
        );
        let _ = writeln!(
            out,
            "dais_proxy_queries_total{{decision=\"block\"}} {}",
            s.queries_block
        );
        let _ = writeln!(
            out,
            "dais_proxy_queries_total{{decision=\"hold\"}} {}",
            s.queries_hold
        );
        let _ = writeln!(
            out,
            "dais_proxy_queries_total{{decision=\"quarantine\"}} {}",
            s.queries_quarantine
        );
        let _ = writeln!(
            out,
            "dais_proxy_queries_total{{decision=\"shadow_would_block\"}} {}",
            s.queries_shadow_would_block
        );
        let _ = writeln!(
            out,
            "dais_proxy_queries_total{{decision=\"shadow_would_hold\"}} {}",
            s.queries_shadow_would_hold
        );

        let _ = writeln!(
            out,
            "# HELP dais_proxy_tls_handshakes_total TLS handshakes by direction, outcome, and PQC status."
        );
        let _ = writeln!(out, "# TYPE dais_proxy_tls_handshakes_total counter");
        let _ = writeln!(
            out,
            "dais_proxy_tls_handshakes_total{{direction=\"inbound\",outcome=\"success\",pqc=\"hybrid\"}} {}",
            s.tls_inbound_hybrid_pqc
        );
        let _ = writeln!(
            out,
            "dais_proxy_tls_handshakes_total{{direction=\"inbound\",outcome=\"success\",pqc=\"classical\"}} {}",
            s.tls_inbound_classical
        );
        let _ = writeln!(
            out,
            "dais_proxy_tls_handshakes_total{{direction=\"inbound\",outcome=\"rejected\",pqc=\"none\"}} {}",
            s.tls_inbound_rejected
        );
        let _ = writeln!(
            out,
            "dais_proxy_tls_handshakes_total{{direction=\"upstream\",outcome=\"success\",pqc=\"hybrid\"}} {}",
            s.tls_upstream_hybrid_pqc
        );
        let _ = writeln!(
            out,
            "dais_proxy_tls_handshakes_total{{direction=\"upstream\",outcome=\"success\",pqc=\"classical\"}} {}",
            s.tls_upstream_classical
        );
        let _ = writeln!(
            out,
            "dais_proxy_tls_handshakes_total{{direction=\"upstream\",outcome=\"rejected\",pqc=\"none\"}} {}",
            s.tls_upstream_rejected
        );

        let _ = writeln!(
            out,
            "# HELP dais_proxy_alerts_total Total structured security alerts emitted."
        );
        let _ = writeln!(out, "# TYPE dais_proxy_alerts_total counter");
        let _ = writeln!(out, "dais_proxy_alerts_total {}", s.alerts_emitted_total);

        out
    }
}

/// Lightweight HTTP/1.1 exporter serving `GET /metrics` and `GET /healthz`.
pub struct MetricsServer {
    listener: TcpListener,
    metrics: Arc<ProxyMetrics>,
}

impl MetricsServer {
    /// Bind the HTTP metrics listener on `listen_addr` (e.g. `"127.0.0.1:9100"`).
    pub async fn bind(listen_addr: &str, metrics: Arc<ProxyMetrics>) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(listen_addr).await?;
        Ok(Self { listener, metrics })
    }

    /// Return the local bound socket address.
    pub fn local_addr(&self) -> Result<SocketAddr, ProxyError> {
        Ok(self.listener.local_addr()?)
    }

    /// Serve `/metrics` and `/healthz` until `shutdown` resolves.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), ProxyError> {
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    debug!("metrics server shutting down");
                    break;
                }
                accept_res = self.listener.accept() => {
                    let (stream, peer) = accept_res?;
                    let metrics = Arc::clone(&self.metrics);
                    tokio::spawn(async move {
                        if let Err(err) = handle_metrics_http(stream, &metrics).await {
                            warn!(%peer, error = %err, "metrics HTTP request failed");
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

async fn handle_metrics_http(
    mut stream: TcpStream,
    metrics: &ProxyMetrics,
) -> Result<(), ProxyError> {
    let mut buf = [0u8; 4096];
    let n = match timeout(Duration::from_secs(5), stream.read(&mut buf)).await {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => return Err(ProxyError::Io(e)),
        Err(_) => {
            write_http_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain",
                "timeout\n",
            )
            .await?;
            return Ok(());
        }
    };
    if n == 0 {
        return Ok(());
    }

    let req_line = std::str::from_utf8(&buf[..n])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    if method != "GET" {
        write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "text/plain; charset=utf-8",
            "method not allowed\n",
        )
        .await?;
        return Ok(());
    }

    match path {
        "/metrics" => {
            let body = metrics.render_prometheus();
            write_http_response(
                &mut stream,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &body,
            )
            .await?;
        }
        "/healthz" => {
            write_http_response(&mut stream, "200 OK", "text/plain; charset=utf-8", "ok\n").await?;
        }
        _ => {
            write_http_response(
                &mut stream,
                "404 Not Found",
                "text/plain; charset=utf-8",
                "not found\n",
            )
            .await?;
        }
    }
    Ok(())
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
) -> Result<(), ProxyError> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_render_includes_all_counters_and_labels() {
        let metrics = Arc::new(ProxyMetrics::new());
        let guard = metrics.track_connection();
        metrics.record_inbound_transport(true);
        metrics.record_query_allow();
        metrics.record_query_decision(&Decision {
            action: DecisionAction::Block,
            shadow: false,
            rule: Some("block_truncate".into()),
            reason: "blocked".into(),
        });
        metrics.record_query_decision(&Decision {
            action: DecisionAction::Hold,
            shadow: true,
            rule: Some("hold_drop_table".into()),
            reason: "held".into(),
        });
        metrics.record_tls_handshake(
            TlsDirection::Inbound,
            Some(&TlsNegotiationReport {
                protocol_version: "TLSv1_3".into(),
                cipher_suite: "TLS13_AES_256_GCM_SHA384".into(),
                key_exchange_group: "X25519MLKEM768".into(),
                is_hybrid_pqc: true,
                classical_fallback: false,
            }),
            true,
        );
        metrics.record_alert_emitted();

        let rendered = metrics.render_prometheus();
        assert!(rendered.contains("dais_proxy_connections_total 1"));
        assert!(rendered.contains("dais_proxy_connections_active 1"));
        assert!(rendered.contains("dais_proxy_inbound_transport_total{transport=\"tls\"} 1"));
        assert!(rendered.contains("dais_proxy_queries_total{decision=\"allow\"} 1"));
        assert!(rendered.contains("dais_proxy_queries_total{decision=\"block\"} 1"));
        assert!(rendered.contains("dais_proxy_queries_total{decision=\"shadow_would_hold\"} 1"));
        assert!(rendered.contains(
            "dais_proxy_tls_handshakes_total{direction=\"inbound\",outcome=\"success\",pqc=\"hybrid\"} 1"
        ));
        assert!(rendered.contains("dais_proxy_alerts_total 1"));

        drop(guard);
        assert_eq!(metrics.snapshot().connections_active, 0);
    }

    #[tokio::test]
    async fn metrics_http_server_serves_metrics_and_healthz() {
        let metrics = Arc::new(ProxyMetrics::new());
        metrics.record_query_allow();
        let server = MetricsServer::bind("127.0.0.1:0", Arc::clone(&metrics))
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            server
                .run(async {
                    let _ = rx.await;
                })
                .await
                .unwrap();
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(resp.contains("dais_proxy_queries_total{decision=\"allow\"} 1"));

        let mut health = TcpStream::connect(addr).await.unwrap();
        health
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut health_resp = String::new();
        health.read_to_string(&mut health_resp).await.unwrap();
        assert!(health_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(health_resp.ends_with("ok\n"));

        let _ = tx.send(());
        let _ = handle.await;
    }
}
