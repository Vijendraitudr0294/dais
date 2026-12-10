//! Structured security alerting hooks for `dais-proxy`.
//!
//! All alert payloads are restricted to safe metadata (rule IDs, actor/env identifiers,
//! TLS protocol/group names) and never include row values, secrets, or raw SQL literals.

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tracing::{error, info, warn};

/// Category of security or policy event emitted by the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertKind {
    /// A SQL statement was blocked by policy or hardening rules.
    QueryBlocked,
    /// A SQL statement was held for human approval.
    QueryHeld,
    /// A `DROP TABLE` statement was rewritten into quarantine.
    QueryQuarantined,
    /// Shadow mode observed a statement that would be blocked in enforce mode.
    ShadowWouldBlock,
    /// Shadow mode observed a statement that would be held in enforce mode.
    ShadowWouldHold,
    /// A TLS handshake was rejected due to downgrade or strict PQC policy violation.
    TlsDowngradeRejected,
    /// A TLS handshake succeeded with a classical key exchange instead of hybrid PQC.
    TlsClassicalFallback,
    /// A plaintext PostgreSQL startup was rejected because inbound TLS is required.
    PlaintextRejected,
}

impl AlertKind {
    /// Stable lowercase identifier for logs and metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::QueryBlocked => "query_blocked",
            Self::QueryHeld => "query_held",
            Self::QueryQuarantined => "query_quarantined",
            Self::ShadowWouldBlock => "shadow_would_block",
            Self::ShadowWouldHold => "shadow_would_hold",
            Self::TlsDowngradeRejected => "tls_downgrade_rejected",
            Self::TlsClassicalFallback => "tls_classical_fallback",
            Self::PlaintextRejected => "plaintext_rejected",
        }
    }
}

/// Severity level for an [`AlertEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertSeverity {
    /// Informational event (e.g. shadow-mode observation).
    Info,
    /// Warning event (e.g. classical TLS fallback or held statement).
    Warning,
    /// Critical security event (e.g. blocked destructive query or TLS downgrade rejection).
    Critical,
}

impl AlertSeverity {
    /// Stable lowercase identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// Structured security alert containing only non-sensitive metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertEvent {
    /// Alert category.
    pub kind: AlertKind,
    /// Alert severity.
    pub severity: AlertSeverity,
    /// Policy rule or TLS policy identifier.
    pub rule: String,
    /// Target environment name.
    pub env_name: String,
    /// Actor or application identity.
    pub actor_id: String,
    /// Optional TLS direction (`"inbound"` or `"upstream"`).
    pub direction: Option<String>,
    /// Optional negotiated TLS protocol version.
    pub tls_version: Option<String>,
    /// Optional negotiated TLS key exchange group.
    pub kex_group: Option<String>,
    /// Static or rule-level summary without SQL literals or row values.
    pub summary: String,
    /// Unix epoch timestamp in seconds.
    pub timestamp_unix: u64,
}

impl AlertEvent {
    /// Construct a new [`AlertEvent`] stamped with the current Unix time.
    #[must_use]
    pub fn new(
        kind: AlertKind,
        severity: AlertSeverity,
        rule: impl Into<String>,
        env_name: impl Into<String>,
        actor_id: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        Self {
            kind,
            severity,
            rule: rule.into(),
            env_name: env_name.into(),
            actor_id: actor_id.into(),
            direction: None,
            tls_version: None,
            kex_group: None,
            summary: summary.into(),
            timestamp_unix,
        }
    }

    /// Attach TLS metadata to this alert event.
    #[must_use]
    pub fn with_tls_context(
        mut self,
        direction: impl Into<String>,
        tls_version: impl Into<String>,
        kex_group: impl Into<String>,
    ) -> Self {
        self.direction = Some(direction.into());
        self.tls_version = Some(tls_version.into());
        self.kex_group = Some(kex_group.into());
        self
    }
}

/// Sink for structured proxy security alerts.
pub trait AlertHook: Send + Sync {
    /// Emit a single security alert event.
    fn on_alert(&self, event: &AlertEvent);
}

/// Default [`AlertHook`] that logs structured events via `tracing`.
#[derive(Debug, Default)]
pub struct TracingAlertHook;

impl AlertHook for TracingAlertHook {
    fn on_alert(&self, event: &AlertEvent) {
        match event.severity {
            AlertSeverity::Info => info!(
                alert_kind = event.kind.as_str(),
                severity = event.severity.as_str(),
                rule = %event.rule,
                env = %event.env_name,
                actor = %event.actor_id,
                direction = event.direction.as_deref().unwrap_or(""),
                tls_version = event.tls_version.as_deref().unwrap_or(""),
                kex_group = event.kex_group.as_deref().unwrap_or(""),
                summary = %event.summary,
                "dais-proxy security alert"
            ),
            AlertSeverity::Warning => warn!(
                alert_kind = event.kind.as_str(),
                severity = event.severity.as_str(),
                rule = %event.rule,
                env = %event.env_name,
                actor = %event.actor_id,
                direction = event.direction.as_deref().unwrap_or(""),
                tls_version = event.tls_version.as_deref().unwrap_or(""),
                kex_group = event.kex_group.as_deref().unwrap_or(""),
                summary = %event.summary,
                "dais-proxy security alert"
            ),
            AlertSeverity::Critical => error!(
                alert_kind = event.kind.as_str(),
                severity = event.severity.as_str(),
                rule = %event.rule,
                env = %event.env_name,
                actor = %event.actor_id,
                direction = event.direction.as_deref().unwrap_or(""),
                tls_version = event.tls_version.as_deref().unwrap_or(""),
                kex_group = event.kex_group.as_deref().unwrap_or(""),
                summary = %event.summary,
                "dais-proxy security alert"
            ),
        }
    }
}

/// In-memory [`AlertHook`] for tests and embedded consumers.
#[derive(Debug, Default)]
pub struct InMemoryAlertSink {
    events: Mutex<Vec<AlertEvent>>,
}

impl InMemoryAlertSink {
    /// Create an empty in-memory alert sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return a cloned snapshot of all recorded alerts.
    #[must_use]
    pub fn events(&self) -> Vec<AlertEvent> {
        match self.events.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

impl AlertHook for InMemoryAlertSink {
    fn on_alert(&self, event: &AlertEvent) {
        let mut guard = match self.events.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.push(event.clone());
    }
}

/// Fan-out [`AlertHook`] forwarding every alert to all registered hooks.
#[derive(Default)]
pub struct CompositeAlertHook {
    hooks: Vec<Arc<dyn AlertHook>>,
}

impl CompositeAlertHook {
    /// Create a composite hook from a list of downstream hooks.
    #[must_use]
    pub fn new(hooks: Vec<Arc<dyn AlertHook>>) -> Self {
        Self { hooks }
    }
}

impl AlertHook for CompositeAlertHook {
    fn on_alert(&self, event: &AlertEvent) {
        for hook in &self.hooks {
            hook.on_alert(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_and_composite_hooks_record_events() {
        let sink_a = Arc::new(InMemoryAlertSink::new());
        let sink_b = Arc::new(InMemoryAlertSink::new());
        let composite = CompositeAlertHook::new(vec![
            Arc::clone(&sink_a) as Arc<dyn AlertHook>,
            Arc::clone(&sink_b) as Arc<dyn AlertHook>,
            Arc::new(TracingAlertHook),
        ]);

        let event = AlertEvent::new(
            AlertKind::TlsDowngradeRejected,
            AlertSeverity::Critical,
            "strict_pqc_tls",
            "production",
            "agent-1",
            "strict PQC TLS rejected classical key exchange",
        )
        .with_tls_context("inbound", "TLSv1_3", "X25519");

        composite.on_alert(&event);

        assert_eq!(sink_a.events().len(), 1);
        assert_eq!(sink_b.events().len(), 1);
        assert_eq!(sink_a.events()[0].kind, AlertKind::TlsDowngradeRejected);
        assert_eq!(sink_a.events()[0].kex_group.as_deref(), Some("X25519"));
    }
}
