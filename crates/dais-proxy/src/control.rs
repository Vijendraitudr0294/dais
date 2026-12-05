//! Kill switch (`F-07`) and emergency lockdown (`F-08`) runtime state.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::{watch, Mutex};

/// Metadata for an active proxied connection.
#[derive(Debug)]
struct ActiveSession {
    actor_id: String,
    is_agent: bool,
    kill_tx: watch::Sender<bool>,
}

/// Shared runtime control state for kill switch (`F-07`) and emergency lockdown (`F-08`).
#[derive(Debug, Default)]
pub struct ControlState {
    lockdown: AtomicBool,
    lockdown_file: Option<PathBuf>,
    sessions: Mutex<HashMap<String, ActiveSession>>,
}

impl ControlState {
    /// Creates a new [`ControlState`] with optional disk-backed lockdown marker file.
    #[must_use]
    pub fn new(lockdown_file: Option<PathBuf>) -> Self {
        let initial = lockdown_file.as_ref().is_some_and(|p| p.exists());
        Self {
            lockdown: AtomicBool::new(initial),
            lockdown_file,
            sessions: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if emergency lockdown is currently active (in-memory or via marker file).
    #[must_use]
    pub fn is_locked_down(&self) -> bool {
        if self.lockdown.load(Ordering::Acquire) {
            return true;
        }
        self.lockdown_file.as_ref().is_some_and(|p| p.exists())
    }

    /// Enables or disables emergency lockdown, syncing the marker file if configured.
    ///
    /// # Errors
    /// Returns an `io::Error` if creating or removing the marker file fails.
    pub fn set_lockdown(&self, enabled: bool) -> std::io::Result<()> {
        self.lockdown.store(enabled, Ordering::Release);
        if let Some(path) = &self.lockdown_file {
            if enabled {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::write(path, b"LOCKDOWN_ACTIVE\n")?;
            } else if path.exists() {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// Registers an active proxied session and returns a receiver that fires `true` when killed.
    pub async fn register_session(
        &self,
        session_id: String,
        actor_id: String,
        is_agent: bool,
    ) -> watch::Receiver<bool> {
        let (kill_tx, kill_rx) = watch::channel(false);
        self.sessions.lock().await.insert(
            session_id,
            ActiveSession {
                actor_id,
                is_agent,
                kill_tx,
            },
        );
        kill_rx
    }

    /// Unregisters a session when the connection closes.
    pub async fn unregister_session(&self, session_id: &str) {
        self.sessions.lock().await.remove(session_id);
    }

    /// Terminates active agent sessions matching `target_agent` (or all agent sessions if `kill_all`).
    ///
    /// Returns the list of terminated session IDs.
    pub async fn kill_sessions(&self, target_agent: Option<&str>, kill_all: bool) -> Vec<String> {
        let mut sessions = self.sessions.lock().await;
        let mut killed = Vec::new();

        sessions.retain(|sid, sess| {
            let should_kill = if kill_all {
                sess.is_agent
            } else if let Some(agent) = target_agent {
                sess.actor_id == agent
            } else {
                false
            };

            if should_kill {
                let _ = sess.kill_tx.send(true);
                killed.push(sid.clone());
                false
            } else {
                true
            }
        });

        killed
    }

    /// Returns the number of currently active tracked sessions.
    pub async fn active_session_count(&self) -> usize {
        self.sessions.lock().await.len()
    }
}

/// Builds a PostgreSQL `pg_terminate_backend` query to terminate agent backends (`dais kill`).
#[must_use]
pub fn build_kill_backends_sql(target_agent: Option<&str>, kill_all: bool) -> String {
    if kill_all {
        "SELECT pid, pg_terminate_backend(pid) FROM pg_stat_activity \
         WHERE pid <> pg_backend_pid() AND application_name <> '' \
         AND (application_name ILIKE '%claude%' OR application_name ILIKE '%cursor%' \
         OR application_name ILIKE '%codex%' OR application_name ILIKE '%aider%' \
         OR application_name ILIKE '%agent%' OR application_name ILIKE '%dais%');"
            .to_string()
    } else if let Some(agent) = target_agent {
        let escaped = agent.replace('\'', "''");
        format!(
            "SELECT pid, pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE pid <> pg_backend_pid() AND application_name = '{escaped}';"
        )
    } else {
        "SELECT 0 WHERE false;".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn kill_switch_terminates_matching_agent_sessions_and_all_agents() {
        let ctrl = ControlState::default();
        let mut rx_cursor = ctrl
            .register_session("S1".into(), "cursor-42".into(), true)
            .await;
        let mut rx_claude = ctrl
            .register_session("S2".into(), "claude-code".into(), true)
            .await;
        let rx_human = ctrl
            .register_session("S3".into(), "alice".into(), false)
            .await;

        assert_eq!(ctrl.active_session_count().await, 3);

        let killed_one = ctrl.kill_sessions(Some("cursor-42"), false).await;
        assert_eq!(killed_one, vec!["S1".to_string()]);
        assert!(*rx_cursor.borrow_and_update());
        assert!(!*rx_claude.borrow());
        assert!(!*rx_human.borrow());

        let killed_rest = ctrl.kill_sessions(None, true).await;
        assert_eq!(killed_rest, vec!["S2".to_string()]);
        assert!(*rx_claude.borrow_and_update());
        assert!(!*rx_human.borrow());
        assert_eq!(ctrl.active_session_count().await, 1);
    }

    #[test]
    fn lockdown_toggles_memory_and_marker_file() {
        let marker =
            std::env::temp_dir().join(format!("dais-lockdown-test-{}", std::process::id()));
        let _ = fs::remove_file(&marker);

        let ctrl = ControlState::new(Some(marker.clone()));
        assert!(!ctrl.is_locked_down());

        ctrl.set_lockdown(true).unwrap();
        assert!(ctrl.is_locked_down());
        assert!(marker.exists());

        ctrl.set_lockdown(false).unwrap();
        assert!(!ctrl.is_locked_down());
        assert!(!marker.exists());
    }
}
