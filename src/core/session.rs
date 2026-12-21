//! Session discovery and session-state management for system and optional graphical user sessions.
//! Supports headless operation cleanly when no desktop broker is present.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tracing::info;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Active,
    Idle,
    Disconnected,
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionDiscoveryMode {
    Headless,
    DesktopBrokerConnected,
    BrokerUnavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session_id: String,
    pub username: String,
    pub uid: u32,
    pub session_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackedSession {
    pub info: SessionInfo,
    pub state: SessionState,
}

#[derive(Default)]
struct SessionStore {
    mode: SessionDiscoveryMode,
    sessions: HashMap<String, TrackedSession>,
}

impl Default for SessionDiscoveryMode {
    fn default() -> Self {
        Self::Headless
    }
}

/// Thread-safe session registry tracking desktop/system sessions and broker connectivity.
#[derive(Clone, Default)]
pub struct SessionManager {
    inner: Arc<RwLock<SessionStore>>,
}

impl SessionManager {
    pub fn new(desktop_broker_enabled: bool) -> Self {
        let initial_mode = if desktop_broker_enabled {
            SessionDiscoveryMode::BrokerUnavailable
        } else {
            SessionDiscoveryMode::Headless
        };
        Self {
            inner: Arc::new(RwLock::new(SessionStore {
                mode: initial_mode,
                sessions: HashMap::new(),
            })),
        }
    }

    pub fn mode(&self) -> SessionDiscoveryMode {
        self.inner
            .read()
            .map(|g| g.mode)
            .unwrap_or(SessionDiscoveryMode::BrokerUnavailable)
    }

    pub fn mark_broker_connected(&self) {
        if let Ok(mut guard) = self.inner.write() {
            guard.mode = SessionDiscoveryMode::DesktopBrokerConnected;
            info!("desktop session broker connected");
        }
    }

    pub fn mark_broker_disconnected(&self, desktop_broker_enabled: bool) {
        if let Ok(mut guard) = self.inner.write() {
            guard.mode = if desktop_broker_enabled {
                SessionDiscoveryMode::BrokerUnavailable
            } else {
                SessionDiscoveryMode::Headless
            };
            for session in guard.sessions.values_mut() {
                if session.state == SessionState::Active {
                    session.state = SessionState::Disconnected;
                }
            }
            info!(mode = ?guard.mode, "desktop session broker disconnected; headless collection unaffected");
        }
    }

    pub fn upsert_session(&self, info: SessionInfo, state: SessionState) {
        if let Ok(mut guard) = self.inner.write() {
            guard
                .sessions
                .insert(info.session_id.clone(), TrackedSession { info, state });
        }
    }

    pub fn set_session_state(&self, session_id: &str, state: SessionState) -> bool {
        if let Ok(mut guard) = self.inner.write() {
            if let Some(entry) = guard.sessions.get_mut(session_id) {
                entry.state = state;
                return true;
            }
        }
        false
    }

    pub fn active_sessions(&self) -> Vec<TrackedSession> {
        self.inner
            .read()
            .map(|g| {
                g.sessions
                    .values()
                    .filter(|s| s.state == SessionState::Active)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn all_sessions(&self) -> Vec<TrackedSession> {
        self.inner
            .read()
            .map(|g| g.sessions.values().cloned().collect())
            .unwrap_or_default()
    }
}
