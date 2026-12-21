//! Main Linux service lifecycle entrypoint (invoked by systemd or foreground).
//! Coordinates configuration management, collector supervision, session tracking,
//! resource governance, health monitoring, and graceful shutdown.

use crate::core::config::ConfigManager;
use crate::core::event_pipeline::EventPipeline;
use crate::core::governor::{PressureLevel, ResourceGovernor, ResourceLimits};
use crate::core::health::{evaluate_health, DetailedHealthReport};
use crate::core::session::SessionManager;
use crate::core::shutdown::ShutdownSignal;
use crate::core::supervisor::Supervisor;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tracing::info;

/// Explicit service lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Starting,
    Running,
    Degraded,
    Reloading,
    Stopping,
    Stopped,
    Failed(String),
}

/// Coordinates all Phase 2 runtime subsystems with clean startup and shutdown semantics.
pub struct ServiceRuntime {
    state: Arc<RwLock<ServiceState>>,
    pub config: ConfigManager,
    pub supervisor: Supervisor,
    pub sessions: SessionManager,
    pub governor: ResourceGovernor,
    pub pipeline: EventPipeline,
    pub shutdown: ShutdownSignal,
}

impl ServiceRuntime {
    pub fn new(
        config: crate::core::config::AgentConfig,
        config_path: Option<PathBuf>,
        limits: ResourceLimits,
    ) -> Result<Self, crate::core::config::ConfigError> {
        let desktop_broker_enabled = config.security.desktop_broker_enabled;
        let config_manager = ConfigManager::new(config, config_path)?;
        Ok(Self {
            state: Arc::new(RwLock::new(ServiceState::Starting)),
            config: config_manager,
            supervisor: Supervisor::new(),
            sessions: SessionManager::new(desktop_broker_enabled),
            governor: ResourceGovernor::new(limits),
            pipeline: EventPipeline::default(),
            shutdown: ShutdownSignal::new(),
        })
    }

    pub fn state(&self) -> ServiceState {
        self.state
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| ServiceState::Failed("state lock poisoned".into()))
    }

    fn set_state(&self, new_state: ServiceState) {
        if let Ok(mut guard) = self.state.write() {
            info!(from = ?*guard, to = ?new_state, "service state transition");
            *guard = new_state;
        }
    }

    pub fn health_report(&self) -> DetailedHealthReport {
        let (active, degraded, failed) = self.supervisor.counts();
        evaluate_health(
            self.supervisor.statuses(),
            active,
            degraded,
            failed,
            0,
            self.sessions.mode(),
            PressureLevel::Normal,
        )
    }

    /// Run the service loop until the shutdown signal is triggered.
    pub async fn run(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        let cfg = self.config.current();
        info!(
            agent_id = %cfg.agent_id,
            server_url = %cfg.server_url,
            window_secs = cfg.schedule.window_interval_secs,
            audit_only = cfg.security.audit_only_mode,
            session_mode = ?self.sessions.mode(),
            "starting InsiEDR Linux service runtime"
        );

        self.set_state(ServiceState::Running);
        let interval = Duration::from_secs(cfg.schedule.collection_interval_secs.max(1));
        self.supervisor
            .run_until_shutdown(interval, self.shutdown.clone())
            .await;

        self.set_state(ServiceState::Stopping);
        self.supervisor.stop_all();
        self.set_state(ServiceState::Stopped);
        info!("InsiEDR Linux service runtime stopped cleanly");
        Ok(())
    }
}

pub async fn run_service(
    config: crate::core::config::AgentConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut runtime = ServiceRuntime::new(config, None, ResourceLimits::default())?;
    runtime.shutdown.spawn_os_signal_listener();
    runtime.run().await
}
