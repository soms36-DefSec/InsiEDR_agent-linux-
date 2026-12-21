//! Supervisor responsible for managing collector tasks, duplicate prevention,
//! failure isolation, and bounded recovery backoff.

use crate::collectors::traits::{AvailabilityStatus, Collector, CollectorHealth, NormalizedEvent};
use crate::core::shutdown::ShutdownSignal;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tracing::{debug, error, info, warn};

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("collector '{0}' is already registered in supervisor")]
    DuplicateCollector(String),
    #[error("collector '{0}' not found in supervisor")]
    NotFound(String),
    #[error("collector task panicked or failed to join: {0}")]
    TaskJoin(String),
}

/// Explicit runtime lifecycle state for a managed collector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorRuntimeState {
    Registered,
    Running,
    Degraded,
    Failed,
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorStatus {
    pub id: String,
    pub state: CollectorRuntimeState,
    pub availability: AvailabilityStatus,
    pub consecutive_failures: u32,
    pub total_events: u64,
    pub last_error: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    pub max_consecutive_failures: u32,
    pub backoff_base_ms: u64,
    pub backoff_max_ms: u64,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            max_consecutive_failures: 5,
            backoff_base_ms: 500,
            backoff_max_ms: 30_000,
        }
    }
}

struct ManagedCollector {
    collector: Arc<Mutex<Box<dyn Collector>>>,
    state: CollectorRuntimeState,
    consecutive_failures: u32,
    total_events: u64,
    last_error: Option<String>,
    next_retry_at: Option<Instant>,
}

/// Result of executing a single supervised collection cycle.
#[derive(Debug, Default)]
pub struct CycleReport {
    pub events: Vec<NormalizedEvent>,
    pub collectors_run: usize,
    pub collectors_failed: usize,
    pub collectors_skipped: usize,
}

pub struct Supervisor {
    config: SupervisorConfig,
    collectors: HashMap<String, ManagedCollector>,
}

impl Default for Supervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl Supervisor {
    pub fn new() -> Self {
        Self::with_config(SupervisorConfig::default())
    }

    pub fn with_config(config: SupervisorConfig) -> Self {
        Self {
            config,
            collectors: HashMap::new(),
        }
    }

    /// Register a collector with duplicate prevention.
    pub fn register(&mut self, collector: Box<dyn Collector>) -> Result<(), SupervisorError> {
        let id = collector.id().to_string();
        if self.collectors.contains_key(&id) {
            return Err(SupervisorError::DuplicateCollector(id));
        }
        info!(collector_id = %id, "registered collector with supervisor");
        self.collectors.insert(
            id,
            ManagedCollector {
                collector: Arc::new(Mutex::new(collector)),
                state: CollectorRuntimeState::Registered,
                consecutive_failures: 0,
                total_events: 0,
                last_error: None,
                next_retry_at: None,
            },
        );
        Ok(())
    }

    pub fn unregister(&mut self, id: &str) -> Result<(), SupervisorError> {
        self.collectors
            .remove(id)
            .map(|_| ())
            .ok_or_else(|| SupervisorError::NotFound(id.to_string()))
    }

    pub fn contains(&self, id: &str) -> bool {
        self.collectors.contains_key(id)
    }

    pub fn len(&self) -> usize {
        self.collectors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.collectors.is_empty()
    }

    /// Explicitly reset a degraded or failed collector so it can be retried immediately.
    pub fn reset_collector(&mut self, id: &str) -> Result<(), SupervisorError> {
        let entry = self
            .collectors
            .get_mut(id)
            .ok_or_else(|| SupervisorError::NotFound(id.to_string()))?;
        entry.state = CollectorRuntimeState::Registered;
        entry.consecutive_failures = 0;
        entry.last_error = None;
        entry.next_retry_at = None;
        info!(collector_id = %id, "reset collector state for recovery");
        Ok(())
    }

    /// Stop all collectors cleanly during shutdown.
    pub fn stop_all(&mut self) {
        for (id, entry) in &mut self.collectors {
            entry.state = CollectorRuntimeState::Stopped;
            debug!(collector_id = %id, "collector stopped");
        }
    }

    /// Run a single non-blocking collection cycle across all eligible collectors.
    /// Synchronous `Collector::collect()` calls are executed on Tokio's blocking pool
    /// so the async runtime is never blocked. One collector failure never aborts others.
    pub async fn run_cycle(&mut self) -> CycleReport {
        let mut report = CycleReport::default();
        let now = Instant::now();
        let ids: Vec<String> = self.collectors.keys().cloned().collect();

        for id in ids {
            let (collector_arc, skip) = {
                let entry = match self.collectors.get_mut(&id) {
                    Some(e) => e,
                    None => continue,
                };
                if entry.state == CollectorRuntimeState::Stopped {
                    (entry.collector.clone(), true)
                } else if let Some(retry_at) = entry.next_retry_at {
                    if now < retry_at {
                        (entry.collector.clone(), true)
                    } else {
                        entry.state = CollectorRuntimeState::Running;
                        (entry.collector.clone(), false)
                    }
                } else {
                    entry.state = CollectorRuntimeState::Running;
                    (entry.collector.clone(), false)
                }
            };

            if skip {
                report.collectors_skipped += 1;
                continue;
            }

            report.collectors_run += 1;
            let collect_result = tokio::task::spawn_blocking(move || {
                let mut guard = collector_arc
                    .lock()
                    .map_err(|_| "collector mutex poisoned".to_string())?;
                guard.collect().map_err(|e| e.to_string())
            })
            .await;

            let entry = match self.collectors.get_mut(&id) {
                Some(e) => e,
                None => continue,
            };

            match collect_result {
                Ok(Ok(events)) => {
                    entry.total_events += events.len() as u64;
                    entry.consecutive_failures = 0;
                    entry.last_error = None;
                    entry.next_retry_at = None;
                    entry.state = CollectorRuntimeState::Running;
                    report.events.extend(events);
                }
                Ok(Err(err_msg)) => {
                    report.collectors_failed += 1;
                    self.record_failure(&id, err_msg);
                }
                Err(join_err) => {
                    report.collectors_failed += 1;
                    self.record_failure(&id, format!("task join error: {join_err}"));
                }
            }
        }

        report
    }

    fn record_failure(&mut self, id: &str, err_msg: String) {
        let Some(entry) = self.collectors.get_mut(id) else {
            return;
        };
        entry.consecutive_failures += 1;
        entry.last_error = Some(err_msg.clone());
        let backoff_ms = self
            .config
            .backoff_base_ms
            .saturating_mul(2u64.saturating_pow(entry.consecutive_failures.saturating_sub(1)))
            .min(self.config.backoff_max_ms);
        entry.next_retry_at = Some(Instant::now() + Duration::from_millis(backoff_ms));

        if entry.consecutive_failures >= self.config.max_consecutive_failures {
            entry.state = CollectorRuntimeState::Failed;
            error!(
                collector_id = %id,
                failures = entry.consecutive_failures,
                backoff_ms,
                error = %err_msg,
                "collector reached failure threshold; isolating with backoff"
            );
        } else {
            entry.state = CollectorRuntimeState::Degraded;
            warn!(
                collector_id = %id,
                failures = entry.consecutive_failures,
                backoff_ms,
                error = %err_msg,
                "collector failed; isolated and scheduled for retry"
            );
        }
    }

    /// Run supervised collection cycles on an interval until shutdown is triggered.
    pub async fn run_until_shutdown(&mut self, interval: Duration, shutdown: ShutdownSignal) {
        let mut ticker = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = shutdown.wait() => {
                    self.stop_all();
                    info!("supervisor stopped gracefully");
                    break;
                }
                _ = ticker.tick() => {
                    let report = self.run_cycle().await;
                    debug!(
                        run = report.collectors_run,
                        failed = report.collectors_failed,
                        skipped = report.collectors_skipped,
                        events = report.events.len(),
                        "completed supervisor collection cycle"
                    );
                }
            }
        }
    }

    pub fn statuses(&self) -> Vec<CollectorStatus> {
        let mut out = Vec::with_capacity(self.collectors.len());
        for (id, entry) in &self.collectors {
            let health: CollectorHealth = match entry.collector.lock() {
                Ok(c) => c.health(),
                Err(_) => CollectorHealth {
                    id: id.clone(),
                    status: AvailabilityStatus::Error,
                    detail: "collector mutex poisoned".into(),
                    last_cursor: None,
                },
            };
            out.push(CollectorStatus {
                id: id.clone(),
                state: entry.state,
                availability: health.status,
                consecutive_failures: entry.consecutive_failures,
                total_events: entry.total_events,
                last_error: entry.last_error.clone(),
                detail: health.detail,
            });
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut active = 0usize;
        let mut degraded = 0usize;
        let mut failed = 0usize;
        for entry in self.collectors.values() {
            match entry.state {
                CollectorRuntimeState::Running | CollectorRuntimeState::Registered => active += 1,
                CollectorRuntimeState::Degraded => degraded += 1,
                CollectorRuntimeState::Failed => failed += 1,
                CollectorRuntimeState::Stopped => {}
            }
        }
        (active, degraded, failed)
    }
}
