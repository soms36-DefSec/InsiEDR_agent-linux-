//! Agent health snapshot and subsystem status reporting.

use crate::core::governor::PressureLevel;
use crate::core::session::SessionDiscoveryMode;
use crate::core::supervisor::CollectorStatus;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthSnapshot {
    pub healthy: bool,
    pub active_collectors: usize,
    pub degraded_collectors: usize,
    pub spool_queue_depth: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetailedHealthReport {
    pub snapshot: HealthSnapshot,
    pub failed_collectors: usize,
    pub session_mode: SessionDiscoveryMode,
    pub pressure: PressureLevel,
    pub collectors: Vec<CollectorStatus>,
}

/// Evaluates overall agent health from supervisor, session, governor, and spool state.
pub fn evaluate_health(
    collectors: Vec<CollectorStatus>,
    active_collectors: usize,
    degraded_collectors: usize,
    failed_collectors: usize,
    spool_queue_depth: u64,
    session_mode: SessionDiscoveryMode,
    pressure: PressureLevel,
) -> DetailedHealthReport {
    let healthy = failed_collectors == 0 && pressure != PressureLevel::Critical;
    DetailedHealthReport {
        snapshot: HealthSnapshot {
            healthy,
            active_collectors,
            degraded_collectors,
            spool_queue_depth,
        },
        failed_collectors,
        session_mode,
        pressure,
        collectors,
    }
}
