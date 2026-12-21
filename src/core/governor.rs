//! Resource governor enforcing configurable CPU, memory, disk I/O, and concurrency budgets.

use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub max_memory_mb: u64,
    pub max_cpu_percent: f32,
    pub max_collector_concurrency: usize,
    pub max_disk_io_mb_per_sec: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_mb: 256,
            max_cpu_percent: 5.0,
            max_collector_concurrency: 8,
            max_disk_io_mb_per_sec: 20,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ResourceUsage {
    pub memory_mb: u64,
    pub cpu_percent: f32,
    pub disk_io_mb_per_sec: u64,
    pub active_collectors: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PressureLevel {
    Normal,
    Elevated,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GovernorDecision {
    Allow,
    Throttle { reason: String },
    Deny { reason: String },
}

/// Async-safe resource governor used to gate collector concurrency and enforce resource budgets.
#[derive(Clone)]
pub struct ResourceGovernor {
    limits: ResourceLimits,
    concurrency_semaphore: Arc<Semaphore>,
}

impl ResourceGovernor {
    pub fn new(limits: ResourceLimits) -> Self {
        let permits = limits.max_collector_concurrency.max(1);
        Self {
            limits,
            concurrency_semaphore: Arc::new(Semaphore::new(permits)),
        }
    }

    pub fn limits(&self) -> &ResourceLimits {
        &self.limits
    }

    /// Acquire a collector execution slot without blocking the Tokio runtime.
    pub async fn acquire_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.concurrency_semaphore
            .clone()
            .acquire_owned()
            .await
            .ok()
    }

    /// Try to acquire a collector slot immediately; returns None if concurrency budget is full.
    pub fn try_acquire_slot(&self) -> Option<OwnedSemaphorePermit> {
        self.concurrency_semaphore.clone().try_acquire_owned().ok()
    }

    /// Evaluate whether a new collection task should run, be throttled, or be denied.
    pub fn evaluate(&self, usage: &ResourceUsage) -> GovernorDecision {
        if usage.memory_mb > self.limits.max_memory_mb {
            return GovernorDecision::Deny {
                reason: format!(
                    "memory usage {} MB exceeds limit {} MB",
                    usage.memory_mb, self.limits.max_memory_mb
                ),
            };
        }
        if usage.active_collectors >= self.limits.max_collector_concurrency {
            return GovernorDecision::Throttle {
                reason: format!(
                    "active collectors {} reached concurrency limit {}",
                    usage.active_collectors, self.limits.max_collector_concurrency
                ),
            };
        }
        if usage.cpu_percent > self.limits.max_cpu_percent {
            return GovernorDecision::Throttle {
                reason: format!(
                    "CPU usage {:.1}% exceeds limit {:.1}%",
                    usage.cpu_percent, self.limits.max_cpu_percent
                ),
            };
        }
        if usage.disk_io_mb_per_sec > self.limits.max_disk_io_mb_per_sec {
            return GovernorDecision::Throttle {
                reason: format!(
                    "disk I/O {} MB/s exceeds limit {} MB/s",
                    usage.disk_io_mb_per_sec, self.limits.max_disk_io_mb_per_sec
                ),
            };
        }
        GovernorDecision::Allow
    }

    /// Compute overall resource pressure level from current usage.
    pub fn pressure_level(&self, usage: &ResourceUsage) -> PressureLevel {
        if usage.memory_mb > self.limits.max_memory_mb
            || usage.disk_io_mb_per_sec > self.limits.max_disk_io_mb_per_sec * 2
        {
            return PressureLevel::Critical;
        }
        if usage.cpu_percent > self.limits.max_cpu_percent
            || usage.memory_mb >= (self.limits.max_memory_mb * 8) / 10
            || usage.disk_io_mb_per_sec > self.limits.max_disk_io_mb_per_sec
        {
            return PressureLevel::Elevated;
        }
        PressureLevel::Normal
    }
}
