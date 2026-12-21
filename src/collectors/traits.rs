//! Common collector trait, capability descriptors, and explicit availability states.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Explicit availability status reported by every collector.
/// Never fabricate zero-valued telemetry when a subsystem is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AvailabilityStatus {
    Available,
    Degraded,
    Unsupported,
    PermissionDenied,
    Unavailable,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorCapability {
    pub id: String,
    pub version: String,
    pub requires_ebpf: bool,
    pub requires_root_or_caps: Vec<String>,
    pub requires_user_session: bool,
    pub fallback_source: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectorHealth {
    pub id: String,
    pub status: AvailabilityStatus,
    pub detail: String,
    pub last_cursor: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedEvent {
    pub event_type: String,
    pub event_action: String,
    pub source: String,
    pub timestamp_ns: i64,
    pub os_type: String,
    pub kernel_version: String,
    pub distribution: String,
    pub collector_capability: AvailabilityStatus,
    pub payload_json: serde_json::Value,
}

#[derive(Debug, Error)]
pub enum CollectorError {
    #[error("collector unsupported on this platform or kernel: {0}")]
    Unsupported(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("subsystem unavailable: {0}")]
    Unavailable(String),
    #[error("collection error: {0}")]
    Runtime(String),
}

pub trait Collector: Send + Sync {
    fn id(&self) -> &str;
    fn version(&self) -> &str;
    fn capability(&self) -> CollectorCapability;
    fn availability(&self) -> AvailabilityStatus;
    fn health(&self) -> CollectorHealth {
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: "scaffold".to_string(),
            last_cursor: None,
        }
    }
    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError>;
}
