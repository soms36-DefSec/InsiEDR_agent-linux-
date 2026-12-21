//! Inspects /proc/PID/maps for suspicious RWX or anonymous executable regions.

use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, NormalizedEvent,
};

#[derive(Debug, Default)]
pub struct MemoryScannerCollector;

impl MemoryScannerCollector {
    pub fn new() -> Self {
        Self
    }
}

impl Collector for MemoryScannerCollector {
    fn id(&self) -> &str {
        "memory_scanner"
    }

    fn version(&self) -> &str {
        "0.1.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: Vec::new(),
            requires_user_session: false,
            fallback_source: Some("procfs".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        #[cfg(target_os = "linux")]
        {
            AvailabilityStatus::Unavailable
        }
        #[cfg(not(target_os = "linux"))]
        {
            AvailabilityStatus::Unsupported
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        Err(CollectorError::Unsupported(
            "collector not yet implemented in Phase 1 scaffold".into(),
        ))
    }
}
