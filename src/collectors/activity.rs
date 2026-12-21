//! User session and activity monitoring separated for headless server compatibility.
//! Desktop clipboard/activity metadata requires the optional `insiedr-broker`.

use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;

#[derive(Debug, Default)]
pub struct ActivityCollector;

impl ActivityCollector {
    pub fn new() -> Self {
        Self
    }

    fn has_desktop_session() -> bool {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
}

impl Collector for ActivityCollector {
    fn id(&self) -> &str {
        "activity"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec![],
            requires_user_session: true,
            fallback_source: None,
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        let caps = HostCapabilities::detect();
        if !caps.is_linux {
            AvailabilityStatus::Unsupported
        } else if Self::has_desktop_session() {
            AvailabilityStatus::Degraded
        } else {
            AvailabilityStatus::Unavailable
        }
    }

    fn health(&self) -> CollectorHealth {
        let status = self.availability();
        let detail = match status {
            AvailabilityStatus::Degraded => "desktop session detected; awaiting insiedr-broker IPC".to_string(),
            AvailabilityStatus::Unavailable => "headless session (no DISPLAY/WAYLAND_DISPLAY); broker not required".to_string(),
            _ => "non-Linux host".to_string(),
        };
        CollectorHealth {
            id: self.id().to_string(),
            status,
            detail,
            last_cursor: None,
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        if !HostCapabilities::detect().is_linux {
            return Err(CollectorError::Unsupported(
                "activity collector requires Linux".into(),
            ));
        }
        if !Self::has_desktop_session() {
            return Err(CollectorError::Unavailable(
                "headless server: no active desktop session for insiedr-broker".into(),
            ));
        }
        Ok(Vec::new())
    }
}
