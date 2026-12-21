//! Kernel module loading/unloading monitor via `/proc/modules`.

use crate::collectors::event_normalizer::normalize_with_provenance;
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;
use serde_json::json;
use std::collections::HashSet;
use std::fs;

#[derive(Debug, Default)]
pub struct KernelModuleCollector {
    known_modules: HashSet<String>,
    initialized: bool,
}

impl KernelModuleCollector {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Collector for KernelModuleCollector {
    fn id(&self) -> &str {
        "kernel_module"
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
            requires_user_session: false,
            fallback_source: Some("proc_modules".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        let caps = HostCapabilities::detect();
        if !caps.is_linux {
            AvailabilityStatus::Unsupported
        } else if std::path::Path::new("/proc/modules").exists() {
            AvailabilityStatus::Available
        } else {
            AvailabilityStatus::Unavailable
        }
    }

    fn health(&self) -> CollectorHealth {
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: "/proc/modules diff tracker".to_string(),
            last_cursor: Some(format!("modules={}", self.known_modules.len())),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail != AvailabilityStatus::Available {
            return Err(CollectorError::Unsupported(
                "kernel_module requires Linux /proc/modules".into(),
            ));
        }

        let content = fs::read_to_string("/proc/modules")
            .map_err(|e| CollectorError::Runtime(format!("read /proc/modules: {e}")))?;
        let mut current = HashSet::new();
        let mut events = Vec::new();

        for line in content.lines() {
            let mut parts = line.split_whitespace();
            if let Some(name) = parts.next() {
                let size = parts.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                let refcount = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
                current.insert(name.to_string());
                if self.initialized && !self.known_modules.contains(name) {
                    events.push(normalize_with_provenance(
                        "security",
                        "kernel_module_load",
                        self.id(),
                        "proc_modules",
                        None,
                        avail,
                        json!({
                            "module_name": name,
                            "size_bytes": size,
                            "refcount": refcount,
                        }),
                    ));
                }
            }
        }

        if self.initialized {
            for old in &self.known_modules {
                if !current.contains(old) {
                    events.push(normalize_with_provenance(
                        "security",
                        "kernel_module_unload",
                        self.id(),
                        "proc_modules",
                        None,
                        avail,
                        json!({ "module_name": old }),
                    ));
                }
            }
        }

        self.known_modules = current;
        self.initialized = true;
        Ok(events)
    }
}
