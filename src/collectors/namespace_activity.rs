//! Namespace activity collector tracking Linux namespace identifiers across processes.

use crate::collectors::event_normalizer::normalize_with_provenance;
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;
use crate::linux::procfs::{list_pids, read_proc_namespaces};
use serde_json::json;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Default)]
pub struct NamespaceActivityCollector {
    seen_namespaces: HashMap<String, HashSet<String>>,
    initialized: bool,
}

impl NamespaceActivityCollector {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Collector for NamespaceActivityCollector {
    fn id(&self) -> &str {
        "namespace_activity"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec!["CAP_SYS_PTRACE".into()],
            requires_user_session: false,
            fallback_source: Some("proc_ns".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        let caps = HostCapabilities::detect();
        if !caps.is_linux {
            AvailabilityStatus::Unsupported
        } else if std::path::Path::new("/proc").exists() {
            AvailabilityStatus::Available
        } else {
            AvailabilityStatus::Unavailable
        }
    }

    fn health(&self) -> CollectorHealth {
        let total: usize = self.seen_namespaces.values().map(|s| s.len()).sum();
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: "/proc/<pid>/ns/* namespace tracker".to_string(),
            last_cursor: Some(format!("namespaces={total}")),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail != AvailabilityStatus::Available {
            return Err(CollectorError::Unsupported(
                "namespace_activity requires Linux /proc".into(),
            ));
        }

        let pids = list_pids().map_err(|e| CollectorError::Runtime(format!("list /proc: {e}")))?;
        let mut events = Vec::new();
        for pid in pids {
            for (ns_type, ns_id) in read_proc_namespaces(pid) {
                let entry = self.seen_namespaces.entry(ns_type.clone()).or_default();
                if entry.insert(ns_id.clone()) && self.initialized {
                    events.push(normalize_with_provenance(
                        "security",
                        "namespace_created",
                        self.id(),
                        "proc_ns",
                        None,
                        avail,
                        json!({
                            "pid": pid,
                            "namespace_type": ns_type,
                            "namespace_id": ns_id,
                        }),
                    ));
                }
            }
        }
        self.initialized = true;
        Ok(events)
    }
}
