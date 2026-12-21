//! Process tree correlation collector building parent-child lineage from procfs.

use crate::collectors::event_normalizer::normalize_with_provenance;
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;
use crate::linux::procfs::{list_pids, read_proc_snapshot, ProcSnapshot};
use serde_json::json;
use std::collections::HashMap;

#[derive(Debug, Default)]
pub struct ProcessTreeCollector {
    last_edge_count: usize,
}

impl ProcessTreeCollector {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Collector for ProcessTreeCollector {
    fn id(&self) -> &str {
        "process_tree"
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
            fallback_source: Some("procfs".into()),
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
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: "procfs parent-child lineage snapshot".to_string(),
            last_cursor: Some(format!("edges={}", self.last_edge_count)),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail != AvailabilityStatus::Available {
            return Err(CollectorError::Unsupported(
                "process_tree requires Linux /proc".into(),
            ));
        }
        let pids = list_pids().map_err(|e| CollectorError::Runtime(format!("list /proc: {e}")))?;
        let mut procs: HashMap<u32, ProcSnapshot> = HashMap::with_capacity(pids.len());
        for pid in pids {
            if let Some(snap) = read_proc_snapshot(pid) {
                procs.insert(pid, snap);
            }
        }
        let edges: Vec<_> = procs
            .values()
            .map(|p| {
                json!({
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "comm": p.comm,
                    "parent_comm": procs.get(&p.ppid).map(|par| par.comm.as_str()),
                    "uid": p.uid,
                })
            })
            .collect();
        self.last_edge_count = edges.len();

        Ok(vec![normalize_with_provenance(
            "process",
            "process_tree_snapshot",
            self.id(),
            "procfs",
            None,
            avail,
            json!({
                "process_count": procs.len(),
                "edges": edges,
            }),
        )])
    }
}
