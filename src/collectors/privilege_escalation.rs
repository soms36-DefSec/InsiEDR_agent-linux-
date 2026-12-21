//! Privilege escalation and capability anomaly collector via procfs inspection.

use crate::collectors::event_normalizer::normalize_with_provenance;
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;
use crate::linux::procfs::{list_pids, read_proc_snapshot};
use serde_json::json;
use std::collections::HashSet;

#[derive(Debug, Default)]
pub struct PrivilegeEscalationCollector {
    reported_pids: HashSet<u32>,
}

impl PrivilegeEscalationCollector {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Collector for PrivilegeEscalationCollector {
    fn id(&self) -> &str {
        "privilege_escalation"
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
            detail: "procfs uid/euid and capability transition monitor".to_string(),
            last_cursor: Some(format!("flagged={}", self.reported_pids.len())),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail != AvailabilityStatus::Available {
            return Err(CollectorError::Unsupported(
                "privilege_escalation requires Linux /proc".into(),
            ));
        }
        let pids = list_pids().map_err(|e| CollectorError::Runtime(format!("list /proc: {e}")))?;
        let mut events = Vec::new();
        let mut active = HashSet::new();

        for pid in pids {
            active.insert(pid);
            if let Some(snap) = read_proc_snapshot(pid) {
                let euid_escalation = snap.euid == 0 && snap.uid != 0;
                let has_nonzero_cap = snap
                    .cap_eff
                    .as_deref()
                    .map(|c| c != "0000000000000000" && snap.uid != 0)
                    .unwrap_or(false);

                if (euid_escalation || has_nonzero_cap) && self.reported_pids.insert(pid) {
                    events.push(normalize_with_provenance(
                        "security",
                        if euid_escalation {
                            "euid_root_elevation"
                        } else {
                            "non_root_capabilities"
                        },
                        self.id(),
                        "procfs",
                        None,
                        avail,
                        json!({
                            "pid": snap.pid,
                            "ppid": snap.ppid,
                            "comm": snap.comm,
                            "exe": snap.exe,
                            "cmdline": snap.cmdline,
                            "uid": snap.uid,
                            "euid": snap.euid,
                            "gid": snap.gid,
                            "egid": snap.egid,
                            "cap_eff": snap.cap_eff,
                            "cap_prm": snap.cap_prm,
                        }),
                    ));
                }
            }
        }
        self.reported_pids.retain(|pid| active.contains(pid));
        Ok(events)
    }
}
