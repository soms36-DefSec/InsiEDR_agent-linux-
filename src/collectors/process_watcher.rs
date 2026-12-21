//! Process exec/exit monitoring via optional eBPF with procfs snapshot-diff fallback.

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
pub struct ProcessWatcherCollector {
    known_processes: HashMap<u32, ProcSnapshot>,
    last_pid_count: usize,
    initialized: bool,
}

impl ProcessWatcherCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn suspicious_flags(proc_info: &ProcSnapshot) -> Vec<&'static str> {
        let mut flags = Vec::new();
        if let Some(ref exe) = proc_info.exe {
            if exe.ends_with(" (deleted)") {
                flags.push("deleted_executable");
            }
            if exe.starts_with("/tmp/") || exe.starts_with("/var/tmp/") || exe.starts_with("/dev/shm/")
            {
                flags.push("exec_from_temp_dir");
            }
            if exe.starts_with("memfd:") {
                flags.push("memfd_exec");
            }
        }
        if proc_info.euid == 0 && proc_info.uid != 0 {
            flags.push("euid_root_mismatch");
        }
        flags
    }
}

impl Collector for ProcessWatcherCollector {
    fn id(&self) -> &str {
        "process_watcher"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec!["CAP_BPF".into(), "CAP_PERFMON".into(), "CAP_SYS_PTRACE".into()],
            requires_user_session: false,
            fallback_source: Some("procfs".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        let caps = HostCapabilities::detect();
        if !caps.is_linux {
            return AvailabilityStatus::Unsupported;
        }
        if caps.ebpf_supported && caps.btf_available {
            AvailabilityStatus::Available
        } else if std::path::Path::new("/proc").exists() {
            AvailabilityStatus::Degraded
        } else {
            AvailabilityStatus::Unavailable
        }
    }

    fn health(&self) -> CollectorHealth {
        let status = self.availability();
        let detail = match status {
            AvailabilityStatus::Available => "eBPF-capable host; procfs correlation active".to_string(),
            AvailabilityStatus::Degraded => "procfs fallback active (eBPF/BTF unavailable)".to_string(),
            AvailabilityStatus::Unsupported => "non-Linux host".to_string(),
            _ => "procfs unavailable".to_string(),
        };
        CollectorHealth {
            id: self.id().to_string(),
            status,
            detail,
            last_cursor: Some(format!("pids={}", self.last_pid_count)),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail == AvailabilityStatus::Unsupported {
            return Err(CollectorError::Unsupported(
                "process_watcher requires Linux procfs/eBPF".into(),
            ));
        }

        let pids = list_pids().map_err(|e| CollectorError::Runtime(format!("list /proc: {e}")))?;
        self.last_pid_count = pids.len();
        let mut current: HashMap<u32, ProcSnapshot> = HashMap::with_capacity(pids.len());
        let mut events = Vec::new();
        let mechanism = if avail == AvailabilityStatus::Available {
            "procfs+ebpf_ready"
        } else {
            "procfs"
        };

        for pid in pids {
            if let Some(snap) = read_proc_snapshot(pid) {
                if !self.known_processes.contains_key(&pid) {
                    let parent_comm = self
                        .known_processes
                        .get(&snap.ppid)
                        .map(|p| p.comm.clone())
                        .or_else(|| current.get(&snap.ppid).map(|p| p.comm.clone()));
                    let flags = Self::suspicious_flags(&snap);
                    if self.initialized || !flags.is_empty() {
                        events.push(normalize_with_provenance(
                            "process",
                            "process_create",
                            self.id(),
                            mechanism,
                            None,
                            avail,
                            json!({
                                "pid": snap.pid,
                                "ppid": snap.ppid,
                                "parent_comm": parent_comm,
                                "comm": snap.comm,
                                "exe": snap.exe,
                                "cmdline": snap.cmdline,
                                "uid": snap.uid,
                                "euid": snap.euid,
                                "gid": snap.gid,
                                "egid": snap.egid,
                                "cap_eff": snap.cap_eff,
                                "cap_prm": snap.cap_prm,
                                "cap_inh": snap.cap_inh,
                                "cap_bnd": snap.cap_bnd,
                                "cap_amb": snap.cap_amb,
                                "cwd": snap.cwd,
                                "session_id": snap.session_id,
                                "suspicious_flags": flags,
                            }),
                        ));
                    }
                }
                current.insert(pid, snap);
            }
        }

        if self.initialized {
            for (old_pid, old_snap) in &self.known_processes {
                if !current.contains_key(old_pid) {
                    events.push(normalize_with_provenance(
                        "process",
                        "process_exit",
                        self.id(),
                        mechanism,
                        None,
                        avail,
                        json!({
                            "pid": old_snap.pid,
                            "ppid": old_snap.ppid,
                            "comm": old_snap.comm,
                            "exe": old_snap.exe,
                            "uid": old_snap.uid,
                            "gid": old_snap.gid,
                            "session_id": old_snap.session_id,
                        }),
                    ));
                }
            }
        }

        self.known_processes = current;
        self.initialized = true;
        Ok(events)
    }
}
