//! Lifecycle manager for attached eBPF CO-RE programs and graceful fallback transitions.

use crate::ebpf::capabilities::is_ebpf_supported;
use crate::ebpf::events::EbpfEventRecord;
use crate::ebpf::loader::EbpfLoader;
use crate::ebpf::ring_buffer::{BoundedRingBuffer, RingBufferStats};
use crate::linux::capabilities::HostCapabilities;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfProgramKind {
    ProcessExec,
    ProcessLifecycle,
    NetworkActivity,
    FileActivity,
    PrivilegeActivity,
    NamespaceActivity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfAttachState {
    pub program: EbpfProgramKind,
    pub attached: bool,
    pub fallback_source: String,
    pub reason: String,
}

#[derive(Debug)]
pub struct EbpfManager {
    pub ring_buffer: BoundedRingBuffer,
    states: Vec<EbpfAttachState>,
}

impl Default for EbpfManager {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl EbpfManager {
    pub fn new(ring_capacity: usize) -> Self {
        Self {
            ring_buffer: BoundedRingBuffer::new(ring_capacity),
            states: Vec::new(),
        }
    }

    /// Detect kernel/BTF capabilities and attach CO-RE programs if supported,
    /// otherwise record explicit fallback sources.
    pub fn init_with_fallback(&mut self) -> &[EbpfAttachState] {
        let caps = HostCapabilities::detect();
        let loader = EbpfLoader::new();
        let ebpf_ok = is_ebpf_supported() && caps.btf_available;
        let programs = [
            (EbpfProgramKind::ProcessExec, "process_exec.bpf.o", "procfs"),
            (EbpfProgramKind::ProcessLifecycle, "process_exit.bpf.o", "procfs"),
            (EbpfProgramKind::NetworkActivity, "network_activity.bpf.o", "proc_net"),
            (EbpfProgramKind::FileActivity, "file_activity.bpf.o", "inotify+fanotify"),
            (EbpfProgramKind::PrivilegeActivity, "privilege_activity.bpf.o", "linux_audit+procfs"),
            (EbpfProgramKind::NamespaceActivity, "namespace_activity.bpf.o", "procfs_ns"),
        ];

        self.states.clear();
        for (prog, object_name, fallback) in programs {
            let preflight = loader.preflight(object_name);
            let reason = if !ebpf_ok && caps.is_linux && caps.btf_available {
                "CAP_BPF/CAP_PERFMON or bpffs unavailable; using fallback".to_string()
            } else {
                preflight.detail
            };

            self.states.push(EbpfAttachState {
                program: prog,
                attached: false,
                fallback_source: fallback.to_string(),
                reason,
            });
        }
        &self.states
    }

    pub fn drain_events(&mut self, max_items: usize) -> Vec<EbpfEventRecord> {
        self.ring_buffer.drain(max_items)
    }

    pub fn detach_all(&mut self) {
        for state in &mut self.states {
            state.attached = false;
        }
    }

    pub fn stats(&self) -> RingBufferStats {
        self.ring_buffer.stats.clone()
    }

    pub fn states(&self) -> &[EbpfAttachState] {
        &self.states
    }
}
