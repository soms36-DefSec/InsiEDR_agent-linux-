//! Runtime Linux capability detection (eBPF, BTF, Audit, fanotify, journald, systemd).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub is_linux: bool,
    pub ebpf_supported: bool,
    pub btf_available: bool,
    pub audit_available: bool,
    pub journald_available: bool,
    pub fanotify_available: bool,
    pub inotify_available: bool,
    pub systemd_available: bool,
}

impl HostCapabilities {
    pub fn detect() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                is_linux: true,
                ebpf_supported: std::path::Path::new("/sys/fs/bpf").exists(),
                btf_available: std::path::Path::new("/sys/kernel/btf/vmlinux").exists(),
                audit_available: std::path::Path::new("/run/audit").exists(),
                journald_available: std::path::Path::new("/run/systemd/journal/socket").exists(),
                fanotify_available: true,
                inotify_available: true,
                systemd_available: std::path::Path::new("/run/systemd/system").exists(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {
                is_linux: false,
                ebpf_supported: false,
                btf_available: false,
                audit_available: false,
                journald_available: false,
                fanotify_available: false,
                inotify_available: false,
                systemd_available: false,
            }
        }
    }
}
