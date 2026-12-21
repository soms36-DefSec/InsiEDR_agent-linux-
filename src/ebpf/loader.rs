//! CO-RE eBPF object loader with explicit kernel, BTF, and bpffs checks.
//!
//! Honest status: `aya`/`libbpf-rs` are not yet linked in `Cargo.toml`, so this
//! loader validates runtime prerequisites and discovers compiled `.bpf.o`
//! objects without fabricating attached kernel programs.

use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct EbpfPreflight {
    pub is_linux: bool,
    pub btf_available: bool,
    pub bpffs_mounted: bool,
    pub object_path: Option<PathBuf>,
    pub detail: String,
}

#[derive(Debug, Default)]
pub struct EbpfLoader {
    search_dirs: Vec<PathBuf>,
}

impl EbpfLoader {
    pub fn new() -> Self {
        Self {
            search_dirs: vec![
                PathBuf::from("/usr/lib/insiedr/ebpf"),
                PathBuf::from("/opt/insiedr/ebpf"),
                PathBuf::from("ebpf/target"),
            ],
        }
    }

    pub fn with_search_dirs(search_dirs: Vec<PathBuf>) -> Self {
        Self { search_dirs }
    }

    pub fn preflight(&self, object_name: &str) -> EbpfPreflight {
        let is_linux = cfg!(target_os = "linux");
        let btf_available = is_linux && Path::new("/sys/kernel/btf/vmlinux").exists();
        let bpffs_mounted = is_linux && Path::new("/sys/fs/bpf").exists();
        let object_path = self.find_object(object_name);

        let detail = if !is_linux {
            "non-Linux host; eBPF unavailable".to_string()
        } else if !btf_available {
            "missing /sys/kernel/btf/vmlinux; kernel BTF unavailable".to_string()
        } else if !bpffs_mounted {
            "/sys/fs/bpf not mounted; bpffs unavailable".to_string()
        } else if object_path.is_none() {
            format!(
                "CO-RE object '{object_name}' not found in configured search directories; using fallback"
            )
        } else {
            "prerequisites present; libbpf-rs/aya runtime loader not yet linked (partial)".to_string()
        };

        EbpfPreflight {
            is_linux,
            btf_available,
            bpffs_mounted,
            object_path,
            detail,
        }
    }

    fn find_object(&self, object_name: &str) -> Option<PathBuf> {
        for dir in &self.search_dirs {
            let candidate = dir.join(object_name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
        None
    }
}
