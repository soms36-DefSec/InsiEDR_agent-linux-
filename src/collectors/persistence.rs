//! Linux persistence monitoring (systemd units/timers, cron, shell profiles, SSH authorized_keys).

use crate::collectors::event_normalizer::normalize_with_provenance;
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const PERSISTENCE_DIRS: &[(&str, &str)] = &[
    ("/etc/systemd/system", "systemd_unit"),
    ("/etc/cron.d", "cron"),
    ("/etc/cron.daily", "cron"),
    ("/etc/cron.hourly", "cron"),
    ("/var/spool/cron/crontabs", "user_cron"),
    ("/etc/profile.d", "shell_startup"),
];

const PERSISTENCE_FILES: &[(&str, &str)] = &[
    ("/etc/crontab", "cron"),
    ("/etc/profile", "shell_startup"),
    ("/etc/bash.bashrc", "shell_startup"),
    ("/root/.ssh/authorized_keys", "ssh_authorized_keys"),
    ("/etc/ld.so.preload", "ld_preload"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    size: u64,
    mtime_secs: u64,
    sha256: String,
    category: &'static str,
}

#[derive(Debug, Default)]
pub struct PersistenceCollector {
    baseline: HashMap<PathBuf, FileFingerprint>,
    initialized: bool,
}

impl PersistenceCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn fingerprint(path: &Path, category: &'static str) -> Option<FileFingerprint> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let bytes = fs::read(path).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let sha256 = format!("{:x}", hasher.finalize());
        Some(FileFingerprint {
            size: meta.len(),
            mtime_secs,
            sha256,
            category,
        })
    }
}

impl Collector for PersistenceCollector {
    fn id(&self) -> &str {
        "persistence"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec!["CAP_DAC_READ_SEARCH".into()],
            requires_user_session: false,
            fallback_source: Some("filesystem_baseline".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        let caps = HostCapabilities::detect();
        if !caps.is_linux {
            AvailabilityStatus::Unsupported
        } else {
            AvailabilityStatus::Available
        }
    }

    fn health(&self) -> CollectorHealth {
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: "systemd/cron/ssh/shell persistence fingerprint monitor".to_string(),
            last_cursor: Some(format!("tracked={}", self.baseline.len())),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail != AvailabilityStatus::Available {
            return Err(CollectorError::Unsupported(
                "persistence collector requires Linux".into(),
            ));
        }

        let mut current: HashMap<PathBuf, FileFingerprint> = HashMap::new();
        for &(file_path, category) in PERSISTENCE_FILES {
            let p = PathBuf::from(file_path);
            if let Some(fp) = Self::fingerprint(&p, category) {
                current.insert(p, fp);
            }
        }
        for &(dir_path, category) in PERSISTENCE_DIRS {
            if let Ok(entries) = fs::read_dir(dir_path) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if let Some(fp) = Self::fingerprint(&p, category) {
                        current.insert(p, fp);
                    }
                }
            }
        }

        let mut events = Vec::new();
        if self.initialized {
            for (path, fp) in &current {
                match self.baseline.get(path) {
                    None => events.push(normalize_with_provenance(
                        "persistence",
                        "persistence_created",
                        self.id(),
                        "filesystem_baseline",
                        None,
                        avail,
                        json!({
                            "path": path.to_string_lossy(),
                            "category": fp.category,
                            "size": fp.size,
                            "mtime_secs": fp.mtime_secs,
                            "sha256": fp.sha256,
                        }),
                    )),
                    Some(prev) if prev.sha256 != fp.sha256 => events.push(normalize_with_provenance(
                        "persistence",
                        "persistence_modified",
                        self.id(),
                        "filesystem_baseline",
                        None,
                        avail,
                        json!({
                            "path": path.to_string_lossy(),
                            "category": fp.category,
                            "prev_sha256": prev.sha256,
                            "new_sha256": fp.sha256,
                            "size": fp.size,
                            "mtime_secs": fp.mtime_secs,
                        }),
                    )),
                    _ => {}
                }
            }
            for (path, prev) in &self.baseline {
                if !current.contains_key(path) {
                    events.push(normalize_with_provenance(
                        "persistence",
                        "persistence_removed",
                        self.id(),
                        "filesystem_baseline",
                        None,
                        avail,
                        json!({
                            "path": path.to_string_lossy(),
                            "category": prev.category,
                            "prev_sha256": prev.sha256,
                        }),
                    ));
                }
            }
        }

        self.baseline = current;
        self.initialized = true;
        Ok(events)
    }
}
