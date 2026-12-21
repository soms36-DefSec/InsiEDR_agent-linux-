//! Removable media and block device mount collector.
//!
//! Reads `/sys/block/*/removable` and `/proc/mounts` to detect removable block
//! device insertion/removal and mount/unmount events. Does not assume every USB
//! device is a storage device.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};

#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    device: String,
    mount_point: String,
    fs_type: String,
    read_only: bool,
}

#[derive(Debug, Default)]
pub struct RemovableMediaCollector {
    known_devices: HashSet<String>,
    known_mounts: HashMap<String, MountEntry>,
    initialized: bool,
    last_cursor: Option<String>,
}

impl RemovableMediaCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_removable_devices() -> HashMap<String, (Option<String>, Option<String>)> {
        let mut out = HashMap::new();
        let Ok(entries) = fs::read_dir("/sys/block") else {
            return out;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let removable_path = entry.path().join("removable");
            let is_removable = fs::read_to_string(&removable_path)
                .map(|s| s.trim() == "1")
                .unwrap_or(false);
            if !is_removable {
                continue;
            }
            let vendor = fs::read_to_string(entry.path().join("device/vendor"))
                .ok()
                .map(|s| s.trim().to_string());
            let model = fs::read_to_string(entry.path().join("device/model"))
                .ok()
                .map(|s| s.trim().to_string());
            out.insert(name, (vendor, model));
        }
        out
    }

    fn read_mounts() -> HashMap<String, MountEntry> {
        let mut out = HashMap::new();
        let Ok(content) = fs::read_to_string("/proc/mounts") else {
            return out;
        };
        for line in content.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let device = parts[0].to_string();
            let mount_point = parts[1].to_string();
            let fs_type = parts[2].to_string();
            let read_only = parts[3].split(',').any(|opt| opt == "ro");
            out.insert(
                mount_point.clone(),
                MountEntry {
                    device,
                    mount_point,
                    fs_type,
                    read_only,
                },
            );
        }
        out
    }
}

impl Collector for RemovableMediaCollector {
    fn id(&self) -> &str {
        "removable_media"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: Vec::new(),
            requires_user_session: false,
            fallback_source: Some("sysfs_proc_mounts".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        #[cfg(target_os = "linux")]
        {
            if Path::new("/sys/block").exists() && Path::new("/proc/mounts").exists() {
                AvailabilityStatus::Available
            } else {
                AvailabilityStatus::Unavailable
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            AvailabilityStatus::Unsupported
        }
    }

    fn health(&self) -> CollectorHealth {
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: format!(
                "tracking {} removable block devices, {} active mounts",
                self.known_devices.len(),
                self.known_mounts.len()
            ),
            last_cursor: self.last_cursor.clone(),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        #[cfg(not(target_os = "linux"))]
        {
            return Err(CollectorError::Unsupported(
                "removable_media collector requires Linux".into(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let ts = now_ns();
            let devices = Self::read_removable_devices();
            let mounts = Self::read_mounts();
            let cap = self.availability();
            let mut events = Vec::new();

            if !self.initialized {
                self.known_devices = devices.keys().cloned().collect();
                self.known_mounts = mounts;
                self.initialized = true;
                self.last_cursor = Some(ts.to_string());
                return Ok(Vec::new());
            }

            // Inserted removable block devices
            for (name, (vendor, model)) in &devices {
                if self.known_devices.insert(name.clone()) {
                    events.push(normalize_with_provenance(
                        "removable_media",
                        "device_inserted",
                        self.id(),
                        "sysfs_block",
                        Some(ts),
                        cap,
                        serde_json::json!({
                            "block_device": name,
                            "vendor": vendor,
                            "model": model,
                        }),
                    ));
                }
            }

            // Removed removable block devices
            let removed: Vec<String> = self
                .known_devices
                .iter()
                .filter(|d| !devices.contains_key(*d))
                .cloned()
                .collect();
            for name in removed {
                self.known_devices.remove(&name);
                events.push(normalize_with_provenance(
                    "removable_media",
                    "device_removed",
                    self.id(),
                    "sysfs_block",
                    Some(ts),
                    cap,
                    serde_json::json!({
                        "block_device": name,
                    }),
                ));
            }

            // Mounted filesystems backed by removable devices
            for (mp, entry) in &mounts {
                if !self.known_mounts.contains_key(mp)
                    && self.known_devices.iter().any(|d| entry.device.contains(d))
                {
                    events.push(normalize_with_provenance(
                        "removable_media",
                        "media_mounted",
                        self.id(),
                        "proc_mounts",
                        Some(ts),
                        cap,
                        serde_json::json!({
                            "device": entry.device,
                            "mount_point": entry.mount_point,
                            "fs_type": entry.fs_type,
                            "read_only": entry.read_only,
                        }),
                    ));
                }
            }

            // Unmounted filesystems backed by removable devices
            for (mp, entry) in &self.known_mounts {
                if !mounts.contains_key(mp)
                    && self.known_devices.iter().any(|d| entry.device.contains(d))
                {
                    events.push(normalize_with_provenance(
                        "removable_media",
                        "media_unmounted",
                        self.id(),
                        "proc_mounts",
                        Some(ts),
                        cap,
                        serde_json::json!({
                            "device": entry.device,
                            "mount_point": entry.mount_point,
                            "fs_type": entry.fs_type,
                        }),
                    ));
                }
            }

            self.known_mounts = mounts;
            self.last_cursor = Some(ts.to_string());
            Ok(events)
        }
    }
}
