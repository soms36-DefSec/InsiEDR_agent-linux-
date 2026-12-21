//! Authorized decoy/canary file monitoring collector.
//!
//! Monitors explicitly configured decoy paths via Linux `inotify` (with
//! fallback to metadata snapshots if unavailable). Never creates decoy files
//! automatically and avoids duplicating events emitted by `file_activity`
//! (call `FileActivityCollector::exclude_paths` with the same decoy list).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::UNIX_EPOCH;

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::inotify::{InotifyEventKind, InotifyWatcher};

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecoySnapshot {
    exists: bool,
    size: u64,
    mtime_ns: i128,
}

#[derive(Debug, Default)]
pub struct DecoyCollector {
    decoy_paths: Vec<PathBuf>,
    decoy_set: HashSet<PathBuf>,
    inotify: Option<InotifyWatcher>,
    watcher_initialized: bool,
    baseline: HashMap<PathBuf, DecoySnapshot>,
    initialized: bool,
    last_cursor: Option<String>,
}

impl DecoyCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_paths(decoy_paths: Vec<PathBuf>) -> Self {
        let decoy_set = decoy_paths.iter().cloned().collect();
        Self {
            decoy_paths,
            decoy_set,
            inotify: None,
            watcher_initialized: false,
            baseline: HashMap::new(),
            initialized: false,
            last_cursor: None,
        }
    }

    pub fn configured_paths(&self) -> &[PathBuf] {
        &self.decoy_paths
    }

    fn init_watcher(&mut self) {
        if self.watcher_initialized || self.decoy_paths.is_empty() {
            return;
        }
        self.watcher_initialized = true;
        #[cfg(target_os = "linux")]
        if let Ok(mut w) = InotifyWatcher::new() {
            for path in &self.decoy_paths {
                if path.exists() {
                    let _ = w.add_watch(path);
                } else if let Some(parent) = path.parent() {
                    if parent.exists() {
                        let _ = w.add_watch(parent);
                    }
                }
            }
            if w.watched_count() > 0 {
                self.inotify = Some(w);
            }
        }
    }

    fn snapshot(path: &PathBuf) -> DecoySnapshot {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as i128)
                    .unwrap_or(0);
                DecoySnapshot {
                    exists: true,
                    size: meta.len(),
                    mtime_ns,
                }
            }
            Err(_) => DecoySnapshot {
                exists: false,
                size: 0,
                mtime_ns: 0,
            },
        }
    }
}

impl Collector for DecoyCollector {
    fn id(&self) -> &str {
        "decoy"
    }

    fn version(&self) -> &str {
        "0.3.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec!["CAP_DAC_READ_SEARCH".into()],
            requires_user_session: false,
            fallback_source: Some("metadata_snapshot".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        #[cfg(target_os = "linux")]
        {
            if self.decoy_paths.is_empty() {
                AvailabilityStatus::Unavailable
            } else if self.inotify.is_some() {
                AvailabilityStatus::Available
            } else {
                AvailabilityStatus::Degraded
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            AvailabilityStatus::Unsupported
        }
    }

    fn health(&self) -> CollectorHealth {
        let detail = if self.decoy_paths.is_empty() {
            "no decoy paths configured".into()
        } else if self.inotify.is_some() {
            format!(
                "monitoring {} configured decoy paths via inotify",
                self.decoy_paths.len()
            )
        } else {
            format!(
                "monitoring {} configured decoy paths via metadata snapshot fallback",
                self.decoy_paths.len()
            )
        };
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail,
            last_cursor: self.last_cursor.clone(),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        #[cfg(not(target_os = "linux"))]
        {
            return Err(CollectorError::Unsupported(
                "decoy collector requires Linux".into(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            if self.decoy_paths.is_empty() {
                return Ok(Vec::new());
            }
            self.init_watcher();
            let ts = now_ns();
            let mut out = Vec::new();

            if let Some(watcher) = self.inotify.as_mut() {
                if let Ok(events) = watcher.read_events() {
                    for ev in events {
                        if !self.decoy_set.contains(&ev.path) {
                            continue;
                        }
                        let action = match ev.kind {
                            InotifyEventKind::Opened => "decoy_opened",
                            InotifyEventKind::Accessed => "decoy_accessed",
                            InotifyEventKind::Modified => "decoy_modified",
                            InotifyEventKind::Deleted => "decoy_deleted",
                            InotifyEventKind::RenamedFrom | InotifyEventKind::RenamedTo => {
                                "decoy_renamed"
                            }
                            InotifyEventKind::AttributesChanged => "decoy_metadata_changed",
                            InotifyEventKind::Created => "decoy_replaced",
                            _ => continue,
                        };
                        out.push(normalize_with_provenance(
                            "decoy",
                            action,
                            self.id(),
                            "inotify",
                            Some(ts),
                            AvailabilityStatus::Available,
                            serde_json::json!({
                                "file_path": ev.path.to_string_lossy(),
                                "attribution_quality": "inotify_no_pid",
                            }),
                        ));
                    }
                    self.last_cursor = Some(ts.to_string());
                    return Ok(out);
                }
            }

            if !self.initialized {
                for path in &self.decoy_paths {
                    self.baseline.insert(path.clone(), Self::snapshot(path));
                }
                self.initialized = true;
                self.last_cursor = Some(ts.to_string());
                return Ok(out);
            }

            for path in &self.decoy_paths {
                let cur = Self::snapshot(path);
                if let Some(prev) = self.baseline.get(path) {
                    if *prev != cur {
                        let action = match (prev.exists, cur.exists) {
                            (true, false) => "decoy_deleted",
                            (false, true) => "decoy_replaced",
                            _ => "decoy_modified",
                        };
                        out.push(normalize_with_provenance(
                            "decoy",
                            action,
                            self.id(),
                            "metadata_snapshot",
                            Some(ts),
                            AvailabilityStatus::Degraded,
                            serde_json::json!({
                                "file_path": path.to_string_lossy(),
                                "file_size": cur.size,
                                "attribution_quality": "unavailable",
                            }),
                        ));
                    }
                }
                self.baseline.insert(path.clone(), cur);
            }

            self.last_cursor = Some(ts.to_string());
            Ok(out)
        }
    }
}
