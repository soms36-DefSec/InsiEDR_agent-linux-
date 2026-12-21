//! File activity monitoring collector.
//!
//! Uses event-driven Linux `fanotify` (when `CAP_SYS_ADMIN` / mark support is
//! available) and `inotify` (for directory/file monitoring without root) via
//! `crate::linux::{fanotify, inotify}`. Falls back transparently to bounded
//! metadata diffing only when kernel watchers cannot be initialized, reporting
//! `AvailabilityStatus::Degraded` honestly.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::fanotify::{FanotifyEventKind, FanotifyWatcher};
use crate::linux::inotify::{InotifyEventKind, InotifyWatcher};

const DEFAULT_MAX_ENTRIES: usize = 8192;
const DEFAULT_MAX_QUEUE: usize = 1024;
const DEFAULT_MAX_DEDUP: usize = 2048;

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileMetaSnapshot {
    size: u64,
    mtime_ns: i128,
    #[cfg(unix)]
    mode: u32,
    #[cfg(unix)]
    uid: u32,
    #[cfg(unix)]
    gid: u32,
    #[cfg(unix)]
    ino: u64,
    is_dir: bool,
}

#[derive(Debug)]
pub struct FileActivityCollector {
    monitored_paths: Vec<PathBuf>,
    excluded_paths: HashSet<PathBuf>,
    max_entries: usize,
    max_queue: usize,
    inotify: Option<InotifyWatcher>,
    fanotify: Option<FanotifyWatcher>,
    watchers_initialized: bool,
    baseline: HashMap<PathBuf, FileMetaSnapshot>,
    baseline_initialized: bool,
    dropped_events: u64,
    recent_event_keys: VecDeque<String>,
    recent_event_set: HashSet<String>,
    degraded_reason: Option<String>,
    last_cursor: Option<String>,
}

impl Default for FileActivityCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl FileActivityCollector {
    pub fn new() -> Self {
        Self::with_paths(vec![
            PathBuf::from("/etc"),
            PathBuf::from("/tmp"),
            PathBuf::from("/var/tmp"),
        ])
    }

    pub fn with_paths(monitored_paths: Vec<PathBuf>) -> Self {
        Self {
            monitored_paths,
            excluded_paths: HashSet::new(),
            max_entries: DEFAULT_MAX_ENTRIES,
            max_queue: DEFAULT_MAX_QUEUE,
            inotify: None,
            fanotify: None,
            watchers_initialized: false,
            baseline: HashMap::new(),
            baseline_initialized: false,
            dropped_events: 0,
            recent_event_keys: VecDeque::new(),
            recent_event_set: HashSet::new(),
            degraded_reason: None,
            last_cursor: None,
        }
    }

    /// Exclude decoy paths so `file_activity` does not duplicate events owned by `decoy`.
    pub fn exclude_paths(&mut self, paths: impl IntoIterator<Item = PathBuf>) {
        self.excluded_paths.extend(paths);
    }

    fn init_watchers(&mut self) {
        if self.watchers_initialized {
            return;
        }
        self.watchers_initialized = true;

        #[cfg(target_os = "linux")]
        {
            match FanotifyWatcher::new() {
                Ok(mut f) => {
                    for path in &self.monitored_paths {
                        if path.exists() {
                            let _ = f.add_mark(path);
                        }
                    }
                    if f.marked_count() > 0 {
                        self.fanotify = Some(f);
                    }
                }
                Err(err) => {
                    self.degraded_reason = Some(format!(
                        "fanotify unavailable ({err}); using inotify/fallback"
                    ));
                }
            }

            match InotifyWatcher::new() {
                Ok(mut w) => {
                    for path in &self.monitored_paths {
                        if path.exists() {
                            let _ = w.add_watch(path);
                        }
                    }
                    if w.watched_count() > 0 {
                        self.inotify = Some(w);
                    }
                }
                Err(err) => {
                    let msg = format!("inotify unavailable ({err})");
                    self.degraded_reason = Some(match &self.degraded_reason {
                        Some(prev) => format!("{prev}; {msg}"),
                        None => msg,
                    });
                }
            }
        }
    }

    fn is_excluded(&self, path: &Path) -> bool {
        self.excluded_paths.contains(path)
    }

    fn dedup_accept(&mut self, key: String) -> bool {
        if self.recent_event_set.contains(&key) {
            return false;
        }
        if self.recent_event_keys.len() >= DEFAULT_MAX_DEDUP {
            if let Some(old) = self.recent_event_keys.pop_front() {
                self.recent_event_set.remove(&old);
            }
        }
        self.recent_event_set.insert(key.clone());
        self.recent_event_keys.push_back(key);
        true
    }

    fn snapshot_entry(meta: &fs::Metadata) -> FileMetaSnapshot {
        let mtime_ns = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            FileMetaSnapshot {
                size: meta.len(),
                mtime_ns,
                mode: meta.mode(),
                uid: meta.uid(),
                gid: meta.gid(),
                ino: meta.ino(),
                is_dir: meta.is_dir(),
            }
        }
        #[cfg(not(unix))]
        {
            FileMetaSnapshot {
                size: meta.len(),
                mtime_ns,
                is_dir: meta.is_dir(),
            }
        }
    }

    fn collect_fallback_snapshot(&mut self, ts: i64) -> Vec<NormalizedEvent> {
        let mut current = HashMap::new();
        for dir in &self.monitored_paths {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if current.len() >= self.max_entries {
                    break;
                }
                let path = entry.path();
                if self.is_excluded(&path) {
                    continue;
                }
                if let Ok(meta) = entry.metadata() {
                    current.insert(path, Self::snapshot_entry(&meta));
                }
            }
        }

        let mut events = Vec::new();
        if !self.baseline_initialized {
            self.baseline = current;
            self.baseline_initialized = true;
            return events;
        }

        for (path, snap) in &current {
            match self.baseline.get(path) {
                None => {
                    events.push(normalize_with_provenance(
                        "file",
                        "created",
                        self.id(),
                        "metadata_snapshot",
                        Some(ts),
                        AvailabilityStatus::Degraded,
                        serde_json::json!({
                            "file_path": path.to_string_lossy(),
                            "file_size": snap.size,
                            "is_dir": snap.is_dir,
                            "attribution_quality": "unavailable",
                        }),
                    ));
                }
                Some(prev) if prev != snap => {
                    let action = if prev.size != snap.size || prev.mtime_ns != snap.mtime_ns {
                        "modified"
                    } else {
                        "metadata_changed"
                    };
                    events.push(normalize_with_provenance(
                        "file",
                        action,
                        self.id(),
                        "metadata_snapshot",
                        Some(ts),
                        AvailabilityStatus::Degraded,
                        serde_json::json!({
                            "file_path": path.to_string_lossy(),
                            "file_size": snap.size,
                            "is_dir": snap.is_dir,
                            "attribution_quality": "unavailable",
                        }),
                    ));
                }
                Some(_) => {}
            }
            if events.len() >= self.max_queue {
                self.dropped_events += 1;
                break;
            }
        }

        for path in self.baseline.keys() {
            if !current.contains_key(path) && events.len() < self.max_queue {
                events.push(normalize_with_provenance(
                    "file",
                    "deleted",
                    self.id(),
                    "metadata_snapshot",
                    Some(ts),
                    AvailabilityStatus::Degraded,
                    serde_json::json!({
                        "file_path": path.to_string_lossy(),
                        "attribution_quality": "unavailable",
                    }),
                ));
            }
        }

        self.baseline = current;
        events
    }
}

impl Collector for FileActivityCollector {
    fn id(&self) -> &str {
        "file_activity"
    }

    fn version(&self) -> &str {
        "0.3.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec!["CAP_SYS_ADMIN".into(), "CAP_DAC_READ_SEARCH".into()],
            requires_user_session: false,
            fallback_source: Some("inotify+metadata_snapshot".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        #[cfg(target_os = "linux")]
        {
            if self.fanotify.is_some() || self.inotify.is_some() {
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
        let mechanism = if self.fanotify.is_some() && self.inotify.is_some() {
            "fanotify+inotify"
        } else if self.fanotify.is_some() {
            "fanotify"
        } else if self.inotify.is_some() {
            "inotify"
        } else {
            "metadata_snapshot_fallback"
        };
        let detail = match &self.degraded_reason {
            Some(r) => format!(
                "mechanism={mechanism}, paths={}, dropped={}, note={r}",
                self.monitored_paths.len(),
                self.dropped_events
            ),
            None => format!(
                "mechanism={mechanism}, paths={}, dropped={}",
                self.monitored_paths.len(),
                self.dropped_events
            ),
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
                "file_activity requires Linux".into(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            self.init_watchers();
            let ts = now_ns();
            let mut out = Vec::new();

            if let Some(fanotify) = self.fanotify.as_mut() {
                match fanotify.read_events() {
                    Ok(events) => {
                        for ev in events {
                            if out.len() >= self.max_queue {
                                self.dropped_events += 1;
                                continue;
                            }
                            let Some(path) = ev.path else {
                                continue;
                            };
                            if self.is_excluded(&path) {
                                continue;
                            }
                            let action = match ev.kind {
                                FanotifyEventKind::Opened => "opened",
                                FanotifyEventKind::Accessed => "accessed",
                                FanotifyEventKind::Modified => "modified",
                                FanotifyEventKind::CloseWrite => "modified",
                                FanotifyEventKind::QueueOverflow => "queue_overflow",
                                FanotifyEventKind::Other(_) => "other",
                            };
                            let key = format!("fan:{action}:{}", path.to_string_lossy());
                            if !self.dedup_accept(key) {
                                continue;
                            }
                            out.push(normalize_with_provenance(
                                "file",
                                action,
                                self.id(),
                                "fanotify",
                                Some(ts),
                                AvailabilityStatus::Available,
                                serde_json::json!({
                                    "file_path": path.to_string_lossy(),
                                    "pid": ev.pid,
                                    "attribution_quality": if ev.pid.is_some() { "fanotify_pid" } else { "unavailable" },
                                }),
                            ));
                        }
                    }
                    Err(err) => {
                        self.degraded_reason = Some(format!("fanotify read error: {err}"));
                    }
                }
            }

            if let Some(inotify) = self.inotify.as_mut() {
                match inotify.read_events() {
                    Ok(events) => {
                        for ev in events {
                            if out.len() >= self.max_queue {
                                self.dropped_events += 1;
                                continue;
                            }
                            if self.is_excluded(&ev.path) {
                                continue;
                            }
                            let action = match ev.kind {
                                InotifyEventKind::Created => "created",
                                InotifyEventKind::Modified => "modified",
                                InotifyEventKind::Deleted => "deleted",
                                InotifyEventKind::RenamedFrom => "renamed_from",
                                InotifyEventKind::RenamedTo => "renamed_to",
                                InotifyEventKind::AttributesChanged => "metadata_changed",
                                InotifyEventKind::Accessed => "accessed",
                                InotifyEventKind::Opened => "opened",
                                InotifyEventKind::Unmounted => "unmounted",
                                InotifyEventKind::QueueOverflow => "queue_overflow",
                                InotifyEventKind::Other(_) => "other",
                            };
                            let key = format!("ino:{action}:{}:{}", ev.cookie, ev.path.to_string_lossy());
                            if !self.dedup_accept(key) {
                                continue;
                            }
                            out.push(normalize_with_provenance(
                                "file",
                                action,
                                self.id(),
                                "inotify",
                                Some(ts),
                                AvailabilityStatus::Available,
                                serde_json::json!({
                                    "file_path": ev.path.to_string_lossy(),
                                    "rename_cookie": ev.cookie,
                                    "is_dir": ev.is_dir,
                                    "attribution_quality": "inotify_no_pid",
                                }),
                            ));
                        }
                    }
                    Err(err) => {
                        self.degraded_reason = Some(format!("inotify read error: {err}"));
                    }
                }
            }

            if self.fanotify.is_none() && self.inotify.is_none() {
                out.extend(self.collect_fallback_snapshot(ts));
            }

            self.last_cursor = Some(ts.to_string());
            Ok(out)
        }
    }
}
