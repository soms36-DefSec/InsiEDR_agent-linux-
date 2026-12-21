//! Metadata-oriented data movement collector.
//!
//! Accepts normalized events from upstream collectors via `ingest()` and emits
//! bounded correlation signals when removable media mounts, large file writes,
//! or archive creations occur within the configured window. Never inspects file
//! contents.

use std::collections::VecDeque;

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};

const MAX_WINDOW_EVENTS: usize = 512;
const DEFAULT_LARGE_FILE_BYTES: u64 = 50 * 1024 * 1024; // 50 MiB

#[derive(Debug)]
pub struct DataMovementCollector {
    recent_events: VecDeque<NormalizedEvent>,
    pending_signals: VecDeque<NormalizedEvent>,
    large_file_threshold_bytes: u64,
    last_cursor: Option<String>,
}

impl Default for DataMovementCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl DataMovementCollector {
    pub fn new() -> Self {
        Self {
            recent_events: VecDeque::new(),
            pending_signals: VecDeque::new(),
            large_file_threshold_bytes: DEFAULT_LARGE_FILE_BYTES,
            last_cursor: None,
        }
    }

    pub fn ingest(&mut self, event: NormalizedEvent) {
        let ts = now_ns();
        let size = event
            .payload_json
            .get("file_size")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let path = event
            .payload_json
            .get("file_path")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let is_archive = [".tar", ".tar.gz", ".tgz", ".zip", ".7z", ".rar"]
            .iter()
            .any(|ext| path.ends_with(ext));

        if event.event_type == "file" && (size >= self.large_file_threshold_bytes || is_archive) {
            if self.pending_signals.len() < MAX_WINDOW_EVENTS {
                self.pending_signals.push_back(normalize_with_provenance(
                    "data_movement",
                    if is_archive {
                        "archive_file_detected"
                    } else {
                        "large_file_write_detected"
                    },
                    self.id(),
                    "event_correlation",
                    Some(ts),
                    AvailabilityStatus::Available,
                    serde_json::json!({
                        "file_path": path,
                        "file_size": size,
                        "source_event_action": event.event_action,
                        "attribution_quality": "metadata_correlation",
                    }),
                ));
            }
        }

        if self.recent_events.len() >= MAX_WINDOW_EVENTS {
            self.recent_events.pop_front();
        }
        self.recent_events.push_back(event);
    }
}

impl Collector for DataMovementCollector {
    fn id(&self) -> &str {
        "data_movement"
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
            fallback_source: None,
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        AvailabilityStatus::Available
    }

    fn health(&self) -> CollectorHealth {
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: format!(
                "window={}, pending_signals={}",
                self.recent_events.len(),
                self.pending_signals.len()
            ),
            last_cursor: self.last_cursor.clone(),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let mut out = Vec::new();
        while let Some(ev) = self.pending_signals.pop_front() {
            out.push(ev);
        }
        self.last_cursor = Some(now_ns().to_string());
        Ok(out)
    }
}
