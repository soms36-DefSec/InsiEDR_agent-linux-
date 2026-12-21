//! Short-term EDR correlation collector.
//!
//! Lightweight bounded local correlation layer using monotonic timestamps to
//! link sequences of normalized events (e.g., session opened followed by
//! privilege escalation, process execution followed by persistence creation,
//! removable media mount followed by large file write/archive). Does not
//! replace the backend detection engine.

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};

const MAX_RECENT_EVENTS: usize = 512;
const MAX_PENDING_SIGNALS: usize = 128;
const MAX_DEDUP_KEYS: usize = 512;
const DEFAULT_WINDOW_SECS: u64 = 120;

#[derive(Debug)]
struct TimedEvent {
    at: Instant,
    event_type: String,
    event_action: String,
    source: String,
}

#[derive(Debug)]
pub struct ShortTermEdrCollector {
    window: Duration,
    recent: VecDeque<TimedEvent>,
    pending_signals: VecDeque<NormalizedEvent>,
    emitted_keys: VecDeque<String>,
    emitted_set: HashSet<String>,
    last_cursor: Option<String>,
}

impl Default for ShortTermEdrCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl ShortTermEdrCollector {
    pub fn new() -> Self {
        Self {
            window: Duration::from_secs(DEFAULT_WINDOW_SECS),
            recent: VecDeque::new(),
            pending_signals: VecDeque::new(),
            emitted_keys: VecDeque::new(),
            emitted_set: HashSet::new(),
            last_cursor: None,
        }
    }

    pub fn with_window_secs(secs: u64) -> Self {
        Self {
            window: Duration::from_secs(secs),
            ..Self::new()
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        while let Some(front) = self.recent.front() {
            if now.duration_since(front.at) > self.window {
                self.recent.pop_front();
            } else {
                break;
            }
        }
    }

    fn emit_once(&mut self, rule_id: &str, trigger: &str, prior: &str, detail: serde_json::Value) {
        let key = format!("{rule_id}:{prior}:{trigger}");
        if self.emitted_set.contains(&key) {
            return;
        }
        if self.emitted_keys.len() >= MAX_DEDUP_KEYS {
            if let Some(old) = self.emitted_keys.pop_front() {
                self.emitted_set.remove(&old);
            }
        }
        self.emitted_set.insert(key.clone());
        self.emitted_keys.push_back(key);

        if self.pending_signals.len() < MAX_PENDING_SIGNALS {
            self.pending_signals.push_back(normalize_with_provenance(
                "correlation",
                rule_id,
                self.id(),
                "short_term_window",
                Some(now_ns()),
                AvailabilityStatus::Available,
                serde_json::json!({
                    "rule_id": rule_id,
                    "prior_event": prior,
                    "trigger_event": trigger,
                    "window_secs": self.window.as_secs(),
                    "detail": detail,
                }),
            ));
        }
    }

    pub fn ingest(&mut self, event: &NormalizedEvent) {
        let now = Instant::now();
        self.prune_expired(now);

        let cur_type = event.event_type.as_str();
        let cur_action = event.event_action.as_str();

        // Check correlation patterns against bounded window
        let mut matches: Vec<(&'static str, String)> = Vec::new();
        for prev in &self.recent {
            if prev.event_type == "session"
                && prev.event_action == "session_opened"
                && cur_type == "privilege"
            {
                matches.push(("session_then_privilege_escalation", prev.event_action.clone()));
            } else if prev.event_type == "process"
                && cur_type == "persistence"
            {
                matches.push(("process_then_persistence", prev.event_action.clone()));
            } else if prev.event_type == "removable_media"
                && prev.event_action == "media_mounted"
                && cur_type == "data_movement"
            {
                matches.push(("removable_mount_then_data_movement", prev.event_action.clone()));
            } else if prev.event_type == "container"
                && prev.event_action == "container_detected"
                && cur_type == "privilege"
            {
                matches.push(("container_then_privilege_change", prev.event_action.clone()));
            }
        }

        for (rule_id, prior) in matches {
            self.emit_once(
                rule_id,
                cur_action,
                &prior,
                serde_json::json!({
                    "source": event.source,
                }),
            );
        }

        if self.recent.len() >= MAX_RECENT_EVENTS {
            self.recent.pop_front();
        }
        self.recent.push_back(TimedEvent {
            at: now,
            event_type: event.event_type.clone(),
            event_action: event.event_action.clone(),
            source: event.source.clone(),
        });
    }
}

impl Collector for ShortTermEdrCollector {
    fn id(&self) -> &str {
        "short_term_edr"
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
                "window={}s, buffered={}, pending={}",
                self.window.as_secs(),
                self.recent.len(),
                self.pending_signals.len()
            ),
            last_cursor: self.last_cursor.clone(),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let now = Instant::now();
        self.prune_expired(now);
        let mut out = Vec::new();
        while let Some(ev) = self.pending_signals.pop_front() {
            out.push(ev);
        }
        self.last_cursor = Some(now_ns().to_string());
        Ok(out)
    }
}
