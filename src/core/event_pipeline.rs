//! Central bounded event pipeline connecting all collectors to validation,
//! deduplication, local correlation (`data_movement`, `short_term_edr`), and
//! durable spool delivery.

use std::collections::{HashSet, VecDeque};

use crate::collectors::data_movement::DataMovementCollector;
use crate::collectors::short_term_edr::ShortTermEdrCollector;
use crate::collectors::traits::{Collector, NormalizedEvent};
use crate::spool::sqlite_spool::{PersistStats, SqliteSpool};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

const DEFAULT_CHANNEL_CAPACITY: usize = 2048;
const DEFAULT_DEDUP_CAPACITY: usize = 4096;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PipelineMetrics {
    pub events_received: u64,
    pub events_validated: u64,
    pub events_rejected: u64,
    pub events_deduplicated: u64,
    pub events_dropped_backpressure: u64,
    pub correlation_signals_emitted: u64,
    pub events_dispatched: u64,
    pub events_persisted: u64,
    pub events_persistence_failed: u64,
}

#[derive(Clone)]
pub struct EventBusSender {
    tx: mpsc::Sender<NormalizedEvent>,
}

impl EventBusSender {
    /// Non-blocking enqueue with explicit backpressure reporting.
    pub fn try_publish(&self, event: NormalizedEvent) -> Result<(), mpsc::error::TrySendError<NormalizedEvent>> {
        self.tx.try_send(event)
    }

    pub async fn publish(&self, event: NormalizedEvent) -> Result<(), mpsc::error::SendError<NormalizedEvent>> {
        self.tx.send(event).await
    }
}

/// Central single-pipeline dispatcher reusing existing `NormalizedEvent`,
/// `DataMovementCollector`, and `ShortTermEdrCollector`.
pub struct EventPipeline {
    tx: mpsc::Sender<NormalizedEvent>,
    rx: mpsc::Receiver<NormalizedEvent>,
    dedup_keys: VecDeque<String>,
    dedup_set: HashSet<String>,
    dedup_capacity: usize,
    pub data_movement: DataMovementCollector,
    pub short_term_edr: ShortTermEdrCollector,
    pub metrics: PipelineMetrics,
}

impl Default for EventPipeline {
    fn default() -> Self {
        Self::new(DEFAULT_CHANNEL_CAPACITY)
    }
}

impl EventPipeline {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        let (tx, rx) = mpsc::channel(cap);
        Self {
            tx,
            rx,
            dedup_keys: VecDeque::new(),
            dedup_set: HashSet::new(),
            dedup_capacity: DEFAULT_DEDUP_CAPACITY,
            data_movement: DataMovementCollector::new(),
            short_term_edr: ShortTermEdrCollector::new(),
            metrics: PipelineMetrics::default(),
        }
    }

    pub fn sender(&self) -> EventBusSender {
        EventBusSender {
            tx: self.tx.clone(),
        }
    }

    pub fn publish_batch(&mut self, events: Vec<NormalizedEvent>) {
        for ev in events {
            if self.tx.try_send(ev).is_err() {
                self.metrics.events_dropped_backpressure += 1;
            }
        }
    }

    fn validate(event: &NormalizedEvent) -> bool {
        !event.event_type.is_empty()
            && !event.event_action.is_empty()
            && !event.source.is_empty()
            && event.timestamp_ns > 0
    }

    fn dedup_key(event: &NormalizedEvent) -> String {
        if let Some(id) = event.payload_json.get("event_id").and_then(|v| v.as_str()) {
            return format!("id:{id}");
        }
        let path = event
            .payload_json
            .get("file_path")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        format!(
            "{}:{}:{}:{}:{}",
            event.source, event.event_type, event.event_action, event.timestamp_ns, path
        )
    }

    fn accept_unique(&mut self, key: String) -> bool {
        if self.dedup_set.contains(&key) {
            return false;
        }
        if self.dedup_keys.len() >= self.dedup_capacity {
            if let Some(old) = self.dedup_keys.pop_front() {
                self.dedup_set.remove(&old);
            }
        }
        self.dedup_set.insert(key.clone());
        self.dedup_keys.push_back(key);
        true
    }

    /// Process all currently queued events through:
    /// validation -> deduplication -> correlation (`data_movement`, `short_term_edr`) -> output batch.
    ///
    /// Returns events ready for the durable SQLite spool & transport pipeline.
    pub fn drain_and_process(&mut self, max_batch: usize) -> Vec<NormalizedEvent> {
        let mut out = Vec::new();
        while out.len() < max_batch {
            let Ok(event) = self.rx.try_recv() else {
                break;
            };
            self.metrics.events_received += 1;

            if !Self::validate(&event) {
                self.metrics.events_rejected += 1;
                continue;
            }
            self.metrics.events_validated += 1;

            let key = Self::dedup_key(&event);
            if !self.accept_unique(key) {
                self.metrics.events_deduplicated += 1;
                continue;
            }

            // Wire directly into local correlation collectors (never trapped in standalone ingest).
            self.short_term_edr.ingest(&event);
            self.data_movement.ingest(event.clone());

            self.metrics.events_dispatched += 1;
            out.push(event);
        }

        if let Ok(dm_signals) = self.data_movement.collect() {
            for sig in dm_signals {
                self.metrics.correlation_signals_emitted += 1;
                out.push(sig);
            }
        }
        if let Ok(edr_signals) = self.short_term_edr.collect() {
            for sig in edr_signals {
                self.metrics.correlation_signals_emitted += 1;
                out.push(sig);
            }
        }

        out
    }

    /// Drain queued events through validation, deduplication, and local correlation,
    /// then durably commit both raw events and emitted correlation signals into SQLite.
    pub fn drain_and_persist(
        &mut self,
        spool: &mut SqliteSpool,
        max_batch: usize,
        window_start: i64,
    ) -> rusqlite::Result<PersistStats> {
        let processed = self.drain_and_process(max_batch);
        if processed.is_empty() {
            return Ok(PersistStats::default());
        }
        let stats = spool.insert_events(&processed, window_start)?;
        self.metrics.events_persisted += stats.inserted;
        self.metrics.events_persistence_failed += stats.failed;
        Ok(stats)
    }
}
