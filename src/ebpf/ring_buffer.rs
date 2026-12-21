//! Ring-buffer consumer and lost-event drop counter tracking.

use crate::ebpf::events::EbpfEventRecord;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RingBufferStats {
    pub events_read: u64,
    pub events_dropped: u64,
    pub high_water_mark: usize,
}

/// Bounded user-space ring-buffer staging queue with explicit backpressure & drop accounting.
#[derive(Debug)]
pub struct BoundedRingBuffer {
    capacity: usize,
    queue: VecDeque<EbpfEventRecord>,
    pub stats: RingBufferStats,
}

impl BoundedRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            queue: VecDeque::with_capacity(capacity.min(1024)),
            stats: RingBufferStats::default(),
        }
    }

    pub fn push(&mut self, record: EbpfEventRecord) {
        if self.queue.len() >= self.capacity {
            self.stats.events_dropped += 1;
            return;
        }
        self.queue.push_back(record);
        self.stats.events_read += 1;
        if self.queue.len() > self.stats.high_water_mark {
            self.stats.high_water_mark = self.queue.len();
        }
    }

    pub fn drain(&mut self, max_items: usize) -> Vec<EbpfEventRecord> {
        let count = max_items.min(self.queue.len());
        self.queue.drain(..count).collect()
    }

    pub fn len(&self) -> usize {
        self.queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}
