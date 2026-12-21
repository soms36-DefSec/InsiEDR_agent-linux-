//! Atomic batch freezing metadata.
#[derive(Debug, Clone)]
pub struct FrozenBatch {
    pub batch_id: String,
    pub sequence_start: u64,
    pub sequence_end: u64,
    pub event_count: u32,
}
