//! Server acknowledgement validation for safe batch retirement.
#[derive(Debug, Clone)]
pub struct BatchAcknowledgement {
    pub batch_id: String,
    pub accepted_event_count: u32,
}
