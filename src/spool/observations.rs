//! Durable observation records.
#[derive(Debug, Clone)]
pub struct ObservationRecord {
    pub event_uuid: String,
    pub collector_id: String,
    pub priority: String,
}
