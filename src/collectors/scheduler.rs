//! Collector scheduling cadence and jittered dispatch.

#[derive(Debug, Clone)]
pub struct CollectorSchedule {
    pub collector_id: String,
    pub interval_secs: u64,
    pub priority: u8,
}
