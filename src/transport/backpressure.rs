//! Backpressure signaling between transport and spool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackpressureState {
    Normal,
    Throttled,
    Paused,
}
