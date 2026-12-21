//! 180-second window checkpoint persistence.
#[derive(Debug, Clone)]
pub struct WindowCheckpoint {
    pub window_start: i64,
    pub window_end: i64,
}
