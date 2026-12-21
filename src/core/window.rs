//! 180-second half-open telemetry windowing `[window_start, window_end)`.

use serde::{Deserialize, Serialize};

pub const DEFAULT_WINDOW_SECS: u64 = 180;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryWindow {
    /// Inclusive UTC epoch seconds.
    pub start_epoch_secs: i64,
    /// Exclusive UTC epoch seconds.
    pub end_epoch_secs: i64,
}

impl TelemetryWindow {
    pub fn for_timestamp(ts_epoch_secs: i64, window_secs: u64) -> Self {
        let span = window_secs.max(1) as i64;
        let start = ts_epoch_secs.div_euclid(span) * span;
        Self {
            start_epoch_secs: start,
            end_epoch_secs: start + span,
        }
    }

    pub fn contains(&self, ts_epoch_secs: i64) -> bool {
        ts_epoch_secs >= self.start_epoch_secs && ts_epoch_secs < self.end_epoch_secs
    }
}
