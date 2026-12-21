//! UTC wall-clock and monotonic time helpers.
use chrono::Utc;
pub fn now_unix_ns() -> i64 {
    Utc::now().timestamp_nanos_opt().unwrap_or(0)
}
