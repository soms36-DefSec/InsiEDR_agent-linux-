//! Deterministic and random event/batch identifiers.
use uuid::Uuid;
pub fn new_event_uuid() -> String {
    Uuid::new_v4().to_string()
}
