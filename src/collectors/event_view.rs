//! Lightweight read-only event view for detection rules and window reducers.

use crate::collectors::traits::NormalizedEvent;

#[derive(Debug, Clone)]
pub struct EventView<'a> {
    pub event: &'a NormalizedEvent,
}
