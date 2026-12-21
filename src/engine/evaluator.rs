//! Rule evaluation engine defaulting to audit-only mode.

use crate::collectors::traits::NormalizedEvent;
use crate::engine::rules::DetectionRule;

#[derive(Debug, Default)]
pub struct Evaluator {
    pub audit_only_mode: bool,
    pub rules: Vec<DetectionRule>,
}

impl Evaluator {
    pub fn new(audit_only_mode: bool) -> Self {
        Self {
            audit_only_mode,
            rules: Vec::new(),
        }
    }

    pub fn evaluate(&self, _event: &NormalizedEvent) -> Vec<String> {
        // Phase 1 scaffold: rule evaluation implemented in Phase 5.
        Vec::new()
    }
}
