//! Policy matrix loaded from JSON and compatible with InsiEDR server config.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyRule {
    pub id: String,
    pub sensitivity: String,
    pub channel: String,
    pub destination_trust: String,
    pub user_scope: String,
    pub action: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyMatrix {
    pub policy_version: String,
    pub audit_only_mode: bool,
    pub warn_timeout_secs: u64,
    pub offline_warn_fallback: String,
    pub rules: Vec<PolicyRule>,
}
