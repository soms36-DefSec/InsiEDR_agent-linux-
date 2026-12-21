//! Detection rule definitions with identifiers, versions, severity, and MITRE mapping.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetectionRule {
    pub id: String,
    pub version: String,
    pub name: String,
    pub severity: String,
    pub confidence: f32,
    pub mitre_technique: Option<String>,
    pub enabled: bool,
}
