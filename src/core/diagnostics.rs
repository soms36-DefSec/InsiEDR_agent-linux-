//! Diagnostic bundle collection metadata and runtime snapshot helpers.

use crate::core::health::DetailedHealthReport;
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub agent_version: String,
    pub os_type: String,
    pub kernel_version: String,
    pub distribution: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDiagnostics {
    pub metadata: DiagnosticsReport,
    pub service_state: String,
    pub health: DetailedHealthReport,
}

pub fn build_diagnostics_report(
    service_state: impl Into<String>,
    health: DetailedHealthReport,
) -> RuntimeDiagnostics {
    RuntimeDiagnostics {
        metadata: DiagnosticsReport {
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            os_type: std::env::consts::OS.to_string(),
            kernel_version: std::env::consts::ARCH.to_string(),
            distribution: "linux-target".to_string(),
        },
        service_state: service_state.into(),
        health,
    }
}
