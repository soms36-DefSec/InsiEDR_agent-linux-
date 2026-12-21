//! Event normalization pipeline adding OS, kernel, distro, provenance, and capability metadata.

use crate::collectors::traits::{AvailabilityStatus, NormalizedEvent};
use crate::linux::{distro::detect_distro, kernel::kernel_release};

pub fn now_ns() -> i64 {
    chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
}

pub fn normalize_event(
    event_type: &str,
    event_action: &str,
    source: &str,
    timestamp_ns: i64,
    capability: AvailabilityStatus,
    payload_json: serde_json::Value,
) -> NormalizedEvent {
    let distro = detect_distro();
    let kernel = kernel_release();
    NormalizedEvent {
        event_type: event_type.to_string(),
        event_action: event_action.to_string(),
        source: source.to_string(),
        timestamp_ns,
        os_type: "linux".to_string(),
        kernel_version: kernel,
        distribution: if distro.version_id.is_empty() || distro.version_id == "unknown" {
            distro.id
        } else {
            format!("{} {}", distro.id, distro.version_id)
        },
        collector_capability: capability,
        payload_json,
    }
}

/// Normalize an event and attach standard Linux provenance fields inside `payload_json`.
pub fn normalize_with_provenance(
    event_type: &str,
    event_action: &str,
    collector_id: &str,
    collection_mechanism: &str,
    source_timestamp_ns: Option<i64>,
    capability: AvailabilityStatus,
    mut payload_json: serde_json::Value,
) -> NormalizedEvent {
    let ts = now_ns();
    if let Some(obj) = payload_json.as_object_mut() {
        obj.entry("collector_id").or_insert_with(|| serde_json::json!(collector_id));
        obj.entry("collection_mechanism").or_insert_with(|| serde_json::json!(collection_mechanism));
        obj.entry("event_timestamp_ns").or_insert_with(|| serde_json::json!(ts));
        if let Some(src_ts) = source_timestamp_ns {
            obj.entry("source_timestamp_ns").or_insert_with(|| serde_json::json!(src_ts));
        }
        obj.entry("provenance").or_insert_with(|| {
            serde_json::json!({
                "collector": collector_id,
                "mechanism": collection_mechanism,
                "capability_status": capability,
            })
        });
    }
    normalize_event(
        event_type,
        event_action,
        collector_id,
        source_timestamp_ns.unwrap_or(ts),
        capability,
        payload_json,
    )
}
