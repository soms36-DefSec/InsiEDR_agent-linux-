//! Piggybacked heartbeat and endpoint metadata (including os_type, kernel, distro).
#[derive(Debug, Clone)]
pub struct HeartbeatMetadata {
    pub agent_version: String,
    pub os_type: String,
    pub kernel_version: String,
    pub distribution: String,
}
