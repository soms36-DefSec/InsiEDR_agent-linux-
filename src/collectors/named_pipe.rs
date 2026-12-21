//! Named pipe (FIFO) and Unix domain socket IPC collector.
//!
//! Reads `/proc/net/unix` to track Unix domain socket endpoints. Does not
//! capture IPC payloads and reports honest attribution limits.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};

const MAX_TRACKED_SOCKETS: usize = 4096;

#[derive(Debug, Default)]
pub struct NamedPipeCollector {
    known_unix_paths: HashSet<String>,
    initialized: bool,
    last_cursor: Option<String>,
}

impl NamedPipeCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_unix_sockets() -> HashSet<String> {
        let mut paths = HashSet::new();
        let Ok(content) = fs::read_to_string("/proc/net/unix") else {
            return paths;
        };
        for line in content.lines().skip(1) {
            if paths.len() >= MAX_TRACKED_SOCKETS {
                break;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 8 {
                let path = parts[7];
                if !path.is_empty() {
                    paths.insert(path.to_string());
                }
            }
        }
        paths
    }
}

impl Collector for NamedPipeCollector {
    fn id(&self) -> &str {
        "named_pipe"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: Vec::new(),
            requires_user_session: false,
            fallback_source: Some("proc_net_unix".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        #[cfg(target_os = "linux")]
        {
            if Path::new("/proc/net/unix").exists() {
                AvailabilityStatus::Available
            } else {
                AvailabilityStatus::Unavailable
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            AvailabilityStatus::Unsupported
        }
    }

    fn health(&self) -> CollectorHealth {
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: format!(
                "tracking {} unix domain sockets via /proc/net/unix (no payload capture)",
                self.known_unix_paths.len()
            ),
            last_cursor: self.last_cursor.clone(),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        #[cfg(not(target_os = "linux"))]
        {
            return Err(CollectorError::Unsupported(
                "named_pipe collector requires Linux".into(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let ts = now_ns();
            let current = Self::read_unix_sockets();
            let cap = self.availability();

            if !self.initialized {
                self.known_unix_paths = current;
                self.initialized = true;
                self.last_cursor = Some(ts.to_string());
                return Ok(Vec::new());
            }

            let mut events = Vec::new();
            for path in &current {
                if self.known_unix_paths.insert(path.clone()) {
                    events.push(normalize_with_provenance(
                        "ipc",
                        "unix_socket_created",
                        self.id(),
                        "proc_net_unix",
                        Some(ts),
                        cap,
                        serde_json::json!({
                            "socket_path": path,
                            "ipc_kind": "unix_domain_socket",
                            "attribution_quality": "socket_path_only",
                        }),
                    ));
                }
            }

            let removed: Vec<String> = self
                .known_unix_paths
                .difference(&current)
                .cloned()
                .collect();
            for path in removed {
                self.known_unix_paths.remove(&path);
                events.push(normalize_with_provenance(
                    "ipc",
                    "unix_socket_removed",
                    self.id(),
                    "proc_net_unix",
                    Some(ts),
                    cap,
                    serde_json::json!({
                        "socket_path": path,
                        "ipc_kind": "unix_domain_socket",
                        "attribution_quality": "socket_path_only",
                    }),
                ));
            }

            self.last_cursor = Some(ts.to_string());
            Ok(events)
        }
    }
}
