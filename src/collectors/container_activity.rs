//! Container and workload activity collector.
//!
//! Discovers available container runtimes (Docker, Podman, containerd) via
//! their standard socket paths and inspects `/proc/<pid>/cgroup` to detect
//! containerized processes. Operates gracefully when no runtime is installed.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};

#[derive(Debug, Default)]
pub struct ContainerActivityCollector {
    seen_containers: HashSet<String>,
    last_cursor: Option<String>,
}

impl ContainerActivityCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn detect_runtimes() -> Vec<(&'static str, &'static str)> {
        let candidates = [
            ("docker", "/var/run/docker.sock"),
            ("containerd", "/run/containerd/containerd.sock"),
            ("podman", "/run/podman/podman.sock"),
        ];
        candidates
            .into_iter()
            .filter(|(_, path)| Path::new(path).exists())
            .collect()
    }

    fn extract_container_id(cgroup_text: &str) -> Option<(String, String)> {
        for line in cgroup_text.lines() {
            if let Some(idx) = line.find("docker-") {
                let id = line[idx + 7..]
                    .trim_end_matches(".scope")
                    .chars()
                    .take(64)
                    .collect::<String>();
                if id.len() >= 12 {
                    return Some(("docker".into(), id));
                }
            }
            if let Some(idx) = line.find("cri-containerd-") {
                let id = line[idx + 15..]
                    .trim_end_matches(".scope")
                    .chars()
                    .take(64)
                    .collect::<String>();
                if id.len() >= 12 {
                    return Some(("containerd".into(), id));
                }
            }
            if let Some(idx) = line.find("libpod-") {
                let id = line[idx + 7..]
                    .trim_end_matches(".scope")
                    .chars()
                    .take(64)
                    .collect::<String>();
                if id.len() >= 12 {
                    return Some(("podman".into(), id));
                }
            }
        }
        None
    }
}

impl Collector for ContainerActivityCollector {
    fn id(&self) -> &str {
        "container_activity"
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
            fallback_source: Some("procfs_cgroup".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        #[cfg(target_os = "linux")]
        {
            if Path::new("/proc").exists() {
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
        #[cfg(target_os = "linux")]
        let detail = {
            let runtimes: Vec<&str> = Self::detect_runtimes().into_iter().map(|(n, _)| n).collect();
            if runtimes.is_empty() {
                "procfs cgroup monitoring active; no container runtime sockets detected".into()
            } else {
                format!("detected runtimes: {}", runtimes.join(", "))
            }
        };
        #[cfg(not(target_os = "linux"))]
        let detail = "container_activity collector requires Linux".to_string();

        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail,
            last_cursor: self.last_cursor.clone(),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        #[cfg(not(target_os = "linux"))]
        {
            return Err(CollectorError::Unsupported(
                "container_activity collector requires Linux".into(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let ts = now_ns();
            let mut events = Vec::new();
            let mut current_containers = HashSet::new();
            let Ok(proc_entries) = fs::read_dir("/proc") else {
                return Err(CollectorError::Unavailable("/proc not readable".into()));
            };

            for entry in proc_entries.flatten() {
                let name = entry.file_name();
                let pid_str = name.to_string_lossy();
                if !pid_str.chars().all(|c| c.is_ascii_digit()) {
                    continue;
                }
                let cgroup_path = entry.path().join("cgroup");
                let Ok(cgroup_text) = fs::read_to_string(&cgroup_path) else {
                    continue;
                };
                if let Some((runtime, container_id)) = Self::extract_container_id(&cgroup_text) {
                    current_containers.insert(container_id.clone());
                    if self.seen_containers.insert(container_id.clone()) {
                        let comm = fs::read_to_string(entry.path().join("comm"))
                            .unwrap_or_default()
                            .trim()
                            .to_string();
                        events.push(normalize_with_provenance(
                            "container",
                            "container_detected",
                            self.id(),
                            "procfs_cgroup",
                            Some(ts),
                            self.availability(),
                            serde_json::json!({
                                "runtime": runtime,
                                "container_id": container_id,
                                "pid": pid_str.parse::<u32>().ok(),
                                "process_name": comm,
                                "attribution_quality": "cgroup_match",
                            }),
                        ));
                    }
                }
            }

            // Detect container terminations
            let removed: Vec<String> = self
                .seen_containers
                .difference(&current_containers)
                .cloned()
                .collect();
            for cid in removed {
                self.seen_containers.remove(&cid);
                events.push(normalize_with_provenance(
                    "container",
                    "container_exited",
                    self.id(),
                    "procfs_cgroup",
                    Some(ts),
                    self.availability(),
                    serde_json::json!({
                        "container_id": cid,
                        "attribution_quality": "cgroup_match",
                    }),
                ));
            }

            self.last_cursor = Some(ts.to_string());
            Ok(events)
        }
    }
}
