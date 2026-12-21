//! DNS telemetry collector.
//!
//! Captures resolver configuration metadata from `/etc/resolv.conf` and emits
//! honest degraded status when eBPF/packet-level DNS capture is unavailable.
//! Does NOT fabricate DNS query attribution from socket activity alone.

use std::fs;
use std::path::Path;

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};

#[derive(Debug, Default)]
pub struct DnsCollector {
    last_resolvers: Vec<String>,
    initialized: bool,
    last_cursor: Option<String>,
}

impl DnsCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn read_resolvers() -> Vec<String> {
        let Ok(content) = fs::read_to_string(Path::new("/etc/resolv.conf")) else {
            return Vec::new();
        };
        content
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix("nameserver") {
                    let ip = rest.trim();
                    if !ip.is_empty() {
                        return Some(ip.to_string());
                    }
                }
                None
            })
            .collect()
    }
}

impl Collector for DnsCollector {
    fn id(&self) -> &str {
        "dns"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: true,
            requires_root_or_caps: vec!["CAP_BPF".into(), "CAP_NET_ADMIN".into()],
            requires_user_session: false,
            fallback_source: Some("resolv_conf".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        #[cfg(target_os = "linux")]
        {
            AvailabilityStatus::Degraded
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
            detail: "eBPF DNS capture not yet loaded; tracking /etc/resolv.conf resolver configuration only (no fabricated DNS queries)".into(),
            last_cursor: self.last_cursor.clone(),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        #[cfg(not(target_os = "linux"))]
        {
            return Err(CollectorError::Unsupported(
                "dns collector requires Linux".into(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let resolvers = Self::read_resolvers();
            let ts = now_ns();
            if self.initialized && resolvers == self.last_resolvers {
                self.last_cursor = Some(ts.to_string());
                return Ok(Vec::new());
            }
            let action = if self.initialized {
                "dns_resolver_changed"
            } else {
                "dns_resolver_snapshot"
            };
            self.last_resolvers = resolvers.clone();
            self.initialized = true;
            self.last_cursor = Some(ts.to_string());

            Ok(vec![normalize_with_provenance(
                "dns",
                action,
                self.id(),
                "resolv_conf",
                Some(ts),
                self.availability(),
                serde_json::json!({
                    "resolvers": resolvers,
                    "attribution_quality": "configuration_only",
                }),
            )])
        }
    }
}
