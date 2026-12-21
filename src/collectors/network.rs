//! Network monitoring via procfs (`/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`).

use crate::collectors::event_normalizer::normalize_with_provenance;
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Debug, Default)]
pub struct NetworkCollector {
    known_sockets: HashSet<String>,
    initialized: bool,
}

impl NetworkCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn parse_ipv4_hex(hex: &str) -> String {
        if let Ok(val) = u32::from_str_radix(hex, 16) {
            Ipv4Addr::from(val.to_be()).to_string()
        } else {
            hex.to_string()
        }
    }

    fn parse_ipv6_hex(hex: &str) -> String {
        if let Ok(val) = u128::from_str_radix(hex, 16) {
            Ipv6Addr::from(val).to_string()
        } else {
            hex.to_string()
        }
    }

    fn parse_endpoint(raw: &str, is_v6: bool) -> (String, u16) {
        if let Some((ip_hex, port_hex)) = raw.split_once(':') {
            let ip = if is_v6 {
                Self::parse_ipv6_hex(ip_hex)
            } else {
                Self::parse_ipv4_hex(ip_hex)
            };
            let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);
            (ip, port)
        } else {
            (raw.to_string(), 0)
        }
    }

    fn state_name(code: &str) -> &'static str {
        match code {
            "01" => "ESTABLISHED",
            "02" => "SYN_SENT",
            "03" => "SYN_RECV",
            "06" => "TIME_WAIT",
            "0A" => "LISTEN",
            _ => "OTHER",
        }
    }
}

impl Collector for NetworkCollector {
    fn id(&self) -> &str {
        "network"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec!["CAP_NET_ADMIN".into()],
            requires_user_session: false,
            fallback_source: Some("proc_net".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        let caps = HostCapabilities::detect();
        if !caps.is_linux {
            AvailabilityStatus::Unsupported
        } else if std::path::Path::new("/proc/net/tcp").exists() {
            if caps.ebpf_supported {
                AvailabilityStatus::Available
            } else {
                AvailabilityStatus::Degraded
            }
        } else {
            AvailabilityStatus::Unavailable
        }
    }

    fn health(&self) -> CollectorHealth {
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: "/proc/net/{tcp,tcp6,udp} socket monitor".to_string(),
            last_cursor: Some(format!("sockets={}", self.known_sockets.len())),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail == AvailabilityStatus::Unsupported {
            return Err(CollectorError::Unsupported(
                "network collector requires Linux /proc/net".into(),
            ));
        }

        let sources = [
            ("/proc/net/tcp", "tcp", false),
            ("/proc/net/tcp6", "tcp6", true),
            ("/proc/net/udp", "udp", false),
        ];

        let mut current = HashSet::new();
        let mut events = Vec::new();

        for (path, proto, is_v6) in sources {
            let Ok(content) = fs::read_to_string(path) else {
                continue;
            };
            for line in content.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 10 {
                    continue;
                }
                let (local_ip, local_port) = Self::parse_endpoint(parts[1], is_v6);
                let (remote_ip, remote_port) = Self::parse_endpoint(parts[2], is_v6);
                let state = Self::state_name(parts[3]);
                let uid = parts[7].parse::<u32>().unwrap_or(0);
                let inode = parts[9];
                let key = format!("{proto}:{local_ip}:{local_port}->{remote_ip}:{remote_port}:{state}");
                current.insert(key.clone());

                if self.initialized && !self.known_sockets.contains(&key) {
                    let action = if state == "LISTEN" {
                        "socket_listen"
                    } else {
                        "network_connection_open"
                    };
                    events.push(normalize_with_provenance(
                        "network",
                        action,
                        self.id(),
                        "proc_net",
                        None,
                        avail,
                        json!({
                            "protocol": proto,
                            "local_address": local_ip,
                            "local_port": local_port,
                            "remote_address": remote_ip,
                            "remote_port": remote_port,
                            "state": state,
                            "uid": uid,
                            "inode": inode,
                        }),
                    ));
                }
            }
        }

        self.known_sockets = current;
        self.initialized = true;
        Ok(events)
    }
}
