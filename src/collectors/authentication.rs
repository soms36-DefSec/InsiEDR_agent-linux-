//! Authentication and identity monitoring via Linux Audit logs, auth.log, and secure logs.

use crate::collectors::event_normalizer::normalize_with_provenance;
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;
use serde_json::json;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::Path;

const AUTH_LOG_PATHS: &[&str] = &[
    "/var/log/audit/audit.log",
    "/var/log/auth.log",
    "/var/log/secure",
];

#[derive(Debug, Default)]
pub struct AuthenticationCollector {
    cursors: HashMap<String, u64>,
}

impl AuthenticationCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn classify_line(line: &str) -> Option<&'static str> {
        let l = line.to_ascii_lowercase();
        if l.contains("type=user_auth") || l.contains("accepted password") || l.contains("accepted publickey") {
            Some("auth_success")
        } else if l.contains("failed password") || l.contains("authentication failure") || l.contains("res=failed") {
            Some("auth_failure")
        } else if l.contains("sudo:") || l.contains("type=user_cmd") {
            Some("sudo_event")
        } else if l.contains("sshd[") || l.contains("sshd:") {
            Some("ssh_activity")
        } else if l.contains("useradd") || l.contains("usermod") || l.contains("userdel")
            || l.contains("groupadd") || l.contains("groupmod") || l.contains("type=add_user")
            || l.contains("type=add_group")
        {
            Some("account_change")
        } else if l.contains("pam_") {
            Some("pam_event")
        } else if l.contains("session opened") || l.contains("type=user_start") {
            Some("session_open")
        } else if l.contains("session closed") || l.contains("type=user_end") {
            Some("session_close")
        } else {
            None
        }
    }
}

impl Collector for AuthenticationCollector {
    fn id(&self) -> &str {
        "authentication"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec!["CAP_AUDIT_READ".into(), "CAP_DAC_READ_SEARCH".into()],
            requires_user_session: false,
            fallback_source: Some("auth_log".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        let caps = HostCapabilities::detect();
        if !caps.is_linux {
            return AvailabilityStatus::Unsupported;
        }
        let any_exists = AUTH_LOG_PATHS.iter().any(|p| Path::new(p).exists());
        if caps.audit_available || any_exists {
            AvailabilityStatus::Available
        } else if caps.journald_available {
            AvailabilityStatus::Degraded
        } else {
            AvailabilityStatus::Unavailable
        }
    }

    fn health(&self) -> CollectorHealth {
        let cursor_summary = self
            .cursors
            .iter()
            .map(|(k, v)| format!("{k}@{v}"))
            .collect::<Vec<_>>()
            .join(",");
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: "Linux audit/auth log tail with byte-offset cursors".to_string(),
            last_cursor: if cursor_summary.is_empty() {
                None
            } else {
                Some(cursor_summary)
            },
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail == AvailabilityStatus::Unsupported {
            return Err(CollectorError::Unsupported(
                "authentication collector requires Linux".into(),
            ));
        }

        let mut events = Vec::new();
        let mut saw_permission_denied = false;
        let mut readable_source_found = false;

        for path_str in AUTH_LOG_PATHS {
            let path = Path::new(path_str);
            if !path.exists() {
                continue;
            }
            let mut file = match File::open(path) {
                Ok(f) => {
                    readable_source_found = true;
                    f
                }
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    saw_permission_denied = true;
                    continue;
                }
                Err(_) => continue,
            };

            let file_len = file.metadata().map(|m| m.len()).unwrap_or(0);
            let offset = self.cursors.get(*path_str).copied().unwrap_or(file_len);
            let start_pos = if file_len < offset { 0 } else { offset };
            let _ = file.seek(SeekFrom::Start(start_pos));

            let mut reader = BufReader::new(file);
            let mut line = String::new();
            let mut new_offset = start_pos;
            while let Ok(bytes) = reader.read_line(&mut line) {
                if bytes == 0 {
                    break;
                }
                new_offset += bytes as u64;
                if let Some(action) = Self::classify_line(&line) {
                    events.push(normalize_with_provenance(
                        "authentication",
                        action,
                        self.id(),
                        if path_str.contains("audit") {
                            "linux_audit"
                        } else {
                            "auth_log"
                        },
                        None,
                        avail,
                        json!({
                            "log_source": path_str,
                            "raw_line": line.trim(),
                        }),
                    ));
                }
                line.clear();
            }
            self.cursors.insert((*path_str).to_string(), new_offset);
        }

        if !readable_source_found && saw_permission_denied {
            return Err(CollectorError::PermissionDenied(
                "read access denied to audit/auth logs".into(),
            ));
        }

        Ok(events)
    }
}
