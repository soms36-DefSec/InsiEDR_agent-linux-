//! Logon and session telemetry collector.
//!
//! Tracks active Linux login sessions from `/run/systemd/sessions` and
//! parses binary `utmp`/`wtmp`/`btmp` records via `libc::utmpx` with
//! byte-offset cursor recovery and file rotation/truncation handling.
//! Avoids duplicating authentication events already emitted by `authentication`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};

#[derive(Debug, Default)]
pub struct LogonCollector {
    active_sessions: HashSet<String>,
    file_offsets: HashMap<String, u64>,
    last_cursor: Option<String>,
}

impl LogonCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn parse_session_file(path: &Path) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = trimmed.split_once('=') {
                    match k {
                        "USER" | "UID" | "TTY" | "REMOTE_HOST" | "TYPE" | "CLASS" | "SERVICE" => {
                            map.insert(k.to_lowercase(), serde_json::json!(v));
                        }
                        _ => {}
                    }
                }
            }
        }
        serde_json::Value::Object(map)
    }

    #[cfg(target_os = "linux")]
    fn read_utmpx_records(&mut self, path: &str, default_action: &str, ts: i64) -> Vec<NormalizedEvent> {
        use std::ffi::CStr;
        use std::io::{Read, Seek, SeekFrom};
        use std::mem;

        let mut events = Vec::new();
        let Ok(mut file) = fs::File::open(path) else {
            return events;
        };
        let Ok(meta) = file.metadata() else {
            return events;
        };
        let file_len = meta.len();
        let rec_size = mem::size_of::<libc::utmpx>() as u64;
        if rec_size == 0 {
            return events;
        }

        let mut offset = *self.file_offsets.get(path).unwrap_or(&0);
        // Handle log rotation or truncation cleanly.
        if file_len < offset {
            offset = 0;
        }
        if file.seek(SeekFrom::Start(offset)).is_err() {
            return events;
        }

        let mut buf = vec![0u8; rec_size as usize];
        let mut read_count = 0usize;
        const MAX_RECORDS_PER_CYCLE: usize = 256;

        while read_count < MAX_RECORDS_PER_CYCLE && file.read_exact(&mut buf).is_ok() {
            offset += rec_size;
            read_count += 1;
            let rec: libc::utmpx = unsafe { (buf.as_ptr() as *const libc::utmpx).read_unaligned() };
            let action = match rec.ut_type {
                libc::USER_PROCESS => default_action,
                libc::DEAD_PROCESS => "logout",
                _ => continue,
            };
            let user = unsafe { CStr::from_ptr(rec.ut_user.as_ptr()) }
                .to_string_lossy()
                .to_string();
            let line = unsafe { CStr::from_ptr(rec.ut_line.as_ptr()) }
                .to_string_lossy()
                .to_string();
            let host = unsafe { CStr::from_ptr(rec.ut_host.as_ptr()) }
                .to_string_lossy()
                .to_string();

            if user.is_empty() {
                continue;
            }

            let event_ts_ns = (rec.ut_tv.tv_sec as i64)
                .saturating_mul(1_000_000_000)
                .saturating_add((rec.ut_tv.tv_usec as i64).saturating_mul(1_000));

            events.push(normalize_with_provenance(
                "session",
                action,
                self.id(),
                path,
                Some(if event_ts_ns > 0 { event_ts_ns } else { ts }),
                AvailabilityStatus::Available,
                serde_json::json!({
                    "user": user,
                    "tty": line,
                    "remote_host": host,
                    "pid": rec.ut_pid,
                    "source_file": path,
                }),
            ));
        }

        self.file_offsets.insert(path.to_string(), offset);
        events
    }
}

impl Collector for LogonCollector {
    fn id(&self) -> &str {
        "logon"
    }

    fn version(&self) -> &str {
        "0.3.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: Vec::new(),
            requires_user_session: false,
            fallback_source: Some("systemd_logind+utmpx".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        #[cfg(target_os = "linux")]
        {
            if Path::new("/run/systemd/sessions").exists()
                || Path::new("/var/log/wtmp").exists()
                || Path::new("/var/run/utmp").exists()
            {
                AvailabilityStatus::Available
            } else {
                AvailabilityStatus::Degraded
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            AvailabilityStatus::Unsupported
        }
    }

    fn health(&self) -> CollectorHealth {
        let detail = format!(
            "active_sessions={}, tracked_log_files={}",
            self.active_sessions.len(),
            self.file_offsets.len()
        );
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
                "logon collector requires Linux".into(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let ts = now_ns();
            let mut events = Vec::new();
            let mut current_sessions = HashSet::new();

            if let Ok(entries) = fs::read_dir("/run/systemd/sessions") {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    if name.ends_with(".ref") {
                        continue;
                    }
                    current_sessions.insert(name.clone());
                    if !self.active_sessions.contains(&name) {
                        let details = Self::parse_session_file(&entry.path());
                        events.push(normalize_with_provenance(
                            "session",
                            "session_opened",
                            self.id(),
                            "systemd_logind",
                            Some(ts),
                            AvailabilityStatus::Available,
                            serde_json::json!({
                                "session_id": name,
                                "details": details,
                            }),
                        ));
                    }
                }
            }

            for old in &self.active_sessions {
                if !current_sessions.contains(old) {
                    events.push(normalize_with_provenance(
                        "session",
                        "session_closed",
                        self.id(),
                        "systemd_logind",
                        Some(ts),
                        AvailabilityStatus::Available,
                        serde_json::json!({
                            "session_id": old,
                        }),
                    ));
                }
            }
            self.active_sessions = current_sessions;

            for (path, action) in [
                ("/var/log/wtmp", "login_success"),
                ("/var/log/btmp", "login_failure"),
            ] {
                if Path::new(path).exists() {
                    events.extend(self.read_utmpx_records(path, action, ts));
                }
            }

            self.last_cursor = Some(ts.to_string());
            Ok(events)
        }
    }
}
