//! Optional read-only browser history metadata collector.
//!
//! Discovers Chromium, Google Chrome, and Firefox profiles under configured
//! home directories and performs incremental read-only SQLite queries using
//! per-profile cursors. Never reads passwords, cookies, or auth tokens.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::collectors::event_normalizer::{normalize_with_provenance, now_ns};
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};

#[derive(Debug, Clone)]
pub struct BrowserProfile {
    pub browser: &'static str,
    pub history_path: PathBuf,
}

#[derive(Debug, Default)]
pub struct BrowserHistoryCollector {
    profile_roots: Vec<PathBuf>,
    profile_cursors: HashMap<PathBuf, i64>,
    excluded_domains: Vec<String>,
    last_cursor: Option<String>,
}

impl BrowserHistoryCollector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_profile_roots(roots: Vec<PathBuf>) -> Self {
        Self {
            profile_roots: roots,
            profile_cursors: HashMap::new(),
            excluded_domains: Vec::new(),
            last_cursor: None,
        }
    }

    pub fn with_excluded_domains(mut self, domains: Vec<String>) -> Self {
        self.excluded_domains = domains;
        self
    }

    fn discover_profiles(&self) -> Vec<BrowserProfile> {
        let mut found = Vec::new();
        for root in &self.profile_roots {
            let candidates = [
                ("chrome", root.join(".config/google-chrome/Default/History")),
                ("chromium", root.join(".config/chromium/Default/History")),
            ];
            for (browser, path) in candidates {
                if path.exists() {
                    found.push(BrowserProfile {
                        browser,
                        history_path: path,
                    });
                }
            }
            let firefox_dir = root.join(".mozilla/firefox");
            if let Ok(entries) = std::fs::read_dir(&firefox_dir) {
                for entry in entries.flatten() {
                    let places = entry.path().join("places.sqlite");
                    if places.exists() {
                        found.push(BrowserProfile {
                            browser: "firefox",
                            history_path: places,
                        });
                    }
                }
            }
        }
        found
    }

    fn is_excluded(&self, url: &str) -> bool {
        self.excluded_domains.iter().any(|d| url.contains(d))
    }

    fn is_configured(&self) -> bool {
        !self.profile_roots.is_empty() && self.profile_roots.iter().any(|p| Path::new(p).exists())
    }

    fn read_profile_incremental(&mut self, profile: &BrowserProfile, ts: i64) -> Vec<NormalizedEvent> {
        let mut events = Vec::new();
        let last_visit = *self.profile_cursors.get(&profile.history_path).unwrap_or(&0);
        let uri = format!(
            "file:{}?mode=ro&immutable=1",
            profile.history_path.to_string_lossy()
        );
        let Ok(conn) = rusqlite::Connection::open_with_flags(
            &uri,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
        ) else {
            return events;
        };

        let query = match profile.browser {
            "firefox" => {
                "SELECT url, COALESCE(title, ''), COALESCE(last_visit_date, 0) FROM moz_places WHERE COALESCE(last_visit_date, 0) > ?1 ORDER BY last_visit_date ASC LIMIT 128"
            }
            _ => {
                "SELECT url, COALESCE(title, ''), last_visit_time FROM urls WHERE last_visit_time > ?1 ORDER BY last_visit_time ASC LIMIT 128"
            }
        };

        let Ok(mut stmt) = conn.prepare(query) else {
            return events;
        };
        let mut max_seen = last_visit;
        if let Ok(rows) = stmt.query_map([last_visit], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
            ))
        }) {
            for row in rows.flatten() {
                let (url, title, visit_ts) = row;
                if visit_ts > max_seen {
                    max_seen = visit_ts;
                }
                if self.is_excluded(&url) {
                    continue;
                }
                events.push(normalize_with_provenance(
                    "browser_history",
                    "url_visited",
                    self.id(),
                    "sqlite_readonly_incremental",
                    Some(ts),
                    AvailabilityStatus::Available,
                    serde_json::json!({
                        "browser": profile.browser,
                        "url": url,
                        "title": title,
                        "browser_timestamp": visit_ts,
                    }),
                ));
            }
        }
        self.profile_cursors.insert(profile.history_path.clone(), max_seen);
        events
    }
}

impl Collector for BrowserHistoryCollector {
    fn id(&self) -> &str {
        "browser_history"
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
            requires_user_session: true,
            fallback_source: Some("sqlite_readonly".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        #[cfg(target_os = "linux")]
        {
            if self.is_configured() {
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
        let detail = if !self.is_configured() {
            "no browser profile roots configured".into()
        } else {
            format!(
                "tracking {} browser profiles (read-only incremental SQLite; no cookies/passwords)",
                self.profile_cursors.len()
            )
        };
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
                "browser_history collector requires Linux".into(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            if !self.is_configured() {
                return Ok(Vec::new());
            }
            let ts = now_ns();
            let profiles = self.discover_profiles();
            let mut events = Vec::new();
            for profile in profiles {
                events.extend(self.read_profile_incremental(&profile, ts));
            }
            self.last_cursor = Some(ts.to_string());
            Ok(events)
        }
    }
}
