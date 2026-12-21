//! File integrity monitoring (FIM) for critical Linux configuration and system files.

use crate::collectors::event_normalizer::normalize_with_provenance;
use crate::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, CollectorHealth,
    NormalizedEvent,
};
use crate::linux::capabilities::HostCapabilities;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

const CRITICAL_FILES: &[&str] = &[
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/pam.d/common-auth",
    "/etc/pam.d/system-auth",
];

#[derive(Debug, Default)]
pub struct FileIntegrityCollector {
    hashes: HashMap<String, String>,
    initialized: bool,
}

impl FileIntegrityCollector {
    pub fn new() -> Self {
        Self::default()
    }

    fn hash_file(path: &Path) -> Option<String> {
        let bytes = fs::read(path).ok()?;
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        Some(format!("{:x}", hasher.finalize()))
    }
}

impl Collector for FileIntegrityCollector {
    fn id(&self) -> &str {
        "file_integrity"
    }

    fn version(&self) -> &str {
        "0.2.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id().to_string(),
            version: self.version().to_string(),
            requires_ebpf: false,
            requires_root_or_caps: vec!["CAP_DAC_READ_SEARCH".into()],
            requires_user_session: false,
            fallback_source: Some("sha256_baseline".into()),
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        if HostCapabilities::detect().is_linux {
            AvailabilityStatus::Available
        } else {
            AvailabilityStatus::Unsupported
        }
    }

    fn health(&self) -> CollectorHealth {
        CollectorHealth {
            id: self.id().to_string(),
            status: self.availability(),
            detail: "critical file SHA-256 integrity baseline".to_string(),
            last_cursor: Some(format!("files={}", self.hashes.len())),
        }
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        let avail = self.availability();
        if avail != AvailabilityStatus::Available {
            return Err(CollectorError::Unsupported(
                "file_integrity requires Linux".into(),
            ));
        }

        let mut current = HashMap::new();
        let mut events = Vec::new();
        for &p_str in CRITICAL_FILES {
            let p = Path::new(p_str);
            if let Some(hash) = Self::hash_file(p) {
                if self.initialized {
                    if let Some(prev) = self.hashes.get(p_str) {
                        if prev != &hash {
                            events.push(normalize_with_provenance(
                                "file",
                                "file_integrity_changed",
                                self.id(),
                                "sha256_baseline",
                                None,
                                avail,
                                json!({
                                    "path": p_str,
                                    "prev_sha256": prev,
                                    "new_sha256": hash,
                                }),
                            ));
                        }
                    }
                }
                current.insert(p_str.to_string(), hash);
            }
        }
        self.hashes = current;
        self.initialized = true;
        Ok(events)
    }
}
