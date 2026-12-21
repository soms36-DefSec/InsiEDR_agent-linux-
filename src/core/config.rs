//! Typed agent configuration loaded from TOML/JSON with validation and safe atomic reload.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::sync::watch;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read configuration file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML configuration: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("failed to parse JSON configuration: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid configuration value: {0}")]
    Validation(String),
    #[error("no configuration file path configured for reload")]
    NoPath,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub server_url: String,
    pub agent_id: String,
    #[serde(default)]
    pub crypto: CryptoConfig,
    #[serde(default)]
    pub schedule: ScheduleConfig,
    #[serde(default)]
    pub transport: TransportConfig,
    #[serde(default)]
    pub spool: SpoolConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub ebpf: EbpfConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoConfig {
    pub scheme: String,
    pub key_id: String,
    pub key_provider: String,
    pub key_path: String,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            scheme: "aes-256-gcm".into(),
            key_id: "default".into(),
            key_provider: "file".into(),
            key_path: "/etc/insiedr/keys/agent.key".into(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleConfig {
    pub heartbeat_interval_secs: u64,
    pub collection_interval_secs: u64,
    pub snapshot_interval_secs: u64,
    pub window_interval_secs: u64,
    pub phase_offset_jitter_ms: u64,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            heartbeat_interval_secs: 180,
            collection_interval_secs: 60,
            snapshot_interval_secs: 300,
            window_interval_secs: 180,
            phase_offset_jitter_ms: 2000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportConfig {
    pub use_batch_ingest: bool,
    pub serialization_format: String,
    pub compression_algorithm: String,
    pub compression_level: i32,
    pub batch_max_events: usize,
    pub batch_max_uncompressed_bytes: usize,
    pub batch_flush_interval_ms: u64,
    pub critical_lane_min_interval_ms: u64,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            use_batch_ingest: true,
            serialization_format: "protobuf".into(),
            compression_algorithm: "zstd".into(),
            compression_level: 3,
            batch_max_events: 500,
            batch_max_uncompressed_bytes: 1_048_576,
            batch_flush_interval_ms: 5000,
            critical_lane_min_interval_ms: 5000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpoolConfig {
    pub db_path: String,
    pub max_size_mb: u64,
    pub high_watermark_percent: u8,
    pub critical_watermark_percent: u8,
    pub recovery_packing_enabled: bool,
    pub recovery_pack_max_windows: usize,
}

impl Default for SpoolConfig {
    fn default() -> Self {
        Self {
            db_path: "/var/lib/insiedr/spool.db".into(),
            max_size_mb: 512,
            high_watermark_percent: 75,
            critical_watermark_percent: 90,
            recovery_packing_enabled: true,
            recovery_pack_max_windows: 6,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub policy_matrix_path: String,
    pub audit_only_mode: bool,
    pub autonomous_containment_enabled: bool,
    pub redact_command_lines: bool,
    pub desktop_broker_enabled: bool,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            policy_matrix_path: "/etc/insiedr/policy_matrix.json".into(),
            audit_only_mode: true,
            autonomous_containment_enabled: false,
            redact_command_lines: true,
            desktop_broker_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfConfig {
    pub enabled: bool,
    pub require_btf: bool,
    pub allow_fallback: bool,
    pub ring_buffer_bytes: usize,
}

impl Default for EbpfConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            require_btf: false,
            allow_fallback: true,
            ring_buffer_bytes: 262_144,
        }
    }
}

impl AgentConfig {
    /// Load configuration from a TOML or JSON file based on extension.
    pub fn load_from_path(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path)?;
        let cfg: Self = match path.extension().and_then(|s| s.to_str()) {
            Some("json") => serde_json::from_str(&raw)?,
            _ => toml::from_str(&raw)?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let url = self.server_url.trim();
        if url.is_empty() {
            return Err(ConfigError::Validation(
                "server_url must not be empty".into(),
            ));
        }
        if !url.starts_with("https://") && !url.starts_with("http://") {
            return Err(ConfigError::Validation(
                "server_url must start with http:// or https://".into(),
            ));
        }
        if self.agent_id.trim().is_empty() {
            return Err(ConfigError::Validation("agent_id must not be empty".into()));
        }
        if self.schedule.heartbeat_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "heartbeat_interval_secs must be greater than zero".into(),
            ));
        }
        if self.schedule.collection_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "collection_interval_secs must be greater than zero".into(),
            ));
        }
        if self.schedule.snapshot_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "snapshot_interval_secs must be greater than zero".into(),
            ));
        }
        if self.schedule.window_interval_secs == 0 {
            return Err(ConfigError::Validation(
                "window_interval_secs must be greater than zero".into(),
            ));
        }
        if self.transport.batch_max_events == 0 {
            return Err(ConfigError::Validation(
                "batch_max_events must be greater than zero".into(),
            ));
        }
        if self.transport.batch_max_uncompressed_bytes == 0 {
            return Err(ConfigError::Validation(
                "batch_max_uncompressed_bytes must be greater than zero".into(),
            ));
        }
        if self.spool.critical_watermark_percent > 100 {
            return Err(ConfigError::Validation(
                "spool critical_watermark_percent must be <= 100".into(),
            ));
        }
        if self.spool.high_watermark_percent >= self.spool.critical_watermark_percent {
            return Err(ConfigError::Validation(
                "spool high_watermark_percent must be less than critical_watermark_percent".into(),
            ));
        }
        if self.ebpf.ring_buffer_bytes == 0 {
            return Err(ConfigError::Validation(
                "ebpf ring_buffer_bytes must be greater than zero".into(),
            ));
        }
        Ok(())
    }
}

/// Manages validated configuration state with safe atomic reload via watch channels.
/// If a reload fails validation or parsing, the last known valid configuration is preserved.
#[derive(Clone)]
pub struct ConfigManager {
    tx: watch::Sender<AgentConfig>,
    rx: watch::Receiver<AgentConfig>,
    source_path: Option<PathBuf>,
}

impl ConfigManager {
    pub fn new(initial: AgentConfig, source_path: Option<PathBuf>) -> Result<Self, ConfigError> {
        initial.validate()?;
        let (tx, rx) = watch::channel(initial);
        Ok(Self {
            tx,
            rx,
            source_path,
        })
    }

    pub fn current(&self) -> AgentConfig {
        self.rx.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<AgentConfig> {
        self.rx.clone()
    }

    pub fn source_path(&self) -> Option<&Path> {
        self.source_path.as_deref()
    }

    /// Validate and atomically publish a new configuration.
    pub fn apply(&self, new_config: AgentConfig) -> Result<(), ConfigError> {
        new_config.validate()?;
        let _ = self.tx.send(new_config);
        info!("configuration updated atomically");
        Ok(())
    }

    /// Reload configuration from the configured file path.
    /// Leaves the active configuration unchanged if loading or validation fails.
    pub fn reload_from_disk(&self) -> Result<AgentConfig, ConfigError> {
        let path = self.source_path.as_deref().ok_or(ConfigError::NoPath)?;
        match AgentConfig::load_from_path(path) {
            Ok(cfg) => {
                let _ = self.tx.send(cfg.clone());
                info!(path = %path.display(), "configuration reloaded from disk");
                Ok(cfg)
            }
            Err(err) => {
                warn!(
                    path = %path.display(),
                    error = %err,
                    "configuration reload rejected; retaining previous valid configuration"
                );
                Err(err)
            }
        }
    }
}
