//! Smoke tests verifying the Phase 1 architectural foundation compiles and behaves cleanly.

use insiedr_linux::collectors::process_watcher::ProcessWatcherCollector;
use insiedr_linux::collectors::registry::CollectorRegistry;
use insiedr_linux::collectors::traits::{AvailabilityStatus, Collector};
use insiedr_linux::core::config::AgentConfig;
use insiedr_linux::core::window::{TelemetryWindow, DEFAULT_WINDOW_SECS};
use insiedr_linux::spool::sqlite_spool::SqliteSpool;
use insiedr_linux::utils::redaction::redact_command_line;

#[test]
fn telemetry_window_half_open_boundaries() {
    let w = TelemetryWindow::for_timestamp(185, DEFAULT_WINDOW_SECS);
    assert_eq!(w.start_epoch_secs, 180);
    assert_eq!(w.end_epoch_secs, 360);
    assert!(w.contains(180));
    assert!(w.contains(359));
    assert!(!w.contains(360));
}

#[test]
fn collector_registry_reports_honest_availability() {
    let mut reg = CollectorRegistry::new();
    reg.register(Box::new(ProcessWatcherCollector::new()));
    assert_eq!(reg.len(), 1);
    let health = reg.health_snapshot();
    assert_eq!(health[0].id, "process_watcher");
    #[cfg(not(target_os = "linux"))]
    assert_eq!(health[0].status, AvailabilityStatus::Unsupported);
}

#[test]
fn sqlite_spool_initializes_wal_schema_in_memory() {
    let spool = SqliteSpool::open_in_memory().expect("spool schema should initialize");
    assert_eq!(spool.queue_depth().expect("queue depth query"), 0);
}

#[test]
fn config_validation_rejects_empty_agent_id() {
    let cfg = AgentConfig {
        server_url: "https://127.0.0.1:5000".into(),
        agent_id: "".into(),
        crypto: Default::default(),
        schedule: Default::default(),
        transport: Default::default(),
        spool: Default::default(),
        security: Default::default(),
        ebpf: Default::default(),
    };
    assert!(cfg.validate().is_err());
}

#[test]
fn redaction_hides_sensitive_arguments() {
    assert_eq!(
        redact_command_line("curl -H 'Authorization: token abc' https://example.com"),
        "[REDACTED_SENSITIVE_ARGS]"
    );
    assert_eq!(redact_command_line("ls -la /tmp"), "ls -la /tmp");
}
