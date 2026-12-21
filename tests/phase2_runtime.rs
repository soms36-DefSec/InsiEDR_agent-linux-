//! Phase 2 integration tests: service lifecycle, config reload, supervisor isolation,
//! IPC framing & HMAC authentication, session state, resource governor, and recovery.

use insiedr_linux::collectors::registry::CollectorRegistry;
use insiedr_linux::collectors::traits::{
    AvailabilityStatus, Collector, CollectorCapability, CollectorError, NormalizedEvent,
};
use insiedr_linux::core::config::{AgentConfig, ConfigManager};
use insiedr_linux::core::diagnostics::build_diagnostics_report;
use insiedr_linux::core::governor::{
    GovernorDecision, PressureLevel, ResourceGovernor, ResourceLimits, ResourceUsage,
};
use insiedr_linux::core::ipc::{
    client_authenticate, read_frame, server_authenticate, write_frame, IpcAuthenticator, IpcError,
    IpcMessage,
};
use insiedr_linux::core::service::{ServiceRuntime, ServiceState};
use insiedr_linux::core::session::{
    SessionDiscoveryMode, SessionInfo, SessionManager, SessionState,
};
use insiedr_linux::core::supervisor::{CollectorRuntimeState, Supervisor, SupervisorConfig};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{duplex, AsyncWriteExt};

fn sample_config() -> AgentConfig {
    AgentConfig {
        server_url: "https://127.0.0.1:5000".into(),
        agent_id: "INSIEDR-LINUX-TEST".into(),
        crypto: Default::default(),
        schedule: Default::default(),
        transport: Default::default(),
        spool: Default::default(),
        security: Default::default(),
        ebpf: Default::default(),
    }
}

struct TestCollector {
    id: String,
    should_fail: Arc<AtomicBool>,
}

impl TestCollector {
    fn new(id: &str, should_fail: Arc<AtomicBool>) -> Self {
        Self {
            id: id.to_string(),
            should_fail,
        }
    }
}

impl Collector for TestCollector {
    fn id(&self) -> &str {
        &self.id
    }

    fn version(&self) -> &str {
        "0.1.0"
    }

    fn capability(&self) -> CollectorCapability {
        CollectorCapability {
            id: self.id.clone(),
            version: "0.1.0".into(),
            requires_ebpf: false,
            requires_root_or_caps: vec![],
            requires_user_session: false,
            fallback_source: None,
        }
    }

    fn availability(&self) -> AvailabilityStatus {
        AvailabilityStatus::Available
    }

    fn collect(&mut self) -> Result<Vec<NormalizedEvent>, CollectorError> {
        if self.should_fail.load(Ordering::SeqCst) {
            Err(CollectorError::Runtime(
                "simulated collector failure".into(),
            ))
        } else {
            Ok(vec![])
        }
    }
}

#[tokio::test]
async fn service_startup_and_graceful_shutdown() {
    let mut runtime = ServiceRuntime::new(sample_config(), None, ResourceLimits::default())
        .expect("runtime init");
    assert_eq!(runtime.state(), ServiceState::Starting);

    let shutdown = runtime.shutdown.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        shutdown.trigger();
    });

    runtime.run().await.expect("service run");
    assert_eq!(runtime.state(), ServiceState::Stopped);
}

#[test]
fn config_validation_and_safe_reload() {
    let mut bad = sample_config();
    bad.server_url = "ftp://invalid".into();
    assert!(bad.validate().is_err());

    let mut bad_wm = sample_config();
    bad_wm.spool.high_watermark_percent = 95;
    bad_wm.spool.critical_watermark_percent = 90;
    assert!(bad_wm.validate().is_err());

    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("agent.json");
    let initial = sample_config();
    std::fs::write(&cfg_path, serde_json::to_string(&initial).unwrap()).unwrap();

    let manager = ConfigManager::new(initial, Some(cfg_path.clone())).expect("manager");
    let mut updated = sample_config();
    updated.agent_id = "INSIEDR-RELOADED".into();
    std::fs::write(&cfg_path, serde_json::to_string(&updated).unwrap()).unwrap();
    let reloaded = manager.reload_from_disk().expect("valid reload");
    assert_eq!(reloaded.agent_id, "INSIEDR-RELOADED");

    // Write invalid config and verify previous valid config is preserved.
    std::fs::write(&cfg_path, "{ not valid json").unwrap();
    assert!(manager.reload_from_disk().is_err());
    assert_eq!(manager.current().agent_id, "INSIEDR-RELOADED");
}

#[test]
fn duplicate_collector_prevention() {
    let mut reg = CollectorRegistry::new();
    let ok = Arc::new(AtomicBool::new(false));
    reg.try_register(Box::new(TestCollector::new("alpha", ok.clone())))
        .expect("first register");
    assert!(reg
        .try_register(Box::new(TestCollector::new("alpha", ok.clone())))
        .is_err());
    assert_eq!(reg.len(), 1);

    let mut sup = Supervisor::new();
    sup.register(Box::new(TestCollector::new("beta", ok.clone())))
        .expect("first supervisor register");
    assert!(sup
        .register(Box::new(TestCollector::new("beta", ok)))
        .is_err());
    assert_eq!(sup.len(), 1);
}

#[tokio::test]
async fn supervisor_isolates_failure_and_recovers() {
    let mut sup = Supervisor::with_config(SupervisorConfig {
        max_consecutive_failures: 1,
        backoff_base_ms: 60_000,
        backoff_max_ms: 60_000,
    });
    let fail_a = Arc::new(AtomicBool::new(true));
    let fail_b = Arc::new(AtomicBool::new(false));
    sup.register(Box::new(TestCollector::new("failing", fail_a.clone())))
        .unwrap();
    sup.register(Box::new(TestCollector::new("healthy", fail_b)))
        .unwrap();

    let report = sup.run_cycle().await;
    assert_eq!(report.collectors_run, 2);
    assert_eq!(report.collectors_failed, 1);

    let statuses = sup.statuses();
    let failing = statuses.iter().find(|s| s.id == "failing").unwrap();
    let healthy = statuses.iter().find(|s| s.id == "healthy").unwrap();
    assert_eq!(failing.state, CollectorRuntimeState::Failed);
    assert_eq!(healthy.state, CollectorRuntimeState::Running);

    // Recover the failing collector.
    fail_a.store(false, Ordering::SeqCst);
    sup.reset_collector("failing").unwrap();
    let report2 = sup.run_cycle().await;
    assert_eq!(report2.collectors_failed, 0);
    let statuses2 = sup.statuses();
    let recovered = statuses2.iter().find(|s| s.id == "failing").unwrap();
    assert_eq!(recovered.state, CollectorRuntimeState::Running);
}

#[tokio::test]
async fn ipc_auth_success_failure_and_malformed_frame() {
    let server_auth = IpcAuthenticator::new(b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
    let wrong_auth = IpcAuthenticator::new(b"fedcba9876543210fedcba9876543210".to_vec()).unwrap();

    // Valid handshake + ping/pong.
    let (mut client, mut server) = duplex(4096);
    let s_auth = server_auth.clone();
    let server_task = tokio::spawn(async move {
        let client_id = server_authenticate(&mut server, &s_auth).await.unwrap();
        assert_eq!(client_id, "broker-1");
        let msg = read_frame(&mut server).await.unwrap();
        assert!(matches!(msg.payload, IpcMessage::Ping));
        write_frame(&mut server, IpcMessage::Pong).await.unwrap();
    });
    client_authenticate(&mut client, &server_auth, "broker-1", "nonce-1")
        .await
        .expect("auth should succeed");
    write_frame(&mut client, IpcMessage::Ping).await.unwrap();
    let reply = read_frame(&mut client).await.unwrap();
    assert!(matches!(reply.payload, IpcMessage::Pong));
    server_task.await.unwrap();

    // Invalid secret must be rejected.
    let (mut client2, mut server2) = duplex(4096);
    let s_auth2 = server_auth.clone();
    let server_task2 =
        tokio::spawn(async move { server_authenticate(&mut server2, &s_auth2).await });
    let err = client_authenticate(&mut client2, &wrong_auth, "broker-1", "nonce-2").await;
    assert!(matches!(err, Err(IpcError::AuthenticationFailed(_))));
    assert!(server_task2.await.unwrap().is_err());

    // Disconnect handling.
    let (client3, mut server3) = duplex(4096);
    drop(client3);
    assert!(matches!(
        read_frame(&mut server3).await,
        Err(IpcError::Disconnected)
    ));

    // Malformed oversized frame header must be rejected.
    let (mut client4, mut server4) = duplex(4096);
    let huge_len: u32 = 1024 * 1024;
    client4.write_all(&huge_len.to_be_bytes()).await.unwrap();
    assert!(matches!(
        read_frame(&mut server4).await,
        Err(IpcError::FrameTooLarge(_))
    ));
}

#[test]
fn session_manager_supports_headless_and_broker_states() {
    let headless = SessionManager::new(false);
    assert_eq!(headless.mode(), SessionDiscoveryMode::Headless);
    assert!(headless.active_sessions().is_empty());

    let mgr = SessionManager::new(true);
    assert_eq!(mgr.mode(), SessionDiscoveryMode::BrokerUnavailable);
    mgr.mark_broker_connected();
    assert_eq!(mgr.mode(), SessionDiscoveryMode::DesktopBrokerConnected);

    mgr.upsert_session(
        SessionInfo {
            session_id: "s1".into(),
            username: "alice".into(),
            uid: 1000,
            session_type: "wayland".into(),
        },
        SessionState::Active,
    );
    assert_eq!(mgr.active_sessions().len(), 1);

    mgr.mark_broker_disconnected(true);
    assert_eq!(mgr.mode(), SessionDiscoveryMode::BrokerUnavailable);
    assert!(mgr.active_sessions().is_empty());
}

#[tokio::test]
async fn resource_governor_enforces_limits_and_concurrency() {
    let gov = ResourceGovernor::new(ResourceLimits {
        max_memory_mb: 100,
        max_cpu_percent: 10.0,
        max_collector_concurrency: 2,
        max_disk_io_mb_per_sec: 5,
    });

    let ok = ResourceUsage {
        memory_mb: 40,
        cpu_percent: 2.0,
        disk_io_mb_per_sec: 1,
        active_collectors: 1,
    };
    assert_eq!(gov.evaluate(&ok), GovernorDecision::Allow);
    assert_eq!(gov.pressure_level(&ok), PressureLevel::Normal);

    let mem_over = ResourceUsage {
        memory_mb: 120,
        ..ok.clone()
    };
    assert!(matches!(
        gov.evaluate(&mem_over),
        GovernorDecision::Deny { .. }
    ));
    assert_eq!(gov.pressure_level(&mem_over), PressureLevel::Critical);

    let cpu_over = ResourceUsage {
        cpu_percent: 25.0,
        ..ok.clone()
    };
    assert!(matches!(
        gov.evaluate(&cpu_over),
        GovernorDecision::Throttle { .. }
    ));

    let io_over = ResourceUsage {
        disk_io_mb_per_sec: 8,
        ..ok
    };
    assert!(matches!(
        gov.evaluate(&io_over),
        GovernorDecision::Throttle { .. }
    ));

    let _slot1 = gov.try_acquire_slot().expect("slot 1");
    let _slot2 = gov.try_acquire_slot().expect("slot 2");
    assert!(gov.try_acquire_slot().is_none());
}

#[test]
fn diagnostics_report_captures_runtime_health() {
    let runtime = ServiceRuntime::new(sample_config(), None, ResourceLimits::default()).unwrap();
    let health = runtime.health_report();
    assert!(health.snapshot.healthy);
    let diag = build_diagnostics_report("running", health);
    assert_eq!(diag.metadata.agent_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(diag.service_state, "running");
}
