//! InsiEDR Linux endpoint service daemon.

use insiedr_linux::core::config::AgentConfig;
use insiedr_linux::core::service::run_service;
use std::path::Path;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cfg_path = Path::new("/etc/insiedr/agent_config.toml");
    let config = if cfg_path.exists() {
        AgentConfig::load_from_path(cfg_path)?
    } else {
        AgentConfig {
            server_url: "https://127.0.0.1:5000".into(),
            agent_id: "INSIEDR-LINUX-DEV".into(),
            crypto: Default::default(),
            schedule: Default::default(),
            transport: Default::default(),
            spool: Default::default(),
            security: Default::default(),
            ebpf: Default::default(),
        }
    };

    run_service(config).await
}
