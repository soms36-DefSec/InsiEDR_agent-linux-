//! Coordinated graceful shutdown signal handling (SIGTERM / SIGINT).

use tokio::sync::watch;
use tracing::{info, warn};

/// Broadcastable shutdown signal shared across the service, supervisor, and IPC server.
#[derive(Clone)]
pub struct ShutdownSignal {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
}

impl Default for ShutdownSignal {
    fn default() -> Self {
        let (tx, rx) = watch::channel(false);
        Self { tx, rx }
    }
}

impl ShutdownSignal {
    pub fn new() -> Self {
        Self::default()
    }

    /// Trigger graceful shutdown for all subscribers.
    pub fn trigger(&self) {
        if !*self.rx.borrow() {
            info!("graceful shutdown signal triggered");
            let _ = self.tx.send(true);
        }
    }

    /// Returns true if shutdown has already been triggered.
    pub fn is_triggered(&self) -> bool {
        *self.rx.borrow()
    }

    /// Subscribe to shutdown notifications.
    pub fn subscribe(&self) -> watch::Receiver<bool> {
        self.rx.clone()
    }

    /// Wait asynchronously until shutdown is triggered.
    pub async fn wait(&self) {
        let mut rx = self.subscribe();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }

    /// Spawn a background task listening for OS termination signals (SIGINT, and SIGTERM on Unix).
    pub fn spawn_os_signal_listener(&self) {
        let signal = self.clone();
        tokio::spawn(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal as unix_signal, SignalKind};
                let mut sigterm = match unix_signal(SignalKind::terminate()) {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(error = %e, "failed to install SIGTERM handler");
                        return;
                    }
                };
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if let Err(e) = res {
                            warn!(error = %e, "failed listening for SIGINT");
                        } else {
                            info!("received SIGINT");
                        }
                    }
                    _ = sigterm.recv() => {
                        info!("received SIGTERM");
                    }
                    _ = signal.wait() => {
                        return;
                    }
                }
                signal.trigger();
            }

            #[cfg(not(unix))]
            {
                tokio::select! {
                    res = tokio::signal::ctrl_c() => {
                        if let Err(e) = res {
                            warn!(error = %e, "failed listening for Ctrl+C");
                        } else {
                            info!("received Ctrl+C");
                        }
                    }
                    _ = signal.wait() => {
                        return;
                    }
                }
                signal.trigger();
            }
        });
    }
}
