//! Core agent runtime: lifecycle, configuration, scheduling, health, IPC, and governance.

pub mod config;
pub mod diagnostics;
pub mod event_pipeline;
pub mod governor;
pub mod health;
pub mod ipc;
pub mod privileges;
pub mod service;
pub mod session;
pub mod shutdown;
pub mod state_cache;
pub mod supervisor;
pub mod updater;
pub mod window;
