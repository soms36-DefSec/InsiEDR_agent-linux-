//! InsiEDR Linux Endpoint Agent core library.
//!
//! Organizes the Linux-native runtime, capability detection, eBPF integration,
//! telemetry collectors, local detection engine, active response controls,
//! durable SQLite WAL spool, cryptography, protocol contracts, transport,
//! optional user-session broker, and shared utilities.

pub mod broker;
pub mod collectors;
pub mod control;
pub mod core;
pub mod crypto;
pub mod ebpf;
pub mod engine;
pub mod linux;
pub mod protocol;
pub mod spool;
pub mod transport;
pub mod utils;
