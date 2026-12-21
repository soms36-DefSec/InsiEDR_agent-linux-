//! Shared user-space decoding definitions for eBPF CO-RE ring-buffer events.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbpfEventKind {
    ProcessExec,
    ProcessExit,
    NetworkConnect,
    FileOpen,
    PrivilegeChange,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfEventHeader {
    pub kind: EbpfEventKind,
    pub pid: u32,
    pub ppid: u32,
    pub tid: u32,
    pub uid: u32,
    pub gid: u32,
    pub timestamp_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EbpfEventRecord {
    pub header: EbpfEventHeader,
    pub comm: String,
    pub target: String,
    pub flags: u32,
}
