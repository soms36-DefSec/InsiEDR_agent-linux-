//! Native procfs helpers for process, credential, capability, network, and namespace inspection.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub exe: Option<String>,
    pub cmdline: String,
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    pub cap_eff: Option<String>,
    pub cap_prm: Option<String>,
    pub cap_inh: Option<String>,
    pub cap_bnd: Option<String>,
    pub cap_amb: Option<String>,
    pub state: Option<String>,
    pub cwd: Option<String>,
    pub session_id: Option<u32>,
    pub namespaces: HashMap<String, String>,
}

/// Redact common secret patterns from command-line arguments.
pub fn redact_cmdline(cmdline: &str) -> String {
    let sensitive_keys = [
        "password=", "passwd=", "pwd=", "secret=", "token=", "api_key=", "apikey=",
        "auth=", "authorization=", "bearer ", "private_key=", "pass=",
    ];
    let mut parts = Vec::new();
    for token in cmdline.split_whitespace() {
        let lower = token.to_ascii_lowercase();
        let mut redacted = token.to_string();
        for key in &sensitive_keys {
            if let Some(pos) = lower.find(key) {
                let prefix = &token[..pos + key.len()];
                redacted = format!("{prefix}[REDACTED]");
                break;
            }
        }
        parts.push(redacted);
    }
    parts.join(" ")
}

/// Read `/proc/<pid>/status` key-value fields.
pub fn read_proc_status(pid: u32) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let path = format!("/proc/{pid}/status");
    if let Ok(content) = fs::read_to_string(path) {
        for line in content.lines() {
            if let Some((k, v)) = line.split_once(':') {
                map.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
    }
    map
}

/// Parse the first two numeric values from a `/proc/<pid>/status` Uid/Gid line (real, effective).
fn parse_id_pair(val: Option<&String>) -> (u32, u32) {
    if let Some(s) = val {
        let mut it = s.split_whitespace().filter_map(|t| t.parse::<u32>().ok());
        let real = it.next().unwrap_or(0);
        let eff = it.next().unwrap_or(real);
        return (real, eff);
    }
    (0, 0)
}

/// Read namespace inode identifiers from `/proc/<pid>/ns/*`.
pub fn read_proc_namespaces(pid: u32) -> HashMap<String, String> {
    let mut ns_map = HashMap::new();
    let ns_dir = format!("/proc/{pid}/ns");
    if let Ok(entries) = fs::read_dir(ns_dir) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(target) = fs::read_link(entry.path()) {
                    ns_map.insert(name.to_string(), target.to_string_lossy().to_string());
                }
            }
        }
    }
    ns_map
}

/// Inspect a single PID from procfs.
pub fn read_proc_snapshot(pid: u32) -> Option<ProcSnapshot> {
    let proc_dir = format!("/proc/{pid}");
    if !Path::new(&proc_dir).exists() {
        return None;
    }
    let status = read_proc_status(pid);
    let comm = status.get("Name").cloned().unwrap_or_default();
    let ppid = status
        .get("PPid")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);
    let (uid, euid) = parse_id_pair(status.get("Uid"));
    let (gid, egid) = parse_id_pair(status.get("Gid"));
    let exe = fs::read_link(format!("{proc_dir}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let cwd = fs::read_link(format!("{proc_dir}/cwd"))
        .ok()
        .map(|p| p.to_string_lossy().to_string());
    let raw_cmdline = fs::read(format!("{proc_dir}/cmdline"))
        .map(|bytes| {
            bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).to_string())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let session_id = fs::read_to_string(format!("{proc_dir}/sessionid"))
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok());

    Some(ProcSnapshot {
        pid,
        ppid,
        comm,
        exe,
        cmdline: redact_cmdline(&raw_cmdline),
        uid,
        euid,
        gid,
        egid,
        cap_eff: status.get("CapEff").cloned(),
        cap_prm: status.get("CapPrm").cloned(),
        cap_inh: status.get("CapInh").cloned(),
        cap_bnd: status.get("CapBnd").cloned(),
        cap_amb: status.get("CapAmb").cloned(),
        state: status.get("State").cloned(),
        cwd,
        session_id,
        namespaces: read_proc_namespaces(pid),
    })
}

/// Enumerate all active numeric PIDs currently visible in `/proc`.
pub fn list_pids() -> Result<Vec<u32>, std::io::Error> {
    let mut pids = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            if let Ok(pid) = name.parse::<u32>() {
                pids.push(pid);
            }
        }
    }
    Ok(pids)
}
