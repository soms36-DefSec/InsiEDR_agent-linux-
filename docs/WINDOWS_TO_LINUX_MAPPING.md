# Windows to Linux Mapping

Maps `D:\Projects\AISH\InsiEDR-agent` modules and collectors to `D:\Projects\AISH\InsiEDR_agent(linux)`.

## Core & Runtime Mapping

| Windows (`InsiEDR-agent`) | Linux (`InsiEDR_agent(linux)`) | Notes |
|---|---|---|
| `src/etw/` | `src/ebpf/` + `src/linux/` | eBPF CO-RE with Audit/procfs/Netlink fallback |
| `src/crypto/dpapi.rs` | `src/crypto/key_storage.rs` + `secret_store.rs` | Kernel keyring / restricted file (`0600`) |
| `src/core/service_log.rs` | `tracing` + `journald` | Structured JSON/text logging |
| `src/bin/insiedr-service.rs` | `src/bin/insiedr-service.rs` | Managed by `systemd` |
| `src/bin/insiedr-broker.rs` | `src/bin/insiedr-broker.rs` | Optional graphical user-session broker |
| `src/bin/insiedr-updater.rs` | `src/bin/insiedr-updater.rs` | Authenticated out-of-band updater |
| *(none)* | `src/bin/insiedr-diagnostics.rs` | Capability, kernel, and distro inspection CLI |

## Collector Mapping

| Windows Collector | Linux Equivalent | Primary Source | Fallback Source |
|---|---|---|---|
| `process_watcher.rs` | `process_watcher.rs` | eBPF `sched_process_exec`/`exit` | `procfs` / Audit |
| *(part of process)* | `process_tree.rs` | Parent PID correlation | `procfs` |
| `network.rs` | `network.rs` | eBPF socket hooks | Netlink / `/proc/net/*` |
| `dns.rs` | `dns.rs` | eBPF / packet capture | Resolver integration |
| `file_integrity.rs` | `file_integrity.rs` | `fanotify` | `inotify` |
| `usn.rs` | `file_activity.rs` | eBPF / `fanotify` | `inotify` |
| `persistence.rs` | `persistence.rs` | systemd, cron, rc, SSH keys | — |
| `logon.rs` | `logon.rs` | PAM, `journald`, Audit | `journald` |
| `lsass.rs` | `privilege_escalation.rs` | Linux credential-access indicators | Audit |
| `memory_scanner.rs` | `memory_scanner.rs` | `/proc/PID/maps` | — |
| `driver_monitor.rs` | `kernel_module.rs` | eBPF / Audit | `/proc/modules` |
| `named_pipe.rs` | `named_pipe.rs` | Unix sockets & FIFOs | `procfs` |
| `wmi_activity.rs` | `container_activity.rs` / `namespace_activity.rs` | D-Bus / systemd / cgroups | `procfs` |
| `usb_devices.rs` | `usb_devices.rs` | `udev` / `sysfs` | `sysfs` |
| `data_movement.rs` | `data_movement.rs` | Correlated file/USB/network | — |
| `clipboard.rs` | `clipboard.rs` | Optional `insiedr-broker` | — (headless safe) |
| `browser_history.rs` | `browser_history.rs` | Optional browser profile reader | — |
| `email.rs` | `email.rs` | Optional local mail/MTA telemetry | — |
| `printer.rs` | `printer.rs` | CUPS activity | — |
| `decoy.rs` | `decoy.rs` | Canary files (`fanotify`/`inotify`) | `inotify` |
| `activity.rs` | `activity.rs` | Session metadata (`journald`) | `journald` |
| `short_term_edr.rs` | `short_term_edr.rs` | Correlated short-term signals | — |
| `sensor_health.rs` | `sensor_health.rs` | Collector health & drop stats | — |
| `keystroke_biometrics.rs` | *(out of scope for raw capture)* | Disabled by default; privacy-gated | — |


## Phase 3 Collector Implementation Matrix

| Collector ID | Linux Data Source | Required Capabilities | Fallback Source | Desktop Broker |
|---|---|---|---|---|
| `process_watcher` | `/proc/<pid>/*` + optional eBPF | `CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_PTRACE` | `procfs` | No |
| `process_tree` | `/proc/<pid>/status` | None | `procfs` | No |
| `authentication` | `/var/log/audit/audit.log`, `/var/log/auth.log`, `/var/log/secure` | `CAP_AUDIT_READ`, `CAP_DAC_READ_SEARCH` | `auth_log` | No |
| `persistence` | `/etc/systemd/system`, cron dirs, shell profiles, `authorized_keys`, `/etc/ld.so.preload` | `CAP_DAC_READ_SEARCH` | `filesystem_baseline` | No |
| `file_integrity` | `/etc/passwd`, `/etc/shadow`, `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/pam.d/*` | `CAP_DAC_READ_SEARCH` | `sha256_baseline` | No |
| `network` | `/proc/net/{tcp,tcp6,udp}` + optional eBPF | `CAP_NET_ADMIN` | `proc_net` | No |
| `usb_devices` | `/sys/bus/usb/devices/*` | None | `sysfs_usb` | No |
| `namespace_activity` | `/proc/<pid>/ns/*` | `CAP_SYS_PTRACE` | `proc_ns` | No |
| `kernel_module` | `/proc/modules` | None | `proc_modules` | No |
| `privilege_escalation` | `/proc/<pid>/status` (`Uid`/`Gid`/`CapEff`/`CapPrm`) | `CAP_SYS_PTRACE` | `procfs` | No |
| `activity` | `DISPLAY`/`WAYLAND_DISPLAY` + optional `insiedr-broker` | User session only | None (headless-safe) | Yes |

## Layer 4: Advanced Telemetry Collectors (Implemented / Partially Implemented)

| Collector | Status | Linux Interfaces | Permissions / Caps | Limitations |
| --- | --- | --- | --- | --- |
| `file_activity` | Partial (`degraded`) | Bounded directory metadata snapshots (`std::fs::symlink_metadata`) | `CAP_DAC_READ_SEARCH` (optional for restricted dirs) | `fanotify`/`inotify` syscall bindings (`libc`/`nix`) not linked; no transient read/open or guaranteed PID attribution. |
| `dns` | Partial (`degraded`) | `/etc/resolv.conf` resolver snapshot & change tracking | `CAP_BPF`, `CAP_NET_ADMIN` (for future eBPF capture) | eBPF DNS packet capture not yet loaded; does not fabricate DNS queries from socket activity. |
| `container_activity` | Implemented (`available`) | Runtime socket discovery (`/var/run/docker.sock`, `/run/containerd/containerd.sock`, `/run/podman/podman.sock`) and `/proc/<pid>/cgroup` | None (best-effort `/proc` read) | No container runtime API inspection for privilege flags or container network attribution yet. |
| `logon` | Partial (`available`/`degraded`) | `/run/systemd/sessions/*` | None for readable session files | Binary `utmp`/`wtmp`/`btmp` parsing not yet implemented; relies on `systemd-logind` session files. |
| `removable_media` | Implemented (`available`) | `/sys/block/*/removable`, `device/vendor`, `device/model`, `/proc/mounts` | None | Does not associate user/session or USB serial numbers via udev yet. |
| `named_pipe` | Partial (`available`) | `/proc/net/unix` | None | Tracks Unix domain socket paths only; no FIFO filesystem watch, no PID-to-socket attribution, no payload capture. |
| `data_movement` | Implemented (`available`) | In-process event correlation (`ingest()`) | None | Metadata-only (large file writes, archive extensions); requires scheduler/pipeline wiring to feed upstream events. |
| `browser_history` | Partial (`degraded`/`unavailable`) | Read-only profile discovery (`chrome`, `chromium`, `firefox`) | User profile read access | Profile discovery only; safe SQLite snapshot query execution not yet wired; never reads cookies/credentials. |
| `decoy` | Partial (`degraded`/`unavailable`) | Configured decoy path metadata snapshots | `CAP_DAC_READ_SEARCH` (optional) | Detects creation/modification/removal; cannot detect transient reads without `fanotify`/`inotify` or eBPF. |
| `short_term_edr` | Implemented (`available`) | In-process bounded monotonic correlation window (`ingest()`) | None | Lightweight correlation signals only; requires pipeline wiring to receive upstream events. |


## Layer 5 Mapping Updates

| Mechanism | Linux Source | Status | Required Caps / Features | Fallback |
| :--- | :--- | :--- | :--- | :--- |
| File activity | `fanotify` + `inotify` | Implemented | `CAP_SYS_ADMIN` (for `fanotify` marks); unprivileged for `inotify` | Metadata snapshot diff |
| Decoy monitoring | `inotify` | Implemented | `CAP_DAC_READ_SEARCH` (optional) | Metadata snapshot diff |
| eBPF telemetry | CO-RE preflight (`loader.rs`/`manager.rs`) | Partial (`aya`/`libbpf-rs` not linked) | `CAP_BPF`, `CAP_PERFMON`, BTF, bpffs | `procfs`, `proc_net`, `inotify+fanotify`, `linux_audit` |
| Central event pipeline | `EventPipeline` (`tokio::sync::mpsc`) | Implemented | None | N/A |
| Logon & sessions | `systemd-logind` + `utmpx` (`wtmp`/`btmp`) | Implemented | Read access to `/var/log/btmp` for failures | `systemd-logind` only |
| Browser history | Read-only SQLite (`rusqlite`) | Implemented | User profile read access | Profile unavailable reported |
| DNS queries | `/etc/resolv.conf` (config only) | Partial (no live query capture) | `CAP_BPF`, `CAP_NET_ADMIN` | Resolver config changes only |
| Named pipe / IPC | `/proc/net/unix` | Partial (no payload, no FIFO inotify) | None | Metadata only |
| Container activity | Runtime sockets + `/proc/<pid>/cgroup` | Partial (discovery only) | Socket read access (optional) | `procfs` cgroup scan |
