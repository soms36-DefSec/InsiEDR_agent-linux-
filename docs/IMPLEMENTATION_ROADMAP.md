# Implementation Roadmap

- **Phase 0 (Complete):** Windows reference analysis (`docs/WINDOWS_TO_LINUX_MAPPING.md`).
- **Phase 1 (Complete):** Repository scaffold, Cargo workspace, shared `.proto` schemas, core traits, systemd/DEB/RPM scaffolding, smoke tests.
- **Phase 2:** Linux runtime (systemd notify, config reload, supervisor, IPC Unix socket, shutdown handling).
- **Phase 3:** Linux telemetry foundation (`procfs`, `sysfs`, `journald`, `Audit`, `Netlink`, `fanotify`/`inotify`, CO-RE eBPF programs).
- **Phase 4:** Individual collector implementations with unit and Linux integration tests.
- **Phase 5:** Local detection engine, IOA rules, correlation, and gated response actions.
- **Phase 6:** Full SQLite WAL spool transactions, compression, AES-256-GCM/HPKE crypto, HTTPS/WSS transport.
- **Phase 7:** DEB/RPM build pipelines, installer/uninstaller scripts, CI/CD.
- **Phase 8:** End-to-end verification against `InsiEDR_Server`.


## Phase 3 Status

Completed core Linux-native telemetry collector implementations and eBPF CO-RE fallback framework:
- Process & Execution: `process_watcher`, `process_tree`
- Authentication & Identity: `authentication`
- Persistence: `persistence`
- File Integrity: `file_integrity`
- Network: `network`
- USB / Devices: `usb_devices`
- Privilege & System Security: `privilege_escalation`, `kernel_module`, `namespace_activity`
- User Activity / Session: `activity` (headless-safe, broker-gated)
- eBPF Framework: `src/ebpf/{events,ring_buffer,manager}.rs`

Remaining collectors for future expansion (not blocking core Phase 3): `logon` (utmp/wtmp), `dns`, `file_activity` (fanotify/inotify live FD watcher), `container_activity`, `clipboard`, `browser_history`, `data_movement`, `decoy`, `email`, `memory_scanner`, `named_pipe`, `printer`, `removable_media`, `short_term_edr`.

## Layer 4: Advanced Telemetry Collectors (Status Update)

- **Implemented**: `container_activity`, `removable_media`, `data_movement`, `short_term_edr`.
- **Partially Implemented (honest `degraded` status)**: `file_activity`, `dns`, `logon`, `named_pipe`, `browser_history`, `decoy`.
- **Not modified / out of scope**: Shared Protobuf schemas, Windows agent repository, backend repository, tests/benchmarks/simulations.
- **Next recommended layer (Layer 5)**: Add `libc`/`nix` (or `aya`) bindings to enable real kernel `fanotify`/`inotify` watches for `file_activity` and `decoy`, CO-RE eBPF loading for `dns` and `process_exec`/`file_activity`, binary `utmp`/`wtmp`/`btmp` parsing for `logon`, safe SQLite snapshot querying for `browser_history`, and runtime wiring of `data_movement::ingest()` / `short_term_edr::ingest()`.


## Layer 5 Progress Summary

- **Implemented**: `libc` Linux-only dependency; `inotify`/`fanotify` syscall adapters; `file_activity` & `decoy` integration with duplicate exclusion; `EventPipeline` bounded central bus wired to `DataMovementCollector`, `ShortTermEdrCollector`, and `ServiceRuntime`; `logon` `utmpx` binary parsing with cursor recovery; `browser_history` incremental read-only SQLite collection.
- **Partial**: eBPF CO-RE loader (`aya`/`libbpf-rs` attachment not yet linked; preflight checks and fallback reporting implemented); DNS query capture (remains `/etc/resolv.conf` config tracking until eBPF DNS capture is linked); FIFO creation/removal beyond `/proc/net/unix`; container start/stop lifecycle beyond cgroup discovery.
- **Not verified**: No compilation, tests, benchmarks, or runtime verification were executed in this phase.
