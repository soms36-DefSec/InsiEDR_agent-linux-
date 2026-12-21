# InsiEDR Linux Agent Architecture

```text
Linux OS (eBPF | Audit | procfs | sysfs | journald | fanotify/inotify | Netlink)
        |
Telemetry Collectors (Capability-aware with explicit AvailabilityStatus)
        |
Event Normalizer (adds os_type, kernel_version, distribution, capability)
        |
180s Window Reducer [window_start, window_end)
        |
Local Detection Engine (audit-only by default)
        |
SQLite WAL Durable Spool (monotonic sequences, ACK-driven retirement)
        |
Protobuf + Zstd + AES-256-GCM / HPKE
        |
HTTPS / WSS Transport -> InsiEDR Server
```

Debian and Ubuntu are the primary initial targets, with Fedora/RHEL compatibility preserved via `/etc/os-release` detection and RPM spec scaffolding.


## Phase 3 Telemetry & eBPF Architecture Updates

- All implemented collectors conform to the `Collector` trait and report explicit `AvailabilityStatus` (`Available`, `Degraded`, `Unsupported`, `PermissionDenied`, `Unavailable`).
- `src/collectors/event_normalizer.rs` now populates real `kernel_release()`, `detect_distro()`, and provenance metadata (`collector_id`, `collection_mechanism`, `event_timestamp_ns`, `source_timestamp_ns`, `provenance`).
- `src/linux/procfs.rs` provides shared process snapshot parsing, namespace inode inspection, and secret-redacting command-line normalization.
- `src/ebpf/` provides CO-RE event definitions (`EbpfEventRecord`), a bounded ring-buffer queue with drop accounting (`BoundedRingBuffer`), and `EbpfManager::init_with_fallback()` for graceful non-eBPF fallback.
- Headless Linux servers run cleanly without `insiedr-broker`; desktop-dependent `activity` reports `Unavailable` when neither `DISPLAY` nor `WAYLAND_DISPLAY` is set.

## Layer 4 Collector Architecture Notes

- All Layer 4 collectors integrate with `Collector` (`src/collectors/traits.rs`) and emit events via `normalize_with_provenance` (`src/collectors/event_normalizer.rs`), preserving `collector_id`, `collection_mechanism`, `event_timestamp_ns`, `source_timestamp_ns`, and `provenance`.
- Every collector reports an explicit `AvailabilityStatus` (`available`, `degraded`, `unavailable`, or `unsupported`) and `CollectorHealth` without fabricating telemetry.
- Bounded in-memory queues and deduplication windows are enforced across `file_activity`, `named_pipe`, `data_movement`, and `short_term_edr` to prevent unbounded memory growth.
- `data_movement` and `short_term_edr` expose `ingest()` entry points so the runtime pipeline can feed upstream normalized events using monotonic timestamps (`std::time::Instant`) for window expiration.
- Shared Protobuf definitions under `shared/proto/` were not modified; extended Layer 4 metadata is carried inside `NormalizedEvent.payload_json`.


## Layer 5: Kernel Integration, Event Pipeline & Collector Reliability

- **Linux syscall bindings**: Added `libc = "0.2"` strictly under `[target.'cfg(target_os = "linux")'.dependencies]` in `Cargo.toml`.
- **Event-driven filesystem monitoring**: Implemented `src/linux/inotify.rs` and `src/linux/fanotify.rs` (non-blocking fds, `Drop` cleanup, overflow/unmount/watch-limit handling). Upgraded `file_activity.rs` and `decoy.rs` to use kernel watchers with automatic fallback to bounded metadata snapshots and path exclusion to prevent duplicate events.
- **eBPF runtime preflight**: Upgraded `src/ebpf/loader.rs` and `src/ebpf/manager.rs` with BTF, bpffs, and `.bpf.o` object discovery plus `NamespaceActivity` tracking. Status: **partial** — `aya`/`libbpf-rs` runtime attachment is not yet linked; programs report `attached: false` with explicit fallback sources rather than fabricating telemetry.
- **Central event pipeline**: Added `src/core/event_pipeline.rs` (`EventPipeline`, `EventBusSender`, `PipelineMetrics`) with bounded `tokio::sync::mpsc` channel, explicit backpressure/drop metrics, validation, deduplication, and direct correlation wiring into `DataMovementCollector` and `ShortTermEdrCollector`. Wired into `ServiceRuntime` (`src/core/service.rs`).
- **Logon & session**: Upgraded `src/collectors/logon.rs` with `libc::utmpx` binary record parsing for `/var/log/wtmp` and `/var/log/btmp`, byte-offset cursors, and rotation/truncation handling alongside `/run/systemd/sessions`.
- **Browser history**: Upgraded `src/collectors/browser_history.rs` with incremental read-only SQLite queries (`rusqlite`, `mode=ro&immutable=1`) for Chrome, Chromium, and Firefox with per-profile cursors and domain exclusions. No cookies, passwords, or tokens are collected.
- **DNS / Named Pipe / Container**: Unchanged from Layer 4 baseline (`dns.rs` remains honestly `Degraded` on `/etc/resolv.conf` until eBPF/socket DNS capture is attached; `named_pipe.rs` monitors `/proc/net/unix` metadata only; `container_activity.rs` inspects runtime sockets and `/proc/<pid>/cgroup`).
