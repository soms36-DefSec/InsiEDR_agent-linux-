# InsiEDR Linux Endpoint Agent

Linux-native endpoint detection and response (EDR) sensor for the InsiEDR platform, architecturally aligned and protocol-compatible with `InsiEDR-agent` (Windows) and `InsiEDR_Server`.

## Key Design Principles

1. **eBPF is an enhancement, not a single point of failure.** Every collector supports capability-aware fallback (`procfs`, `sysfs`, `journald`, `Audit`, `fanotify`/`inotify`, `Netlink`).
2. **Headless-first runtime.** Desktop/clipboard telemetry lives in an optional unprivileged user-session broker (`insiedr-broker`). The main service (`insiedr-service`) runs on headless Debian/Ubuntu/RHEL servers without a graphical session.
3. **Honest telemetry.** Collectors report explicit availability (`available`, `degraded`, `unsupported`, `permission_denied`, `unavailable`, `error`) and never fabricate zero-valued events.
4. **Protocol compatibility.** Reuses `shared/proto/{telemetry,alert,config}.proto` directly from `InsiEDR-agent` and carries explicit `os_type`, `kernel_version`, `distribution`, and `collector_capability` metadata.
5. **Audit-only by default.** Active response actions are capability-checked, policy-gated, and fail-closed.

## Build & Test

```bash
cargo check --workspace
cargo test --workspace
```

## Layout

- `src/bin/`: `insiedr-service`, `insiedr-broker`, `insiedr-updater`, `insiedr-diagnostics`
- `src/core/`: lifecycle, config, supervisor, resource governor, health, IPC, 180s windowing
- `src/linux/`: capability detection, distro/kernel metadata, OS adapters
- `src/ebpf/`: optional CO-RE eBPF framework and `.bpf.c` skeletons
- `src/collectors/`: `Collector` trait, registry, normalizer, and 26 Linux collectors
- `src/engine/` & `src/control/`: detection engine, policy matrix, and gated response actions
- `src/spool/`: durable SQLite WAL spool and schema
- `src/crypto/`, `src/protocol/`, `src/transport/`: server-compatible wire contracts and crypto
- `deploy/`: `systemd`, `debian`, and `rpm` packaging
- `docs/`: architecture, mapping, and roadmap
