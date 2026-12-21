# InsiEDR Linux Endpoint Agent

Enterprise-grade, Linux-native endpoint detection and response (EDR) sensor for the **InsiEDR** platform. Built in Rust for headless servers and Linux workstations, and protocol-compatible with `InsiEDR-agent` (Windows) and `InsiEDR_Server`.

> **Status:** Early release / Linux runtime qualification pending (see [docs/LAYER6_VERIFICATION_REPORT.md](docs/LAYER6_VERIFICATION_REPORT.md)). Not yet certified for production deployment.

## Key Design Principles

1. **eBPF is an enhancement, not a single point of failure.** Every collector supports capability-aware fallback across `procfs`, `sysfs`, `journald`, Linux Audit, `fanotify`/`inotify`, `utmpx`, and Netlink.
2. **Headless-first runtime.** Desktop/clipboard telemetry lives in an optional unprivileged user-session broker (`insiedr-broker`). The core service (`insiedr-service`) runs on headless Debian, Ubuntu, Fedora, and RHEL servers without a graphical session.
3. **Honest telemetry.** Collectors report explicit availability (`available`, `degraded`, `unsupported`, `permission_denied`, `unavailable`, `error`) and never fabricate zero-valued events.
4. **Protocol compatibility.** Reuses `shared/proto/{telemetry,alert,config}.proto` directly and attaches `os_type`, `kernel_version`, `distribution`, and `collector_capability` metadata.
5. **Audit-only by default.** Active response actions are capability-checked, policy-gated, and fail-closed.

## Architecture

```text
Linux OS (eBPF | Audit | procfs | sysfs | journald | fanotify/inotify | Netlink)
        │
Telemetry Collectors (capability-aware with explicit AvailabilityStatus)
        │
Event Normalizer (os_type, kernel_version, distribution, provenance)
        │
Central EventPipeline (bounded mpsc, backpressure/drop metrics, dedup)
        │
180s Window Reducer [window_start, window_end)
        │
Local Detection Engine (audit-only by default)
        │
SQLite WAL Durable Spool (monotonic sequences, ACK-driven retirement)
        │
Protobuf + Zstd + AES-256-GCM / HPKE
        │
HTTPS / WSS Transport → InsiEDR Server
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full architectural details and layer-by-layer updates.

## Binaries

| Binary | Purpose |
| --- | --- |
| `insiedr-service` | Core headless EDR daemon (collectors, pipeline, detection, spool, transport) |
| `insiedr-broker` | Optional unprivileged user-session broker for desktop/clipboard telemetry |
| `insiedr-updater` | Signed update & rollback utility |
| `insiedr-diagnostics` | Local health, capability, and troubleshooting collector |

## Quick Start (Linux)

### Prerequisites

```bash
# Debian / Ubuntu
sudo apt-get update && sudo apt-get install -y \
  build-essential pkg-config libssl-dev clang llvm libelf-dev dpkg-dev
```

### Build & Test

```bash
cargo check --workspace
cargo test --workspace
cargo build --release --workspace
```

### Configuration

Copy the example configuration and adjust for your environment:

```bash
cp agent_config.toml.example agent_config.toml
```

Additional templates and policy configuration are located under `config/`:
- `config/agent.example.toml`
- `config/collector_profiles.toml`
- `config/policy_matrix.json`

## Packaging & Deployment

Packaging scaffolding and `systemd` unit files are provided for Debian/Ubuntu and RPM-based distributions:

- `debian/` & `deploy/debian/` — Debian package metadata and maintainer scripts
- `packaging/rpm/` & `deploy/rpm/` — RPM spec files (`insiedr-agent.spec`)
- `deploy/systemd/` — `insiedr-service.service`, `insiedr-broker.service`, `insiedr-updater.service`
- `deploy/scripts/` — `install.sh`, `configure.sh`, `upgrade.sh`, `status.sh`, `diagnostics.sh`, `uninstall.sh`

## Repository Layout

| Path | Description |
| --- | --- |
| `src/bin/` | Service, broker, updater, and diagnostics entry points |
| `src/core/` | Lifecycle, config, supervisor, resource governor, health, IPC, `EventPipeline`, 180s windowing |
| `src/linux/` | Capability detection, distro/kernel metadata, `procfs`, `inotify`, `fanotify`, `journald`, `audit`, `cgroups`, `namespaces` |
| `src/ebpf/` | Optional CO-RE eBPF framework, ring buffer, and `.bpf.c` program skeletons |
| `src/collectors/` | `Collector` trait, registry, normalizer, and Linux telemetry collectors |
| `src/engine/` & `src/control/` | Detection engine, policy matrix, and gated response actions |
| `src/spool/` | Durable SQLite WAL spool, schema, migrations, and ACK tracking |
| `src/crypto/`, `src/protocol/`, `src/transport/` | Server-compatible wire contracts, encryption, and HTTPS/WSS transport |
| `shared/proto/` | Shared Protobuf definitions (`telemetry.proto`, `alert.proto`, `config.proto`) |
| `tests/` | Smoke, runtime, and SQLite pipeline integration tests |
| `docs/` | Architecture, mapping, roadmap, installation, admin, and verification guides |

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation Guide](docs/LINUX_AGENT_INSTALLATION_GUIDE.md)
- [Admin Guide](docs/LINUX_AGENT_ADMIN_GUIDE.md)
- [Windows-to-Linux Mapping](docs/WINDOWS_TO_LINUX_MAPPING.md)
- [Implementation Roadmap](docs/IMPLEMENTATION_ROADMAP.md)
- [Layer 6 Verification Report](docs/LAYER6_VERIFICATION_REPORT.md)

## Security & License

- **License:** Proprietary — InsiEDR Security Team.
- **Privacy:** Browser history collection uses read-only queries with domain exclusions and does **not** collect cookies, passwords, or tokens. Command-line normalization applies secret redaction.
- **Response safety:** Active response actions are audit-only by default and fail closed.
