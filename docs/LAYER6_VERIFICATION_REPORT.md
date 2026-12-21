# InsiEDR Linux Agent — Layer 6 Verification Report

## 1. Environment Summary

| Item | Value |
|---|---|
| Host OS | Windows (PowerShell 5.1) |
| WSL Distros | `docker-desktop` (Stopped) — no Ubuntu/Debian Linux distro running |
| Docker | Docker 29.3.1 installed (daemon not started) |
| Rust | `rustc 1.98.1`, `cargo 1.98.1` |
| Active rustup toolchains | `stable-x86_64-pc-windows-gnu` (default), `stable-x86_64-pc-windows-msvc` |
| Host linker status | MSVC `link.exe` not found; `x86_64-pc-windows-gnu` stdlib `core` missing |

> **Important:** Full Linux-native compilation, eBPF program compilation/loading/attachment, fanotify/inotify runtime checks, container tests, and end-to-end Linux telemetry tests **were not executed** on this Windows host because no Linux VM/WSL distro is running and the host Rust linker is unavailable.

---

## 2. Code Changes Implemented in Layer 6

### Files Modified
1. `src/spool/sqlite_spool.rs`
   - Implemented durable `insert_event` and transactional `insert_events` with `UNIQUE(event_uuid)` duplicate suppression (`INSERT OR IGNORE`).
   - Implemented atomic `freeze_batch` creating `frozen_batches` entries and assigning `batch_id` to unbatched observations.
   - Implemented `ack_batch`, `pending_batches`, and `batch_observations`.
   - Implemented durable cursor persistence (`set_cursor`, `get_cursor`).
   - Implemented `integrity_check` (`PRAGMA integrity_check`).
2. `src/core/event_pipeline.rs`
   - Added `events_persisted` and `events_persistence_failed` to `PipelineMetrics`.
   - Added `drain_and_persist(&mut self, spool: &mut SqliteSpool, max_batch: usize, window_start: i64)` to durably commit validated, deduplicated events and local correlation signals (`data_movement`, `short_term_edr`) into SQLite.

### Files Created
1. `tests/pipeline_sqlite_integration.rs`
   - Tests `EventPipeline` -> `SqliteSpool` persistence, deduplication, atomic batch freezing, ACK idempotency, cursor persistence, restart recovery, and SQLite integrity check.
2. `docs/LAYER6_VERIFICATION_REPORT.md` (this report).

---

## 3. Build & Test Results

| Command | Status | Notes |
|---|---|---|
| `cargo check --workspace` | **Failed (host environment)** | `error: linker 'link.exe' not found` on MSVC build scripts |
| `cargo check --workspace --target x86_64-pc-windows-gnu` | **Failed (host environment)** | `error[E0463]: can't find crate for 'core'` on GNU target; MSVC `link.exe` missing for host build scripts |
| `cargo build --workspace` | **Not executed** | Blocked by host linker / missing Linux environment |
| `cargo test --workspace` | **Not executed** | Blocked by host linker / missing Linux environment |
| `cargo clippy --workspace --all-targets` | **Not executed** | Blocked by host linker / missing Linux environment |

---

## 4. Runtime Verification Matrix (Honest Status)

| Area | Status | Notes |
|---|---|---|
| `EventPipeline` -> `SqliteSpool` wiring | **Implemented (uncompiled on host)** | Wired via `drain_and_persist` + unit/integration test added |
| SQLite spool freeze / ACK / recovery / cursors | **Implemented (uncompiled on host)** | Full CRUD + transactions implemented in `src/spool/sqlite_spool.rs` |
| eBPF loader / CO-RE runtime attach | **Environment-dependent / Not tested** | Existing `ebpf/` crate uses feature-gated `libbpf = []` stub; requires Linux + kernel BTF + `CAP_BPF`/`CAP_PERFMON` + `bpffs` |
| `fanotify` / `inotify` runtime verification | **Environment-dependent / Not tested** | Requires Linux kernel |
| DNS query capture | **Partially verified / Not implemented** | Config-only monitoring currently exists |
| Logon / Browser / Container runtime tests | **Environment-dependent / Not tested** | Requires authorized Linux test VM |
| End-to-end telemetry delivery & performance | **Not tested** | Requires Linux VM + reachable server |

---

## 5. Commands to Execute on Linux (Ubuntu LTS / Debian Stable)

```bash
# Install build deps
sudo apt-get update && sudo apt-get install -y build-essential pkg-config libssl-dev clang llvm libelf-dev

# Build & verify
cargo check --workspace
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets
```

## 6. Recommended Next Step (Layer 7)

1. Run the verification commands above in an Ubuntu LTS / Debian stable VM or container.
2. Integrate `aya` (or `libbpf-rs`) inside `ebpf/` with real CO-RE bytecode builds and kernel verifier testing.
3. Run controlled end-to-end scenarios (process exec, file ops, SSH/sudo, removable media, DNS, systemd unit, container, browser profile) and record actual resource metrics.
