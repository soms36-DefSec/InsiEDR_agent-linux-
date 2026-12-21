# InsiEDR Linux Agent — Administrator Guide

## 1. Directory Layout (FHS)

| Path | Purpose | Permissions |
|---|---|---|
| `/usr/bin/insiedr-*` | Agent binaries (`service`, `broker`, `updater`, `diagnostics`) | `0755 root:root` |
| `/etc/insiedr/` | Configuration (`agent.toml`, templates) | `0750 root:insiedr` (`agent.toml` `0640`) |
| `/var/lib/insiedr/` | Persistent SQLite spool (`spool.db`), state, cursors | `0750 insiedr:insiedr` |
| `/var/log/insiedr/` | Operational logs | `0750 insiedr:insiedr` |
| `/usr/lib/insiedr/` | Optional eBPF objects and runtime assets | `0755 root:root` |
| `/usr/lib/systemd/system/insiedr-service.service` | System service unit | `0644 root:root` |
| `/usr/lib/systemd/user/insiedr-broker.service` | Optional desktop user-session broker unit | `0644 root:root` |

## 2. Capabilities & systemd Hardening

`insiedr-service.service` runs under the dedicated `insiedr` system account with:

- `AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_DAC_READ_SEARCH`
- `CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_DAC_READ_SEARCH`
- `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=true`
- `ReadWritePaths=/var/lib/insiedr /var/log/insiedr /run/insiedr`
- Resource limits: `MemoryHigh=256M`, `MemoryMax=512M`, `CPUQuota=50%`, `TasksMax=128`, `LimitNOFILE=4096`.

### Exception Rationale
- `CAP_BPF` / `CAP_PERFMON`: required only when optional eBPF CO-RE probes are attached.
- `CAP_DAC_READ_SEARCH`: required to inspect `/proc/<pid>` and audit/log files owned by other users.
- `CAP_NET_ADMIN`: retained in the bounding set (not ambient) for optional socket filters.

## 3. Broker & Headless Mode

`insiedr-broker.service` is an optional systemd **user** unit tied to `graphical-session.target`. It is **not required** for headless servers.

## 4. Offline Spool & Upgrade Preservation

- All events and cursors persist in `/var/lib/insiedr/spool.db` (SQLite WAL).
- Both Debian (`postinst`/`postrm`) and RPM (`%config(noreplace)`) preserve `/etc/insiedr/agent.toml` and `/var/lib/insiedr/` during upgrades and standard removals.
- Full deletion requires `dpkg --purge insiedr-agent` or `uninstall.sh --purge`.

## 5. Supply-Chain & Update Security

- Signed artifacts and SHA-256 manifests are required prior to installation or upgrade.
- Never commit private signing keys into the repository.
- Rotate signing keys periodically and revoke compromised keys immediately.
