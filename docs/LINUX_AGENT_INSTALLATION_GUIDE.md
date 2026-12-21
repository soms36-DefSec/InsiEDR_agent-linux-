# InsiEDR Linux Agent — Installation Guide

## 1. Supported Distributions & Architectures

| Tier | Distributions | Architecture |
|---|---|---|
| Primary | Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12, Debian 13 | `x86_64` (`amd64`) |
| Secondary | Fedora / RHEL-compatible RPM distributions | `x86_64` |

ARM64 (`aarch64`) is not yet supported.

## 2. Requirements

- Minimum kernel: Linux 5.4+ (Linux 5.8+ recommended for optional eBPF CO-RE).
- Optional eBPF prerequisites: kernel BTF (`/sys/kernel/btf/vmlinux`), `CAP_BPF`, `CAP_PERFMON`, and mounted `bpffs`.
- System packages: `systemd`, `ca-certificates`, `adduser` (Debian/Ubuntu) or `shadow-utils` (Fedora/RHEL).

## 3. Installation

### Debian / Ubuntu (`.deb`)
```bash
sha256sum -c insiedr-agent_0.1.0_amd64.deb.sha256
sudo dpkg -i insiedr-agent_0.1.0_amd64.deb
sudo apt-get install -f -y
```

### Fedora / RHEL (`.rpm`)
```bash
sha256sum -c insiedr-agent-0.1.0.x86_64.rpm.sha256
sudo rpm -Uvh insiedr-agent-0.1.0.x86_64.rpm
```

### Assisted Script
```bash
sudo ./deploy/scripts/install.sh --package insiedr-agent_0.1.0_amd64.deb
```

## 4. Configuration

Edit `/etc/insiedr/agent.toml` (or run `sudo ./deploy/scripts/configure.sh`):

```toml
server_url = "https://<INSIEDR_SERVER_HOST>:5000"
agent_id = "INSIEDR-LINUX-HOST-01"
egress_profile = "default"
event_telemetry_enabled = true
telemetry_optimization_enabled = true
corporate_domains = []
approved_usb_ids = []
```

## 5. Service Control & Verification

```bash
sudo systemctl enable --now insiedr-service
sudo systemctl status insiedr-service
sudo journalctl -u insiedr-service -n 50 --no-pager
/usr/bin/insiedr-diagnostics
```

## 6. Upgrade & Uninstall

```bash
# Safe upgrade (verifies SHA-256, backs up config/spool, rolls back on failure)
sudo ./deploy/scripts/upgrade.sh insiedr-agent_0.2.0_amd64.deb

# Safe uninstall (preserves /etc/insiedr and /var/lib/insiedr)
sudo ./deploy/scripts/uninstall.sh

# Full removal (interactive confirmation required)
sudo ./deploy/scripts/uninstall.sh --purge
```
