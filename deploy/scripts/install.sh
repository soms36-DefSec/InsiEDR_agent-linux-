#!/usr/bin/env bash
set -euo pipefail

# InsiEDR Linux Agent Installer (Manual & Assisted Workflow)
# Usage: sudo ./install.sh [--package <path.deb|path.rpm>] [--skip-start]

PKG_PATH=""
SKIP_START=0
CONFIG_FILE="/etc/insiedr/agent.toml"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --package) PKG_PATH="$2"; shift 2 ;;
        --skip-start) SKIP_START=1; shift ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: install.sh must be run as root." >&2
    exit 1
fi

ARCH="$(uname -m)"
if [[ "$ARCH" != "x86_64" ]]; then
    echo "ERROR: Unsupported architecture '$ARCH'. Currently only x86_64 is supported." >&2
    exit 1
fi

DISTRO_ID="unknown"
DISTRO_VER="unknown"
if [[ -f /etc/os-release ]]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    DISTRO_ID="${ID:-unknown}"
    DISTRO_VER="${VERSION_ID:-unknown}"
fi

echo "[*] Detected distribution: ${DISTRO_ID} ${DISTRO_VER} (${ARCH})"
case "$DISTRO_ID" in
    ubuntu)
        if [[ "$DISTRO_VER" != "22.04" && "$DISTRO_VER" != "24.04" ]]; then
            echo "WARNING: Ubuntu ${DISTRO_VER} is not a primary tested target (22.04, 24.04)."
        fi
        ;;
    debian)
        if [[ "$DISTRO_VER" != "12" && "$DISTRO_VER" != "13" ]]; then
            echo "WARNING: Debian ${DISTRO_VER} is not a primary tested target (12, 13)."
        fi
        ;;
    fedora|rhel|rocky|almalinux|centos)
        echo "[*] Secondary RPM target detected."
        ;;
    *)
        echo "WARNING: Unsupported distribution '${DISTRO_ID}'. Proceeding with caution."
        ;;
esac

if [[ -n "$PKG_PATH" ]]; then
    if [[ ! -f "$PKG_PATH" ]]; then
        echo "ERROR: Package not found: $PKG_PATH" >&2
        exit 1
    fi
    if [[ -f "${PKG_PATH}.sha256" ]]; then
        echo "[*] Verifying SHA-256 checksum..."
        sha256sum -c "${PKG_PATH}.sha256"
    else
        echo "WARNING: No .sha256 manifest found beside ${PKG_PATH}."
    fi

    case "$PKG_PATH" in
        *.deb) dpkg -i "$PKG_PATH" || apt-get install -f -y ;;
        *.rpm) rpm -Uvh "$PKG_PATH" ;;
        *) echo "ERROR: Unsupported package extension: $PKG_PATH" >&2; exit 1 ;;
    esac
else
    echo "[*] Performing manual installation from ./target/release..."
    for bin in insiedr-service insiedr-broker insiedr-updater insiedr-diagnostics; do
        if [[ ! -f "target/release/${bin}" ]]; then
            echo "ERROR: Missing binary target/release/${bin}. Build with 'cargo build --release --bins' first." >&2
            exit 1
        fi
    done

    getent group insiedr >/dev/null || groupadd --system insiedr
    getent passwd insiedr >/dev/null || useradd --system --gid insiedr --home-dir /var/lib/insiedr --shell /usr/sbin/nologin insiedr

    install -d -m 0750 -o root -g insiedr /etc/insiedr
    install -d -m 0750 -o insiedr -g insiedr /var/lib/insiedr /var/log/insiedr
    install -d -m 0755 -o root -g root /usr/lib/insiedr
    install -m 0755 target/release/insiedr-{service,broker,updater,diagnostics} /usr/bin/
    install -m 0644 deploy/systemd/insiedr-service.service /usr/lib/systemd/system/
    install -d -m 0755 /usr/lib/systemd/user
    install -m 0644 deploy/systemd/insiedr-broker.service /usr/lib/systemd/user/

    if [[ ! -f "$CONFIG_FILE" ]]; then
        install -m 0640 -o root -g insiedr config/agent.example.toml "$CONFIG_FILE"
        echo "[*] Installed default configuration template at ${CONFIG_FILE}"
    else
        echo "[*] Preserved existing configuration at ${CONFIG_FILE}"
    fi
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    systemctl enable insiedr-service.service
fi

echo "[*] Checking host capabilities..."
/usr/bin/insiedr-diagnostics || true

if [[ $SKIP_START -eq 0 && -f "$CONFIG_FILE" ]]; then
    echo "[*] Starting insiedr-service..."
    systemctl start insiedr-service.service
    systemctl --no-pager status insiedr-service.service || true
else
    echo "[*] Skipping service start. Configure ${CONFIG_FILE} and run: sudo systemctl start insiedr-service"
fi
