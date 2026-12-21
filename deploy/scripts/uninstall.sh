#!/usr/bin/env bash
set -euo pipefail

# InsiEDR Linux Agent Safe Uninstaller
# Preserves /etc/insiedr and /var/lib/insiedr unless --purge is explicitly passed.

PURGE=0
if [[ "${1:-}" == "--purge" ]]; then
    PURGE=1
fi

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: uninstall.sh must be run as root." >&2
    exit 1
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl stop insiedr-service.service || true
    systemctl disable insiedr-service.service || true
fi

rm -f /usr/lib/systemd/system/insiedr-service.service
rm -f /usr/lib/systemd/user/insiedr-broker.service
rm -f /usr/bin/insiedr-service /usr/bin/insiedr-broker /usr/bin/insiedr-updater /usr/bin/insiedr-diagnostics

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
fi

if [[ $PURGE -eq 1 ]]; then
    read -r -p "Permanently delete /etc/insiedr, /var/lib/insiedr, and /var/log/insiedr? [yes/NO]: " CONFIRM
    if [[ "$CONFIRM" == "yes" ]]; then
        rm -rf /etc/insiedr /var/lib/insiedr /var/log/insiedr /usr/lib/insiedr
        echo "[*] All InsiEDR data and configuration purged."
    else
        echo "[*] Purge cancelled; data preserved."
    fi
else
    echo "[*] Binaries and systemd units removed. Configuration (/etc/insiedr) and spool (/var/lib/insiedr) preserved."
fi
