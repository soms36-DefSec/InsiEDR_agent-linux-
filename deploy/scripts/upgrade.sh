#!/usr/bin/env bash
set -euo pipefail

# InsiEDR Linux Agent Safe Upgrade Script with Rollback
# Usage: sudo ./upgrade.sh <path-to-new-package.deb|.rpm>

if [[ $# -lt 1 ]]; then
    echo "Usage: sudo $0 <path-to-package.deb|path-to-package.rpm>" >&2
    exit 1
fi

PKG_PATH="$1"
BACKUP_DIR="/var/lib/insiedr/backup-$(date +%Y%m%d%H%M%S)"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: upgrade.sh must be run as root." >&2
    exit 1
fi

if [[ ! -f "$PKG_PATH" ]]; then
    echo "ERROR: Package not found: $PKG_PATH" >&2
    exit 1
fi

if [[ -f "${PKG_PATH}.sha256" ]]; then
    echo "[*] Verifying package SHA-256 checksum..."
    sha256sum -c "${PKG_PATH}.sha256"
else
    echo "ERROR: Missing checksum manifest ${PKG_PATH}.sha256. Refusing unverified upgrade." >&2
    exit 1
fi

echo "[*] Backing up current config and state to ${BACKUP_DIR}..."
mkdir -p "$BACKUP_DIR"
cp -a /etc/insiedr "$BACKUP_DIR/etc_insiedr" 2>/dev/null || true
cp -a /var/lib/insiedr/spool.db "$BACKUP_DIR/spool.db" 2>/dev/null || true

echo "[*] Stopping insiedr-service for safe upgrade..."
systemctl stop insiedr-service.service || true

if ! {
    case "$PKG_PATH" in
        *.deb) dpkg -i "$PKG_PATH" ;;
        *.rpm) rpm -Uvh "$PKG_PATH" ;;
        *) echo "ERROR: Unsupported package format." >&2; false ;;
    esac
}; then
    echo "ERROR: Upgrade failed! Restoring configuration backup..." >&2
    cp -a "$BACKUP_DIR/etc_insiedr/." /etc/insiedr/ 2>/dev/null || true
    systemctl start insiedr-service.service || true
    exit 1
fi

systemctl daemon-reload
systemctl start insiedr-service.service
echo "[*] Upgrade complete. Verifying service status..."
systemctl --no-pager status insiedr-service.service
