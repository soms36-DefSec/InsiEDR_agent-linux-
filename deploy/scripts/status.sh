#!/usr/bin/env bash
set -euo pipefail

echo "=== InsiEDR Service Status ==="
systemctl --no-pager status insiedr-service.service || true
echo ""
echo "=== Spool & State Directory ==="
ls -lh /var/lib/insiedr/ 2>/dev/null || echo "(no access or not present)"
echo ""
echo "=== Recent Logs ==="
journalctl -u insiedr-service.service -n 20 --no-pager 2>/dev/null || true
