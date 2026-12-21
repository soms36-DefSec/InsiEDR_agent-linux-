#!/usr/bin/env bash
set -euo pipefail

# Interactive configuration helper for InsiEDR Linux Agent
CONFIG_FILE="/etc/insiedr/agent.toml"

if [[ $EUID -ne 0 ]]; then
    echo "ERROR: configure.sh must be run as root." >&2
    exit 1
fi

read -r -p "InsiEDR Server URL [https://127.0.0.1:5000]: " SERVER_URL
SERVER_URL="${SERVER_URL:-https://127.0.0.1:5000}"

DEFAULT_ID="INSIEDR-LINUX-$(hostname -s | tr '[:lower:]' '[:upper:]')"
read -r -p "Agent ID [${DEFAULT_ID}]: " AGENT_ID
AGENT_ID="${AGENT_ID:-$DEFAULT_ID}"

mkdir -p /etc/insiedr
cat > "$CONFIG_FILE" <<EOF
server_url = "${SERVER_URL}"
agent_id = "${AGENT_ID}"
egress_profile = "default"
event_telemetry_enabled = true
telemetry_optimization_enabled = true
corporate_domains = []
approved_usb_ids = []
EOF

chown root:insiedr "$CONFIG_FILE" 2>/dev/null || true
chmod 0640 "$CONFIG_FILE"
echo "[*] Wrote ${CONFIG_FILE} with mode 0640."
