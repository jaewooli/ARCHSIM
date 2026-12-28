#!/usr/bin/env bash
# Wazuh Active Response integration script for ArchSim Live SIEM Lab.
# Place in /var/ossec/active-response/bin/archsim-active-response.sh (chmod 750, chown root:wazuh)
# Set ARCHSIM_API_URL (default: http://127.0.0.1:8767) if ArchSim runs on another host.

set -euo pipefail

ARCHSIM_API_URL="${ARCHSIM_API_URL:-http://127.0.0.1:8767}"
INPUT_JSON="$(cat)"

SRC_IP="$(echo "$INPUT_JSON" | python3 -c '
import json, sys
try:
    msg = json.load(sys.stdin)
    alert = msg.get("parameters", {}).get("alert", {})
    data = alert.get("data", {})
    ip = data.get("srcip") or data.get("src_ip") or alert.get("srcip") or ""
    print(ip)
except Exception:
    print("")
')"

if [[ -z "$SRC_IP" ]]; then
  exit 0
fi

curl -sf -X POST "${ARCHSIM_API_URL}/api/v1/live/actions" \
  -H "Content-Type: application/json" \
  -d "{\"action_type\":\"block_ip\",\"target\":\"${SRC_IP}\",\"reason\":\"Wazuh Active Response\"}" \
  >/dev/null 2>&1 || true
