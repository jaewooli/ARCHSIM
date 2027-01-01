#!/usr/bin/env bash
# Wazuh Active Response integration script for ArchSim Live SIEM Lab.
# Place in /var/ossec/active-response/bin/archsim-active-response.sh (chmod 750, chown root:wazuh)
# Set ARCHSIM_API_URL (default: http://127.0.0.1:8000) if ArchSim runs on another host.

set -euo pipefail

ARCHSIM_API_URL="${ARCHSIM_API_URL:-http://127.0.0.1:8000}"
ARCHSIM_API_TOKEN="${ARCHSIM_API_TOKEN:-}"
INPUT_JSON="$(cat)"

PAYLOAD_INFO="$(printf '%s' "$INPUT_JSON" | python3 -c '
import ipaddress, json, sys
try:
    msg = json.load(sys.stdin)
    cmd = str(msg.get("command") or "add").strip().lower()
    alert = msg.get("parameters", {}).get("alert", {}) if isinstance(msg.get("parameters"), dict) else {}
    data = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}
    raw_ip = str(data.get("srcip") or data.get("src_ip") or alert.get("srcip") or "").strip()
    if not raw_ip:
        raise SystemExit(0)
    ip_obj = ipaddress.ip_address(raw_ip)
    endpoint = "/api/v1/live/actions/revoke" if cmd == "delete" else "/api/v1/live/actions"
    body = {"action_type": "block_ip", "target": str(ip_obj), "reason": "Wazuh Active Response"}
    print(endpoint)
    print(json.dumps(body))
except Exception:
    raise SystemExit(0)
')"

if [[ -z "$PAYLOAD_INFO" ]]; then
  exit 0
fi

ENDPOINT="$(printf '%s\n' "$PAYLOAD_INFO" | sed -n '1p')"
BODY="$(printf '%s\n' "$PAYLOAD_INFO" | sed -n '2p')"

CURL_ARGS=(-sf -X POST "${ARCHSIM_API_URL}${ENDPOINT}" -H "Content-Type: application/json" -d "$BODY")
if [[ -n "$ARCHSIM_API_TOKEN" ]]; then
  CURL_ARGS+=(-H "Authorization: Bearer ${ARCHSIM_API_TOKEN}")
fi

curl "${CURL_ARGS[@]}" >/dev/null 2>&1 || true
