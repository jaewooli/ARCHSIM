#!/usr/bin/env bash
# Wazuh Active Response integration script for ArchSim Live SIEM Lab.
# Place in /var/ossec/active-response/bin/archsim-active-response.sh (chmod 750, chown root:wazuh)
# Set ARCHSIM_API_URL (default: http://127.0.0.1:8000) if ArchSim runs on another host.

set -euo pipefail

ARCHSIM_API_URL="${ARCHSIM_API_URL:-http://127.0.0.1:8000}"
ARCHSIM_API_TOKEN="${ARCHSIM_API_TOKEN:-}"
ARCHSIM_AR_ACTION="${ARCHSIM_AR_ACTION:-block_ip}"
INPUT_JSON="$(cat)"

PAYLOAD_INFO="$(printf '%s' "$INPUT_JSON" | ARCHSIM_AR_ACTION="$ARCHSIM_AR_ACTION" python3 -c '
import ipaddress, json, os, sys
try:
    msg = json.load(sys.stdin)
    cmd = str(msg.get("command") or "add").strip().lower()
    action = str(os.environ.get("ARCHSIM_AR_ACTION") or "block_ip").strip().lower()
    if action not in ("block_ip", "isolate_host", "lock_user"):
        action = "block_ip"
    params = msg.get("parameters", {}) if isinstance(msg.get("parameters"), dict) else {}
    alert = params.get("alert", {}) if isinstance(params.get("alert"), dict) else {}
    data = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}
    aws = data.get("aws", {}) if isinstance(data.get("aws"), dict) else {}
    win_ed = data.get("win", {}).get("eventdata", {}) if isinstance(data.get("win"), dict) and isinstance(data.get("win", {}).get("eventdata"), dict) else {}
    agent = alert.get("agent", {}) if isinstance(alert.get("agent"), dict) else {}

    target = ""
    if action == "block_ip":
        raw_ip = str(data.get("srcip") or data.get("src_ip") or aws.get("sourceIPAddress") or win_ed.get("IpAddress") or alert.get("srcip") or "").strip()
        if not raw_ip:
            raise SystemExit(0)
        target = str(ipaddress.ip_address(raw_ip))
    elif action == "isolate_host":
        target = str(data.get("dst_component") or agent.get("name") or data.get("hostname") or "").strip()
    elif action == "lock_user":
        aws_uid = aws.get("userIdentity", {}) if isinstance(aws.get("userIdentity"), dict) else {}
        cand = str(data.get("srcuser") or win_ed.get("TargetUserName") or aws_uid.get("userName") or "").strip()
        target = "" if cand.lower() == "anonymous" else cand

    if not target:
        raise SystemExit(0)
    endpoint = "/api/v1/live/actions/revoke" if cmd == "delete" else "/api/v1/live/actions"
    body = {"action_type": action, "target": target, "reason": f"Wazuh Active Response ({action})"}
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
