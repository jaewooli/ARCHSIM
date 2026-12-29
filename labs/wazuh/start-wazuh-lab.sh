#!/usr/bin/env bash
# Turnkey bootstrapper for a real Wazuh 4.9.2 single-node lab integrated with ArchSim.
# Usage: bash labs/wazuh/start-wazuh-lab.sh [target_arch_yaml]
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
ARCH_FILE="${1:-$ROOT_DIR/examples/enterprise_saas.yaml}"
LAB_DIR="$ROOT_DIR/labs/wazuh/.wazuh-docker"
SINGLE_DIR="$LAB_DIR/single-node"
DISABLE_VULN_DETECTION="${DISABLE_VULN_DETECTION:-1}"

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: 'docker' not found in PATH." >&2
  exit 1
fi

if [ ! -d "$LAB_DIR" ]; then
  git clone --branch v4.9.2 --depth 1 https://github.com/wazuh/wazuh-docker.git "$LAB_DIR"
fi

# Expose Dashboard on port 8443
sed -i 's/443:5601/8443:5601/g' "$SINGLE_DIR/docker-compose.yml"

if [ ! -d "$SINGLE_DIR/config/wazuh_indexer_ssl_certs" ]; then
  (cd "$SINGLE_DIR" && docker compose -f generate-indexer-certs.yml run --rm -T generator)
fi

(cd "$SINGLE_DIR" && docker compose up -d)

echo "Waiting for wazuh.manager container..."
MGR_CONTAINER="$(docker ps --format '{{.Names}}' | grep 'wazuh\.manager' | head -n 1)"
if [ -z "$MGR_CONTAINER" ]; then
  echo "ERROR: wazuh.manager container did not start." >&2
  exit 1
fi
sleep 12

# Install base rules (100500-100514) + coexisting generated rules (z_ prefix loads after 100500)
TMP_GEN="$(mktemp)"
trap 'rm -f "$TMP_GEN"' EXIT
"$ROOT_DIR/.venv/bin/archsim" rules "$ARCH_FILE" --format wazuh --parent-rule-id 100500 --out "$TMP_GEN" --no-llm

docker cp "$ROOT_DIR/labs/wazuh/archsim_rules.xml" "$MGR_CONTAINER:/var/ossec/etc/rules/archsim_rules.xml"
docker cp "$TMP_GEN" "$MGR_CONTAINER:/var/ossec/etc/rules/z_archsim_generated_rules.xml"
docker cp "$ROOT_DIR/labs/wazuh/archsim-active-response.sh" "$MGR_CONTAINER:/var/ossec/active-response/bin/archsim-active-response.sh"

docker exec -e DISABLE_VULN_DETECTION="$DISABLE_VULN_DETECTION" "$MGR_CONTAINER" bash -c '
  chown root:wazuh /var/ossec/etc/rules/archsim_rules.xml /var/ossec/etc/rules/z_archsim_generated_rules.xml /var/ossec/active-response/bin/archsim-active-response.sh
  chmod 660 /var/ossec/etc/rules/archsim_rules.xml /var/ossec/etc/rules/z_archsim_generated_rules.xml
  chmod 750 /var/ossec/active-response/bin/archsim-active-response.sh
  /var/ossec/bin/agent_groups -a -g archsim -q || true
  python3 - <<PY
import os
import re
from pathlib import Path
p = Path("/var/ossec/etc/ossec.conf")
txt = p.read_text(encoding="utf-8")
if os.environ.get("DISABLE_VULN_DETECTION", "1") == "1":
    txt = re.sub(
        r"(<vulnerability-detection>[\s\S]*?<enabled>)yes(</enabled>)",
        r"\1no\2",
        txt,
        count=1,
    )
else:
    txt = re.sub(
        r"(<vulnerability-detection>[\s\S]*?<enabled>)no(</enabled>)",
        r"\1yes\2",
        txt,
        count=1,
    )
if "<!-- ARCHSIM_NATIVE_AR -->" not in txt:
    block = """
  <!-- ARCHSIM_NATIVE_AR -->
  <active-response>
    <command>firewall-drop</command>
    <location>local</location>
    <level>10</level>
    <timeout>300</timeout>
  </active-response>
</ossec_config>"""
    txt = txt.replace("</ossec_config>", block, 1)
p.write_text(txt, encoding="utf-8")
PY
  /var/ossec/bin/wazuh-analysisd -t
  /var/ossec/bin/wazuh-control restart
'

echo "DONE! Wazuh Dashboard: https://localhost:8443 (admin / SecretPassword)"
echo "Connect ArchSim Live SIEM Lab -> Wazuh Virtual Agent Fleet (127.0.0.1:1514, authd 1515, group: archsim)."
echo "Tip: vulnerability-detection is disabled by default (DISABLE_VULN_DETECTION=1) to prevent ~55GB CVE feed disk spikes. Set DISABLE_VULN_DETECTION=0 to match ArchSim Syscollector inventory against live CVEs."
