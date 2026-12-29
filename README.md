# archsim (`v1.0.3`)

**Infrastructure-Driven Mock Security Actor Predictor, Real-Time Wazuh Virtual Agent Fleet & Multi-Format Security Telemetry Simulator**

Given any infrastructure specification — YAML/JSON topology, Terraform HCL/`.tf.json`/Plan JSON, Kubernetes manifests (Service/Ingress/RBAC/PodSecurity), Docker Compose, or Korean/English natural language — `archsim` deterministically predicts every security-log-producing actor (human, machine, and threat) and generates high-fidelity, Ground-Truth-labeled security telemetry ready for SIEM ingestion, live Wazuh `Endpoints` streaming, Shift-Left CI/CD security gating, and SOC analytics.

---

## Core Capabilities

| Layer | Implemented Capabilities |
| :--- | :--- |
| **Input Parsers (5)** | YAML/JSON Topology, Terraform (HCL + `.tf.json` + Plan/State JSON + variables/locals/modules), Kubernetes (2-pass Service/Ingress/RBAC/PodSecurity), Docker Compose (`ports`, privileges, `depends_on`), Natural Language (Korean & English + optional OpenAI-compatible LLM with strict guardrails & deterministic offline fallback) |
| **Actor Prediction (13 Categories)** | External Customers, Anonymous Crawlers/Visitors, Internal Employees (EDR workstations), Developers, Privileged Admins, Service Accounts, CI/CD Runners, Security Agents, B2B Partners + 4 Threat Categories (`external_attacker`, `compromised_endpoint`, `insider_threat`, `compromised_service`) with collision-free hostnames, zone-aligned IPs, MACs, and EDR Agent IDs |
| **V2 Realism & Threat Simulation** | Cross-hop correlation (`trace_id`, `X-Forwarded-For`), Diurnal traffic curves & gray-area SOC noise, session fingerprints (`session_id`/`tls_ja3`) & causal World State, graph-traversal dynamic attack paths with SG/NetworkPolicy port awareness, misconfig/CVE & Tier-0 Crown Jewel impact modeling, adaptive attacker evasion, cross-actor Stage-2 pivots, and multi-custom scenario YAML execution |
| **Streaming & 13 Export Formats** | Bounded-memory 64-way external merge sort (`O(chunk_size)` RAM) or `O(1)` unsorted streaming; exports to `json`, `ndjson`, `ocsf` (v1.1), `syslog` (RFC 5424), `cef` (ArcSight), `cloudtrail` (v1.09), `okta`, `crowdstrike` (Falcon FDR), `wazuh`, `windows_event` (Security/Sysmon), `nginx`, `firewall` (PAN-OS), and `native` auto-router (`--strip-labels` supported across all formats) |
| **Live SIEM Lab & Wazuh Virtual Agent Fleet** | Real-time continuous streaming into Syslog UDP/TCP, Splunk HEC, OpenSearch `_bulk`, or native **Wazuh 4.x Virtual Agent Fleet (`1515/tcp` TLS enrollment + `1514/tcp|udp` AES-256-CBC)** appearing as `Active` agents inside Wazuh `Endpoints`, with **Blind Purple-Team Drill Mode**, Answer Key scorecard, one-click feed mitigation, saved settings, and **Wazuh XML / Sigma YAML** rule generation |
| **Shift-Left CI/CD Security Gate (`archsim audit`)** | Deterministic architecture & BFS attack-path security auditing outputting GitHub PR **Markdown** (with IaC fix snippets), **SARIF v2.1.0** (Code Scanning), or JSON with `--fail-on` exit-code gating (`0` pass / `2` fail), plus a dedicated **Security Audit** dashboard view |
| **Interactive Web Dashboard** | Offline-ready SOC Studio UI served at `/` (`GET /` + `/static/*`) with Live SIEM Lab, AI Refine (natural-language topology/scenario partial edits), compatibility auto-remap, pre-export format preview, device-role & fleet-scaled SVG topology graph, MITRE heatmap, and multi-provider runtime LLM switcher |

---

## Quick Start

### 1. Local Python Virtual Environment

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Launch Interactive Web Dashboard + REST API at http://127.0.0.1:8000/
.venv/bin/archsim serve --port 8000
```

> **Windows (PowerShell)**: Replace `.venv/bin/archsim` with `.\.venv\Scripts\archsim.exe`.

### 2. Wazuh Virtual Agent Fleet (No Agent Containers Needed)

Register virtual infrastructure hosts directly inside Wazuh Dashboard's **Endpoints** tab as `Active` agents:

```bash
.venv/bin/archsim live examples/enterprise_saas.yaml \
  --sink wazuh-agent \
  --target 127.0.0.1:1514 \
  --auth-port 1515 \
  --agent-groups archsim \
  --agent-scope os_hosts \
  --max-agents 150 \
  --scale small \
  --volume compact \
  --no-llm
```

- **Realistic collection roles (`--agent-scope os_hosts`, default)**: skips `siem` (Server `#000`), enrolls OS servers + every individual PC (`endpoint:*`, up to `500`, `0` = auto-all) as `Active` agents, and routes agentless network/cloud devices (WAF, ALB, S3, Okta, IAM, Vault, etc.) through one dedicated `archsim-log-collector` agent (`/var/log/collector/<device>/...`).
- **Asset Graph Inspector**: auto-infers `corporate_workstations` for internal-access topologies (`EDR`, `VPN`, `IdP/SSO`, `Active Directory`, `Email Gateway`, `DLP`), allocates department-aligned `/24` VLANs, and supports interactive VLAN / department / role filtering and live hostname search.
- **Safety & coexistence**: Live SIEM Lab includes a configurable **Auto-Stop Timer** (`max_duration_minutes`, default `60` min) and optional `parent_rule_id=100500` coexistence when generating Wazuh Rules Packs.

See [docs/WAZUH_LAB_GUIDE.md](docs/WAZUH_LAB_GUIDE.md) for custom rules ([labs/wazuh/archsim_rules.xml](labs/wazuh/archsim_rules.xml)), connection probing, and Active Response setup.

### 3. Shift-Left CI/CD Security Gate (`archsim audit`)

Audit Terraform, Kubernetes, Docker Compose, or YAML topologies on every PR:

```bash
# GitHub PR Markdown report (exits 2 if high/critical findings exist)
.venv/bin/archsim audit examples/aws_infra.tf --format markdown --fail-on high --no-llm

# SARIF v2.1.0 for GitHub Code Scanning
.venv/bin/archsim audit examples/aws_infra.tf --format sarif --fail-on none --out archsim-report.sarif --no-llm
```

Copy [labs/cicd/archsim-security-gate.yml](labs/cicd/archsim-security-gate.yml) into `.github/workflows/` for automated PR comments and SARIF uploads.

### 4. Docker & Docker Compose

```bash
# Build & launch ArchSim Dashboard + API on http://127.0.0.1:8000/
docker compose up --build -d

# Optional: include the demo UDP Syslog receiver on port 5514
docker compose --profile demo-siem up --build -d
```

---

## CLI Reference (All 9 Commands)

| Command | Purpose | Example |
| :--- | :--- | :--- |
| `archsim parse` | Parse & normalize YAML/JSON/Terraform/K8s/Compose/NL topology | `.venv/bin/archsim parse examples/aws_infra.tf --no-llm` |
| `archsim predict` | Predict 13 actor cohorts & scale distribution | `.venv/bin/archsim predict examples/enterprise_saas.yaml --scale medium --threat-ratio 0.05 --override internal_employee=300` |
| `archsim generate` | Stream & export telemetry dataset (`architecture.json`, `actors.json`, `summary.json`, `events.*`) | `.venv/bin/archsim generate examples/enterprise_saas.yaml --scale small --format ocsf --chunk-size 5000 --out ./archsim_output` |
| `archsim replay` | Stream/replay simulated logs into Syslog UDP/TCP, Splunk HEC, or OpenSearch | `.venv/bin/archsim replay examples/enterprise_saas.yaml --sink splunk-hec --target https://splunk.local:8088 --speed 10.0` |
| `archsim live` | Run continuous real-time log streaming (incl. native `wazuh-agent` fleet) & attack injection | `.venv/bin/archsim live examples/enterprise_saas.yaml --sink wazuh-agent --target 127.0.0.1:1514 --auth-port 1515 --no-llm` |
| `archsim audit` | Shift-Left CI/CD architecture & attack-path audit (`markdown`, `sarif`, `json`) | `.venv/bin/archsim audit examples/aws_infra.tf --format sarif --fail-on high --no-llm` |
| `archsim rules` | Generate topology- & scenario-tailored **Wazuh Custom Rules XML** and **Sigma YAML** | `.venv/bin/archsim rules examples/enterprise_saas.yaml --format both --out ./rules_out --no-llm` |
| `archsim catalog` | List scale presets (`tiny`–`enterprise`) and 10+ built-in MITRE ATT&CK scenarios | `.venv/bin/archsim catalog` |
| `archsim serve` | Launch FastAPI server + SOC Web Dashboard (`/`) + OpenAPI Docs (`/docs`) | `.venv/bin/archsim serve --host 127.0.0.1 --port 8000` |

Common generation flags: `--input-format`, `--scale`, `--total-actors`, `--multiplier`, `--threat-ratio`, `--scenario`, `--custom-scenario`, `--scenario-prompt`, `--duration`, `--events-per-actor`, `--volume`, `--format` (`json|ndjson|ocsf|syslog|cef|cloudtrail|okta|crowdstrike|wazuh|windows_event|nginx|firewall|native`), `--strip-labels`, `--unsorted`, `--seed`, `--llm/--no-llm`, `--strict-llm`.

---

## REST API Reference (`archsim serve`)

| Method & Path | Description |
| :--- | :--- |
| `GET /` | Interactive ArchSim SOC Studio Web Dashboard |
| `GET /health` | Health, release version (`1.0.3`), and LLM configuration status |
| `GET /api/v1/catalog` | Asset catalog, actor categories, scale presets, and MITRE ATT&CK scenarios |
| `GET /api/v1/examples` | Built-in example topologies (YAML, Terraform, K8s, Korean NL) |
| `POST /api/v1/parse` | Parse raw architecture input into normalized `ArchitectureSpec` |
| `POST /api/v1/topology/generate` | Generate & verify a YAML topology from natural language (rule or LLM harness) |
| `POST /api/v1/topology/review` | Run deterministic `T-INV` + optional Purple-Team LLM architecture security review |
| `POST /api/v1/topology/refine` | Partially modify an existing topology YAML with natural-language instructions |
| `POST /api/v1/scenarios/compile` | Validate YAML custom attack DSL or compile NL attack prompt (Best-of-N + 50/50 hybrid score) |
| `POST /api/v1/scenarios/refine` | Partially modify an existing custom scenario YAML with natural-language instructions |
| `POST /api/v1/scenarios/compatibility` | Check scenario-to-topology compatibility and generate Auto-Adapt remapping |
| `POST /api/v1/predict` | Predict actor cohorts, fleet sizing, and sampled `MockActor` profiles |
| `POST /api/v1/simulate` | Run Best-of-N simulation and return summary, cohorts, campaigns, scores, and formatted events |
| `POST /api/v1/simulate/stream` | Bounded-memory streaming NDJSON/OCSF/Native/Syslog/CEF/JSON response |
| `POST /api/v1/export/preview` | Preview 1–5 real formatted log records before export or SIEM replay |
| `POST /api/v1/replay` | Stream simulated telemetry directly into Syslog UDP/TCP, Splunk HEC, or OpenSearch |
| `POST /api/v1/audit` | Run Shift-Left security & attack-path audit (`json`, `markdown`, `sarif`, IaC fix snippets) |
| `POST /api/v1/rules/generate` | Generate topology- & scenario-tailored Wazuh Custom Rules XML & Sigma YAML |
| `GET/POST /api/v1/live/*` | Live SIEM Lab session lifecycle (`start`, `stop`, `status`, `inject`, `reinject`, `drill/start`, `drill/stop`, `actions`, `answer-key`, `wazuh/test`) |
| `GET/POST /api/v1/llm/*` | Runtime LLM status, provider `/models` discovery, and persistent local config (`0600`) |
| `GET/POST/PATCH/DELETE /api/v1/workspace/*` | Disk-backed saved topologies and custom scenarios store (`~/.archsim/workspace/`) |

Interactive OpenAPI / Swagger UI is served at `http://127.0.0.1:8000/docs`.

---

## LLM Configuration (OpenAI-Compatible)

Natural language parsing, domain telemetry planning, behavioral episodes, and NL attack scenario compilation automatically invoke an OpenAI-compatible LLM when configured, and fall back cleanly to deterministic offline rule engines when unconfigured or when `ARCHSIM_LLM_DISABLED=1`:

```bash
export ARCHSIM_LLM_API_KEY="your-api-key"
export ARCHSIM_LLM_BASE_URL="https://generativelanguage.googleapis.com/v1beta/openai"
export ARCHSIM_LLM_MODEL="gemini-2.5-flash"

# Or standard provider keys
export OPENAI_API_KEY="sk-..."
export GEMINI_API_KEY="AIza..."

# Force deterministic offline execution
export ARCHSIM_LLM_DISABLED=1
```

---

## Verification & Quality Gates

- **CI Pipeline**: `.github/workflows/ci.yml` enforces `ruff check src tests`, `mypy src`, `node --check` across `app.js` and `js/*.js`, and Python `3.10`/`3.11`/`3.12` matrix `pytest --cov=archsim --cov-fail-under=80`.
- **Docs**: [docs/V2_ROADMAP.md](docs/V2_ROADMAP.md), [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md), [docs/WAZUH_LAB_GUIDE.md](docs/WAZUH_LAB_GUIDE.md), and [docs/WBS.md](docs/WBS.md).
