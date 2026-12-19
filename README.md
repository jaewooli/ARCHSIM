# archsim (`v1.0.1`)

**Infrastructure-Driven Mock Security Actor Predictor & Multi-Format Security Telemetry Simulator**

Given any infrastructure specification — YAML/JSON topology, Terraform HCL/`.tf.json`/Plan JSON, Kubernetes manifests (Service/Ingress/RBAC/PodSecurity), Docker Compose, or Korean/English natural language — `archsim` deterministically predicts every security-log-producing actor (human, machine, and threat) and generates high-fidelity, Ground-Truth-labeled security telemetry ready for SIEM ingestion, streaming replay, and SOC analytics.

---

## Core Capabilities

| Layer | Implemented Capabilities |
| :--- | :--- |
| **Input Parsers (5)** | YAML/JSON Topology, Terraform (HCL + `.tf.json` + Plan/State JSON + variables/locals/modules), Kubernetes (2-pass Service/Ingress/RBAC/PodSecurity), Docker Compose (`ports`, privileges, `depends_on`), Natural Language (Korean & English + optional OpenAI-compatible LLM with strict guardrails & deterministic offline fallback) |
| **Actor Prediction (13 Categories)** | External Customers, Anonymous Crawlers/Visitors, Internal Employees (EDR workstations), Developers, Privileged Admins, Service Accounts, CI/CD Runners, Security Agents, B2B Partners + 4 Threat Categories (`external_attacker`, `compromised_endpoint`, `insider_threat`, `compromised_service`) with collision-free hostnames, zone-aligned IPs, MACs, and EDR Agent IDs |
| **Threat Chains & Custom DSL** | 10 built-in MITRE ATT&CK scenarios (Phishing+C2, Web Exploit/Bruteforce, K8s Secrets/IMDS, Insider Exfil, Ransomware, CI/CD Supply Chain, Cloud IMDS/SSRF, DNS Tunneling, Impossible Travel, Container Escape) + YAML/NL Custom Attack Scenario DSL (`examples/custom_scenario.yaml`) + blind-probing resilience |
| **Streaming & 9 Export Formats** | Bounded-memory 64-way external merge sort (`O(chunk_size)` RAM, ~9.1 MiB at 5,000 actors / 35k+ events) or `O(1)` unsorted streaming; exports to `json`, `ndjson`, `ocsf` (v1.1), `syslog` (RFC 5424), `cef` (ArcSight), `cloudtrail` (v1.09), `okta`, `crowdstrike` (Falcon FDR), and `native` auto-router (`--strip-labels` supported across all 9) |
| **SIEM Sinks & Timed Replay** | Direct streaming into Syslog UDP/TCP (IPv4/IPv6), Splunk HEC (`SecretStr` scrubbing, retry/code validation), and OpenSearch `_bulk` with configurable burst (`--speed 0`) or accelerated (`--speed 10.0`) pacing |
| **Interactive Web Dashboard** | Offline-ready SOC Studio UI served at `/` (`GET /` + `/static/*`) with dedicated Simulation Replay Studio, device-role & fleet-scaled SVG topology graph, actor cohort & log source charts, interactive event timeline & payload inspector, MITRE heatmap, and multi-provider runtime LLM switcher |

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

### 2. Docker & Docker Compose

```bash
# Build & launch ArchSim Dashboard + API on http://127.0.0.1:8000/
docker compose up --build -d

# Optional: include the demo UDP Syslog receiver on port 5514
docker compose --profile demo-siem up --build -d

# Stream telemetry from container into the demo syslog receiver
docker compose exec archsim archsim replay /app/examples/enterprise_saas.yaml \
  --no-llm --sink syslog-udp --target syslog-receiver:5514 --scale small
```

---

## CLI Reference (All 6 Commands)

| Command | Purpose | Example |
| :--- | :--- | :--- |
| `archsim parse` | Parse & normalize YAML/JSON/Terraform/K8s/Compose/NL topology | `.venv/bin/archsim parse examples/aws_infra.tf --no-llm` |
| `archsim predict` | Predict 13 actor cohorts & scale distribution | `.venv/bin/archsim predict examples/enterprise_saas.yaml --scale medium --threat-ratio 0.05 --override internal_employee=300` |
| `archsim generate` | Stream & export telemetry dataset (`architecture.json`, `actors.json`, `summary.json`, `events.*`) | `.venv/bin/archsim generate examples/enterprise_saas.yaml --scale small --format ocsf --chunk-size 5000 --out ./archsim_output` |
| `archsim replay` | Stream/replay simulated logs into Syslog UDP/TCP, Splunk HEC, or OpenSearch | `.venv/bin/archsim replay examples/enterprise_saas.yaml --sink splunk-hec --target https://splunk.local:8088 --speed 10.0` |
| `archsim catalog` | List scale presets (`tiny`–`enterprise`) and 10 built-in MITRE ATT&CK scenarios | `.venv/bin/archsim catalog` |
| `archsim serve` | Launch FastAPI server + SOC Web Dashboard (`/`) + OpenAPI Docs (`/docs`) | `.venv/bin/archsim serve --host 127.0.0.1 --port 8000` |

Common generation flags: `--input-format`, `--scale`, `--total-actors`, `--multiplier`, `--threat-ratio`, `--scenario`, `--custom-scenario`, `--scenario-prompt`, `--duration`, `--events-per-actor`, `--format` (`json|ndjson|ocsf|syslog|cef|cloudtrail|okta|crowdstrike|native`), `--strip-labels`, `--unsorted`, `--seed`, `--llm/--no-llm`, `--strict-llm`.

---

## REST API Reference (`archsim serve`)

| Method & Path | Description |
| :--- | :--- |
| `GET /` | Interactive ArchSim SOC Studio Web Dashboard |
| `GET /health` | Health, release version (`1.0.1`), and LLM configuration status |
| `GET /api/v1/catalog` | Asset catalog, actor categories, scale presets, and MITRE ATT&CK scenarios |
| `GET /api/v1/examples` | Built-in example topologies (YAML, Terraform, K8s, Korean NL) |
| `POST /api/v1/parse` | Parse raw architecture input into normalized `ArchitectureSpec` |
| `POST /api/v1/topology/generate` | Generate & verify a YAML topology from natural language (rule or LLM harness) |
| `POST /api/v1/topology/review` | Run deterministic `T-INV` + optional Purple-Team LLM architecture security review |
| `POST /api/v1/scenarios/compile` | Validate YAML custom attack DSL or compile NL attack prompt (Best-of-N + 50/50 hybrid score) |
| `POST /api/v1/predict` | Predict actor cohorts, fleet sizing, and sampled `MockActor` profiles |
| `POST /api/v1/simulate` | Run Best-of-N simulation and return summary, cohorts, campaigns, scores, and formatted events |
| `POST /api/v1/simulate/stream` | Bounded-memory streaming NDJSON/OCSF/Native/Syslog/CEF/JSON response |
| `POST /api/v1/replay` | Stream simulated telemetry directly into Syslog UDP/TCP, Splunk HEC, or OpenSearch |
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
- **Release Notes & Roadmap**: See [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md) and [docs/WBS.md](docs/WBS.md).
