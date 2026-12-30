# archsim (`v1.2.0`)

**Infrastructure-Driven Mock Security Actor Predictor, Real-Time Wazuh Virtual Agent Fleet & Multi-Format Security Telemetry Simulator**

Given any infrastructure specification — YAML/JSON topology, Terraform HCL/`.tf.json`/Plan JSON, Kubernetes manifests (Service/Ingress/RBAC/PodSecurity), Docker Compose, or Korean/English natural language — `archsim` deterministically predicts every security-log-producing actor (human, machine, and threat), builds **LLM-first domain-tailored log traffic candidates (`TelemetryPlan`)**, and streams high-fidelity, Ground-Truth-labeled security telemetry into **Wazuh 4.9.2 (`Endpoints`, `Syscollector`, `SCA`, `FIM`, `Threat Hunting`)**, Splunk, OpenSearch, or Shift-Left CI/CD security gates.

---

## Core Capabilities

| Layer | Implemented Capabilities |
| :--- | :--- |
| **Input Parsers (5)** | YAML/JSON Topology, Terraform (HCL + `.tf.json` + Plan/State JSON + variables/locals/modules), Kubernetes (2-pass Service/Ingress/RBAC/PodSecurity), Docker Compose (`ports`, privileges, `depends_on`), Natural Language (Korean & English + OpenAI-compatible LLM with strict guardrails & deterministic offline fallback) |
| **LLM-First `TelemetryPlan` Candidates** | Default LLM-backed generation of domain-specific HTTP URIs, SQL queries, OS processes (`Windows`/`Linux`), Cloud API ops, multi-step work episodes, and attack payloads (`POST /api/v1/telemetry-plan/generate`); inspect, edit, download JSON, and reuse across both Batch & Live (`--telemetry-plan-in/out`) |
| **Actor Prediction (13 Categories)** | External Customers, Anonymous Crawlers, Internal Employees (auto-inferred `corporate_workstations` with dept `/24` VLANs), Developers, Privileged Admins, Service Accounts, CI/CD Runners, Security Agents, B2B Partners + 4 Threat Categories with collision-free hostnames, zone-aligned IPs, MACs, and EDR Agent IDs |
| **V2 Realism & Threat Simulation** | Stateful multi-step baseline episodes, gray-area benign SOC noise, cross-hop correlation (`trace_id`, `X-Forwarded-For`), diurnal traffic curves, session fingerprints (`session_id`/`tls_ja3`), causal World State, BFS graph-traversal attack paths with SG/NetworkPolicy port checks, misconfig/CVE & Tier-0 Crown Jewel impact, adaptive evasion, cross-actor Stage-2 pivots, and multi-custom YAML scenarios |
| **Streaming & 15 Export Formats** | Bounded-memory 64-way external merge sort or `O(1)` unsorted streaming; exports to `json`, `ndjson`, `ocsf` (v1.1), `syslog` (RFC 5424), `cef` (ArcSight), `cloudtrail` (v1.09), `okta`, `crowdstrike` (Falcon FDR), `wazuh`, `windows_event` (Security/Sysmon), `nginx`, `firewall` (PAN-OS), `suricata` (EVE JSON), `zeek` (Network JSON), and `native` auto-router (`--strip-labels` supported across all formats) |
| **Wazuh 4.9.2 Virtual Agent Fleet, Native OS/IDS & Deep Modules** | Real-time per-agent high-EPS streaming (`events_per_agent_per_min` × active agents, coalesced TCP batching up to `5,000/tick`) over native **1515/tcp TLS enrollment + 1514/tcp AES-256-CBC** with native **Windows `EventChannel` (`f:EventChannel:`), Linux `auditd`/`sudo`/`pam_unix`, virtual IDS (`Suricata EVE` / `Zeek JSON`)**, **`Syscollector` (7 DBSync tables + CVE packages)**, **`FIM/Syscheck` (`8:syscheck:`)**, **`SCA` CIS checks (`p:sca:`)**, collector-agent split (`archsim-log-collector`), `#001` clean reset, safe log purge, and inbound `#!-execd` Active Response |
| **Formal Threat Modeling, CTI Analyzer & Best-of-N Scoring** | DFD Trust Boundaries, STRIDE (6/6), NIST SP 800-207 Zero-Trust scoring, Blast Radius (with reverse email/registry flows), Schneier AND/OR Attack-Defense Trees with exact Minimum Hitting Set (`optimal_cut_set`), interactive What-If mitigation, MITRE D3FEND mapping, Diamond Model, 7-Stage Kill Chain, STIX 2.1 Attack Flow v2 JSON export, CTI/CVE Advisory Analyzer (`POST /api/v1/cti/analyze`), per-step Wazuh detection coverage, and parallel Best-of-N (`balanced`/`deep`) scoring (30% Rubric + 70% Purple-Team LLM Judge + Critique-Polish Refine) |
| **Shift-Left CI/CD Security Gate (`archsim audit`)** | Deterministic architecture & BFS attack-path auditing outputting GitHub PR **Markdown** (with IaC fix snippets), **SARIF v2.1.0**, or JSON with `--fail-on` exit-code gating (`0` pass / `2` fail), plus a dedicated **Security Audit** dashboard view |
| **Interactive Web Dashboard** | Offline-ready SOC Studio UI served at `/` with **Live SIEM Lab**, **Live Topology Graph real-time hit pulse & SOAR isolation overlay** (with one-click live host isolation), **LLM Log Traffic Candidates** editor, AI Refine, compatibility auto-remap, pre-export preview, fleet-scaled SVG Asset Graph (VLAN/dept/role filtering + SIEM `#000` badge), MITRE heatmap, and runtime LLM switcher |

---

## Integrating & Practicing with Wazuh 4.9.2

ArchSim lets you practice real **Wazuh SIEM/SOC detection, triage, and Active Response** across dozens or hundreds of endpoints **without spinning up agent containers or VMs**.

```mermaid
flowchart LR
  subgraph ARCHSIM["ArchSim (v1.2.0)"]
    TP["LLM TelemetryPlan\n(URIs, SQL, Procs, Cloud, Episodes, Payloads)"]
    ENG["Live Engine\n(per-agent logs/min + Attack Injection + Gray-Area)"]
    OA["OS Host Virtual Agents\n(#001..#N Servers & PCs)"]
    COL["archsim-log-collector\n(WAF, ALB, S3, Okta, IAM, PaaS)"]
    TP --> ENG --> OA
    ENG --> COL
  end

  subgraph WAZUH["Wazuh 4.9.2 Stack"]
    AUTH["wazuh-authd\n(1515/tcp TLS)"]
    REM["wazuh-remoted\n(1514/tcp AES-256-CBC)"]
    AN["wazuh-analysisd\n(archsim_rules.xml 100500-100517)"]
    DB["wazuh-db\n(Syscollector · SCA · FIM)"]
    IDX["Wazuh Indexer & Dashboard\n(https://localhost:8443)"]
    AUTH --> REM --> AN --> IDX
    REM --> DB --> IDX
  end

  OA -- "Enroll" --> AUTH
  OA -- "Logs + Syscollector + SCA + FIM" --> REM
  COL -- "/var/log/collector/<device>/..." --> REM
  REM -- "#!-execd Active Response (block_ip)" --> OA
```

### Step 1. Start Wazuh 4.9.2 Lab (with Disk Protection)

```bash
# Turnkey bootstrapper: clones wazuh-docker v4.9.2, installs archsim_rules.xml & Active Response,
# and disables the ~55GB CVE RocksDB feed by default (DISABLE_VULN_DETECTION=1).
bash labs/wazuh/start-wazuh-lab.sh examples/enterprise_saas.yaml

# Optional: enable live Vulnerability Detection CVE matching against ArchSim Syscollector packages
# (ensure 60GB+ free disk space on the Docker host volume):
# DISABLE_VULN_DETECTION=0 bash labs/wazuh/start-wazuh-lab.sh examples/enterprise_saas.yaml
```

*(Alternatively, use `docker compose -f labs/wazuh/docker-compose.wazuh.yml up -d` for a pre-mounted single-node lab on `https://localhost:8443`.)*

### Step 2. Generate & Keep LLM Log Traffic Candidates (Optional)

Before streaming, generate and inspect your domain-tailored log candidates (`TelemetryPlan`) via the **Live SIEM Lab → LLM Log Traffic Candidates** panel, or via API/CLI:

```bash
curl -sS -X POST http://127.0.0.1:8000/api/v1/telemetry-plan/generate \
  -H "Content-Type: application/json" \
  -d '{"content":"'"$(cat examples/enterprise_saas.yaml)"'","format":"topology","use_llm":true,"lang":"ko"}' \
  | jq '.summary'
```

### Step 3. Stream Live Virtual Agents into Wazuh

**Option A — CLI (`archsim live`)**:

```bash
.venv/bin/archsim live examples/enterprise_saas.yaml \
  --sink wazuh-agent \
  --target 127.0.0.1:1514 \
  --auth-port 1515 \
  --agent-groups archsim \
  --agent-scope os_hosts \
  --max-agents 150 \
  --scale small \
  --volume realistic \
  --events-per-agent-min 60 \
  --agent-modules \
  --reset-agents --api-password "MyS3cr37P450r.*-" \
  --purge-logs --indexer-password "SecretPassword" \
  --insecure \
  --telemetry-plan-out ./saved_plan.json
```

*(Reuse saved candidates on future runs with `--telemetry-plan-in ./saved_plan.json`, or disable deep modules with `--no-agent-modules`.)*

**Option B — Web Dashboard (`Live SIEM Lab`)**:

1. Run `.venv/bin/archsim serve --port 8000` and open `http://127.0.0.1:8000/`.
2. Open **Live SIEM Lab**, select **`Wazuh Virtual Agent Fleet (1515/1514 — Endpoints)`**, click **Test 1515/1514 Connection**, and choose **Per-Agent Log Rate** (`Auto` / `15` / `60` / `180` / `360` / `600 /min`) and **Auto-Stop Timer** (default `60 min`).
3. Toggle **Emit Agent Modules (Syscollector · FIM · SCA)** and optionally **Reset existing agents (#001) & clear old logs before starting**, then click **Start Live Stream**.
4. Use **On-Demand Attack Injection** or **Blind Purple-Team Drill** to inject realistic attack chains (`ransomware_encryption_chain`, `cloud_imds_ssrf`, `web_exploit_and_bruteforce`, etc.), then reveal the **Answer Key (IoCs)** to score your containment.

### What Appears in Wazuh Dashboard (`https://localhost:8443`)

| Wazuh Tab | What ArchSim Populates |
| :--- | :--- |
| **Endpoints → Summary** | `#001..#N` `Active` virtual OS servers & individual PCs (`Ubuntu 22.04.4`, `Windows 11 Pro`, `macOS 14.5`) + 1 `archsim-log-collector` for agentless WAF/ALB/S3/Okta/IAM/PaaS devices (`siem` `#000` excluded) |
| **Inventory Data (`Syscollector`)** | `osinfo`, `hwinfo`, `netiface`, `netaddr`, open `ports` (from topology `edges.allowed_ports`), `packages` (CVE-mapped vulnerable versions), and running `processes` |
| **SCA (Compliance)** | OS-specific CIS benchmark checks & scores reflecting host misconfigurations (`imds_v1`, `mfa_enforced: false`, `ssh_password_auth`, `privileged`, `unencrypted`, CVEs) |
| **Integrity Monitoring (`FIM`)** | Real-time `8:syscheck:` `added`/`modified`/`deleted` alerts (built-in Wazuh rule `550`, MD5/SHA1/SHA256 hashes) triggered by file-tampering/ransomware/webshell events |
| **Threat Hunting / Events** | Multi-step baseline episodes, gray-area benign anomalies, OS/Sysmon noise, and MITRE-tagged attacks matched by [labs/wazuh/archsim_rules.xml](labs/wazuh/archsim_rules.xml) (`100500`–`100514`, incl. `/var/log/collector/` paths) |
| **Active Response** | Inbound `#!-execd` commands auto-block attacker IPs inside ArchSim in real time (closed-loop defense), plus optional webhook script [labs/wazuh/archsim-active-response.sh](labs/wazuh/archsim-active-response.sh) |

### Resetting Agents (`#001`) & Reclaiming Log Storage

- **Dashboard**: Expand **Wazuh Reset (#001) & Log Storage Cleanup** inside **Live SIEM Lab** to run **Check Storage**, **Purge Logs** (safely deletes `wazuh-alerts-*`/`monitoring-*`/`statistics-*`/`archives-*`, never `.kibana*` or security indices), or **Reset Agents (#001)**.
- **Full Guide**: See [docs/WAZUH_LAB_GUIDE.md](docs/WAZUH_LAB_GUIDE.md) for Windows/WSL2 Hyper-V port notes, custom rule coexistence (`--parent-rule-id 100500`), and Active Response setup.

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

### 2. Shift-Left CI/CD Security Gate (`archsim audit`)

Audit Terraform, Kubernetes, Docker Compose, or YAML topologies on every PR:

```bash
# GitHub PR Markdown report (exits 2 if high/critical findings exist)
.venv/bin/archsim audit examples/aws_infra.tf --format markdown --fail-on high --no-llm

# SARIF v2.1.0 for GitHub Code Scanning
.venv/bin/archsim audit examples/aws_infra.tf --format sarif --fail-on none --out archsim-report.sarif --no-llm
```

Copy [labs/cicd/archsim-security-gate.yml](labs/cicd/archsim-security-gate.yml) into `.github/workflows/` for automated PR comments and SARIF uploads.

---

## Portfolio & Live Demo Walkthroughs

### Demo A: Threat Modeling → Deep Best-of-3 Scenario → Wazuh 4.9.2 Live Isolation

End-to-end workflow combining formal threat modeling, ADTree-guided scenario compilation, real-time Wazuh 4.9.2 virtual agent streaming, and host isolation:

```bash
# 1. Launch ArchSim Web Dashboard (http://127.0.0.1:8000)
.venv/bin/archsim serve --host 127.0.0.1 --port 8000

# 2. Analyze DFD Trust Boundaries, STRIDE, Zero-Trust, Blast Radius & Optimal Cut Set
curl -s -X POST http://127.0.0.1:8000/api/v1/threat-model/analyze \
  -H 'Content-Type: application/json' \
  -d "{\"content\":$(jq -Rs . examples/enterprise_saas.yaml),\"format\":\"topology\",\"lang\":\"ko\"}"

# 3. Compile a verified scenario using parallel Best-of-3 + 30/70 Rubric/LLM Judge + Critique-Polish Refine
curl -s -X POST http://127.0.0.1:8000/api/v1/scenarios/compile \
  -H 'Content-Type: application/json' \
  -d "{\"prompt\":\"Log4Shell (CVE-2021-44228) WAF bypass to EKS pod, IRSA token theft, and S3 exfiltration\",\"content\":$(jq -Rs . examples/enterprise_saas.yaml),\"format\":\"topology\",\"quality_mode\":\"deep\",\"lang\":\"ko\"}"

# 4. Start Live SIEM Lab streaming to Wazuh 4.9.2 Virtual Agent Fleet
curl -s -X POST http://127.0.0.1:8000/api/v1/live/start \
  -H 'Content-Type: application/json' \
  -d "{\"content\":$(jq -Rs . examples/enterprise_saas.yaml),\"format\":\"topology\",\"sink_type\":\"wazuh-agent\",\"host\":\"127.0.0.1\",\"port\":1514,\"auth_port\":1515,\"max_agents\":8}"

# 5. Inject a live attack scenario and isolate the affected host
curl -s -X POST http://127.0.0.1:8000/api/v1/live/inject \
  -H 'Content-Type: application/json' \
  -d '{"scenario_id":"external_web_to_db"}'

curl -s -X POST http://127.0.0.1:8000/api/v1/live/actions \
  -H 'Content-Type: application/json' \
  -d '{"action_type":"isolate_host","target":"MBP-ADM-001","reason":"Wazuh EDR alert triage"}'
```

### Demo B: Shift-Left CI/CD Security Gate PR Comment & SARIF Upload

Run `archsim audit` in GitHub Actions to block vulnerable Terraform/K8s PRs with attack-path discovery and copy-pasteable IaC fixes:

```bash
.venv/bin/archsim audit examples/aws_infra.tf --format markdown --fail-on high --no-llm
# Exit code: 2 (blocks PR merge when High/Critical findings exist)
```

Sample PR Markdown output posted by [labs/cicd/archsim-security-gate.yml](labs/cicd/archsim-security-gate.yml):

```markdown
## 🛡️ ArchSim Shift-Left Security Gate — **FAILED** (`Risk Score: 85/100`)

| Severity | Rule | Target | Finding |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | `ARCH-MISCFG-IMDSV1` | `aws_instance_app` | EC2 instance allows IMDSv1 (`http_tokens != required`) — enables SSRF credential theft (`T1552.005`). |
| **HIGH** | `ARCH-PATH-CROWN` | `aws_lb_public → aws_instance_app → aws_s3_bucket_data` | Reachable multi-hop attack path from public perimeter to Tier-0 Crown Jewel (ports: `443`). |
```

### 3. Docker & Docker Compose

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
| `archsim live` | Continuous real-time streaming (`--duration-seconds`, `--native-formats/--no-native-formats`, `--ids-sensor/--no-ids-sensor`, `--events-per-agent-min`, `--agent-modules`, `--reset-agents`, `--purge-logs`, `--telemetry-plan-in/out`) | `.venv/bin/archsim live examples/enterprise_saas.yaml --sink wazuh-agent --target 127.0.0.1:1514 --auth-port 1515 --events-per-agent-min 60` |
| `archsim audit` | Shift-Left CI/CD architecture & attack-path audit (`markdown`, `sarif`, `json`) | `.venv/bin/archsim audit examples/aws_infra.tf --format sarif --fail-on high --no-llm` |
| `archsim rules` | Generate topology- & scenario-tailored **Wazuh Custom Rules XML** and **Sigma YAML** | `.venv/bin/archsim rules examples/enterprise_saas.yaml --format both --parent-rule-id 100500 --out ./rules_out --no-llm` |
| `archsim catalog` | List scale presets (`tiny`–`enterprise`) and 11 built-in MITRE ATT&CK scenarios | `.venv/bin/archsim catalog` |
| `archsim serve` | Launch FastAPI server + SOC Web Dashboard (`/`) + OpenAPI Docs (`/docs`) | `.venv/bin/archsim serve --host 127.0.0.1 --port 8000` |

Common generation flags: `--input-format`, `--scale`, `--total-actors`, `--multiplier`, `--threat-ratio`, `--scenario`, `--custom-scenario`, `--scenario-prompt`, `--duration`, `--events-per-actor`, `--volume`, `--format` (`json|ndjson|ocsf|syslog|cef|cloudtrail|okta|crowdstrike|wazuh|windows_event|nginx|firewall|suricata|zeek|native`), `--strip-labels`, `--unsorted`, `--seed`, `--llm/--no-llm`, `--strict-llm`.

---

## REST API Reference (`archsim serve`)

| Method & Path | Description |
| :--- | :--- |
| `GET /` | Interactive ArchSim SOC Studio Web Dashboard |
| `GET /health` | Health, release version (`1.2.0`), and LLM configuration status |
| `GET /api/v1/catalog` | Asset catalog, actor categories, scale presets, and MITRE ATT&CK scenarios |
| `GET /api/v1/examples` | Built-in example topologies (YAML, Terraform, K8s, Korean NL) |
| `POST /api/v1/parse` | Parse raw architecture input into normalized `ArchitectureSpec` |
| `POST /api/v1/topology/generate` | Generate & verify a YAML topology from natural language (rule or LLM harness) |
| `POST /api/v1/topology/review` | Run deterministic `T-INV` + optional Purple-Team LLM architecture security review |
| `POST /api/v1/topology/refine` | Partially modify an existing topology YAML with natural-language instructions |
| `POST /api/v1/scenarios/compile` | Validate YAML custom attack DSL or compile NL attack prompt (`balanced`/`deep` parallel Best-of-N + 30/70 Rubric/LLM Judge + Critique-Polish Refine + Attack Tree + Detection Coverage + STIX 2.1 Attack Flow v2) |
| `POST /api/v1/scenarios/refine` | Partially modify an existing custom scenario YAML with natural-language instructions |
| `POST /api/v1/scenarios/compatibility` | Check scenario-to-topology compatibility and generate Auto-Adapt remapping |
| `POST /api/v1/cti/analyze` | Extract CVEs/MITRE TTPs/products from raw CTI advisory text and map onto active topology assets |
| `POST /api/v1/threat-model/analyze` | Run DFD Trust Boundaries, STRIDE, NIST SP 800-207 Zero-Trust, Blast Radius, and ADTree (`optimal_cut_set`) analysis |
| `POST /api/v1/threat-model/what-if` | Simulate hardening selected Attack-Defense Tree cut-set nodes and return residual risk % |
| `POST /api/v1/telemetry-plan/generate` | Generate inspectable/editable LLM log traffic candidates (`TelemetryPlan`) |
| `POST /api/v1/predict` | Predict actor cohorts, fleet sizing, and sampled `MockActor` profiles |
| `POST /api/v1/simulate` | Run Best-of-N simulation and return summary, cohorts, campaigns, scores, `telemetry_plan`, and events |
| `POST /api/v1/simulate/stream` | Bounded-memory streaming NDJSON/OCSF/Native/Syslog/CEF/JSON response |
| `POST /api/v1/export/preview` | Preview 1–5 real formatted log records before export or SIEM replay |
| `POST /api/v1/replay` | Stream simulated telemetry directly into Syslog UDP/TCP, Splunk HEC, or OpenSearch |
| `POST /api/v1/audit` | Run Shift-Left security & attack-path audit (`json`, `markdown`, `sarif`, IaC fix snippets) |
| `POST /api/v1/rules/generate` | Generate topology- & scenario-tailored Wazuh Custom Rules XML & Sigma YAML |
| `GET/POST/DELETE /api/v1/live/*` | Live SIEM Lab lifecycle (`start`, `stop`, `status`, `telemetry-plan`, `inject`, `reinject`, `drill/start`, `drill/stop`, `actions`, `actions/revoke`, `answer-key`, `wazuh/test`, `wazuh/storage`, `wazuh/cleanup`) |
| `GET/POST /api/v1/llm/*` | Runtime LLM status, provider `/models` discovery, and persistent local config (`0600`) |
| `GET/POST/PATCH/DELETE /api/v1/workspace/*` | Disk-backed saved topologies and custom scenarios (`~/.archsim/workspace/`) |

Interactive OpenAPI / Swagger UI is served at `http://127.0.0.1:8000/docs`.

---

## LLM Configuration (OpenAI-Compatible)

Natural language parsing, **domain `TelemetryPlan` log traffic candidates** (default ON for both Batch & Live), behavioral episodes, and NL attack scenario compilation automatically invoke an OpenAI-compatible LLM when configured, and fall back cleanly to deterministic offline rule engines when unconfigured or when `ARCHSIM_LLM_DISABLED=1`:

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
- **Docs**: [docs/V2_ROADMAP.md](docs/V2_ROADMAP.md), [docs/RELEASE_NOTES.md](docs/RELEASE_NOTES.md), and [docs/WAZUH_LAB_GUIDE.md](docs/WAZUH_LAB_GUIDE.md).
