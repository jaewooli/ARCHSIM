<div align="center">

# ARCHSIM

**Zero-VM Wazuh 4.9.2 SOC Practice & Detection Engineering Platform — Multi-Format Telemetry Simulator**

[![Version](https://img.shields.io/badge/version-v1.3.0-2563eb?style=flat-square)](docs/RELEASE_NOTES.md)
[![CI](https://github.com/jaewooli/ARCHSIM/actions/workflows/ci.yml/badge.svg)](https://github.com/jaewooli/ARCHSIM/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab?style=flat-square&logo=python&logoColor=white)](pyproject.toml)
[![FastAPI](https://img.shields.io/badge/FastAPI-SOC%20Studio-009688?style=flat-square&logo=fastapi&logoColor=white)](#rest-api-reference-archsim-serve)
[![Wazuh](https://img.shields.io/badge/Wazuh-4.9.2%20Virtual%20Agents-00a9e0?style=flat-square)](#wazuh-492-live-practice-lab)
[![OCSF](https://img.shields.io/badge/OCSF-v1.1-6366f1?style=flat-square)](#simulation-15-export-formats--detection-rules)
[![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK%20%7C%20D3FEND%20%7C%20STIX%202.1-dc2626?style=flat-square)](#formal-threat-modeling-cti--kill-chain-studio)

[Quick Start](#quick-start) · [한국어 가이드](docs/USER_GUIDE_KO.md) · [Why ArchSim?](#why-archsim) · [Architecture](#architecture) · [Codebase Map](docs/ARCHITECTURE.md) · [Key Features](#key-features) · [Wazuh 4.9.2 Lab](#wazuh-492-live-practice-lab) · [Demos](#end-to-end-demos) · [CLI](#cli-reference) · [API](#rest-api-reference-archsim-serve) · [LLM Setup](#llm-configuration)

</div>

---

Given any infrastructure specification — **YAML/JSON topology, Terraform HCL/`.tf.json`/Plan JSON, Kubernetes manifests, Docker Compose, or Korean/English natural language** — **ArchSim** deterministically predicts every security-log-producing actor (human, machine, and adversary), synthesizes **LLM-first domain-tailored telemetry plans (`TelemetryPlan`)**, and streams Ground-Truth-labeled security logs into **Wazuh 4.9.2**, Splunk, OpenSearch, or Shift-Left CI/CD security gates.

> [!TIP]
> **Zero-VM SIEM Practice & 100% Offline Fallback.** Run dozens to hundreds of realistic endpoints (`Syscollector`, `FIM`, `SCA`, native OS/IDS logs, and Active Response) against a live Wazuh 4.9.2 manager without spinning up VMs or agent containers. Every LLM feature falls back cleanly to deterministic offline rule engines when no API key is configured.

---

> [!NOTE]
> **Scope & Realistic Boundaries.** ArchSim excels at **low-cost SIEM rule tuning, SOC Tier-1 triage drills, and topology-driven attack-path training** across 50–150+ virtual hosts. Because telemetry is synthesized (no live OS kernel or packet capture), it does **not** replace full live-OS DFIR forensics, memory dumps, or unanticipated kernel artifacts.

## Measured External Ruleset Benchmark (`archsim benchmark`)

Offline Python emulation of 12 external detection rules (Wazuh built-in + SigmaHQ-equivalent) evaluated strictly on exported wire records with ArchSim's own custom rules (`100500–100518`) **completely bypassed** and zero reads of internal `labels`, `severity`, or `outcome` fields (`strip_labels=True`, reproducible `seed=42`, `examples/enterprise_saas.yaml`, `small` scale):

| Metric | Measured Result |
| :--- | :--- |
| **Events Generated** | `6,468` (`135` malicious, `6,333` benign) |
| **Generation Throughput** | **`27,278.9 EPS`** (`237.1 ms`) |
| **External Rule Coverage** (Wazuh Built-In + SigmaHQ) | **`12 / 12` (`100.0%`)** |
| **Malicious Detection Rate** (12 emulated external rules alone) | **`37.0%`** (`50 / 135`) |
| **Benign False-Positive Rate** (incl. gray-area noise) | **`5.42%`** (`343 / 6,333`) |

> Highlights: `sigmahq_aws_iam_or_kms_tamper` (**3 TP / 0 FP**), `wazuh_builtin_550_fim_syscheck` (**5 TP / 0 FP**), `wazuh_builtin_5710_sshd_fail` (**1 TP / 0 FP**), `wazuh_builtin_31103_web_sqli_traversal` (**1 TP / 0 FP**), `wazuh_builtin_92032_sysmon_powershell` (**1 TP / 0 FP**), `sigmahq_k8s_pods_exec_or_secrets` (**6 TP / 23 FP** via standard `audit.k8s.io/v1` wire JSON). Reproduce anytime with `.venv/bin/archsim benchmark examples/enterprise_saas.yaml --scale small --format markdown`.

---

## Why ArchSim?

| Dimension | Traditional VM / Container Cyber Range | **ArchSim (`v1.3.0`)** |
| :--- | :--- | :--- |
| **Setup Time** | Hours to days of Ansible/Terraform provisioning | **Seconds** from YAML, Terraform, K8s, Compose, or NL prompt |
| **Resource Footprint** | Heavy CPU/RAM per OS VM (impractical at 50–200 hosts) | **Lightweight Python process** with bounded-memory streaming |
| **Telemetry Realism** | Often sparse or synthetic toy events | **13 actor cohorts**, multi-step episodes, gray-area noise, 15 native formats |
| **Detection Engineering** | Manual attack replay & rule authoring | **Auto-generated Wazuh XML & Sigma YAML** + per-step coverage checks |
| **Purple-Team & CI/CD** | Separate disconnected tools | **Built-in SOC Studio UI**, Blind Drills, AAR history, & PR security gate |

---

## Architecture

```mermaid
flowchart LR
  subgraph IN["Inputs (5 Parsers + 9 Blueprints)"]
    I1["YAML / JSON\nTopology"]
    I2["Terraform HCL\n.tf.json / Plan"]
    I3["Kubernetes &\nDocker Compose"]
    I4["Korean / English\nNatural Language"]
  end

  subgraph CORE["ArchSim (v1.3.0) Core Engine"]
    V["Formal Verifier\n(T-INV-1..7 · S-INV-*)"]
    TM["Threat Model & ADTree\n(DFD · STRIDE · D3FEND · STIX 2.1)"]
    SC["Best-of-N Scenario Engine\n(Rubric 30% + LLM Judge 70%)"]
    TP["TelemetryPlan\n(LLM-First + Offline Fallback)"]
    ENG["Actor Predictor & Simulator\n(13 Categories · Live High-EPS)"]
  end

  subgraph OUT["Outputs & Integrations"]
    O1["Wazuh 4.9.2 Fleet\n(1515/1514 + Modules + AR)"]
    O2["Splunk HEC · OpenSearch\nSyslog UDP / TCP"]
    O3["15 Export Formats\n(OCSF · CloudTrail · EVE · Zeek)"]
    O4["GitHub PR Gate\n(Markdown · SARIF v2.1.0)"]
  end

  IN --> V --> TM --> SC --> ENG
  TP --> ENG
  ENG --> O1
  ENG --> O2
  ENG --> O3
  TM --> O4
```

---

## Key Features

### Topology Parsing (5 Formats) & 9 Verified Blueprints

- **5 Input Parsers**: YAML/JSON topology, Terraform (HCL, `.tf.json`, Plan/State JSON with variables/locals/modules), Kubernetes (2-pass Service/Ingress/RBAC/PodSecurity), Docker Compose (`ports`, privileges, `depends_on`), and Korean/English natural language with OpenAI-compatible LLM harness (`repair`/`refine` loops with strict invariant gating).
- **9 Zero-Unmediated-Crossing Blueprints** (all verified `T-INV-1..7` & `unmediated_crossings_count == 0`):

| Blueprint ID | Domain & Stack | Key Trust Boundaries |
| :--- | :--- | :--- |
| `aws_eks_saas` | AWS EKS Cloud SaaS | WAF → ALB → EKS → RDS/S3 + Okta/IAM/CI-CD |
| `onprem_ad_dmz` | On-Prem AD + DMZ 3-Tier | Firewall → WAF → Web → Internal API GW → WAS → DB + AD |
| `fintech_segmented` | Fintech Segmented Ledger | WAF → API GW → EKS → Ledger DB/Vault/DLP + Okta/IAM |
| `cloud_data_platform` | Cloud Data & Analytics | Edge → Ingestion/EKS → Data Warehouse/S3 + IAM/SIEM |
| `healthcare_emr_hybrid` | Healthcare EMR Hybrid | WAF → EMR API GW → EMR App → DB + AD/VPN/Email/EDR |
| `ecommerce_high_traffic` | E-Commerce High-Traffic | CDN → WAF → ALB → EKS → Redis/RDS/S3 + ECR/GitHub Actions |
| `ai_rag_platform` | AI / RAG LLM Platform | WAF → LLM API GW → RAG/vLLM EKS → Vector DB/Model S3/Cache |
| `zero_trust_corp_hybrid` | Zero-Trust Corporate & Cloud Hybrid | Okta/Email/EDR → ZTNA VPN/WAF/API GW → Web/Services → DB/Vault/DLP + IAM |
| `cicd_devsecops_factory` | DevSecOps CI/CD & Supply Chain Factory | GitHub Enterprise → Actions → ECR/Vault → EKS ← WAF/ALB + RDS/S3/IAM |

- **Natural Language & Posture Hardening**: Supports Korean multi-negation (`"WAF와 VPN 없이"` / `"WAF, VPN 없이"`), auto-places standalone `web_app` nodes in `dmz` (`public`) for minimal 2-tier prompts, recognizes AI/RAG & OT/SCADA keywords, synchronizes canonical security posture metadata (`mfa_enforced`, `imds_v2_required`, `encryption_at_rest`, `ssh_password_auth`) across `hardened`/`realistic`/`vulnerable_lab`, and performs deterministic edge deduplication (merging `allowed_ports`) & non-public zone exposure normalization.

### Formal Threat Modeling, CTI & Kill-Chain Studio

- **Formal Threat Model**: DFD Trust Boundaries (including unmediated downward `DATA → INTERNET` egress detection), STRIDE (`6/6`), NIST SP 800-207 Zero-Trust scoring (passive `SIEM` excluded from PDP credit, posture gap penalties), Blast Radius (with reverse Email/Registry/AD/IdP/EDR/Git flows), and Schneier AND/OR Attack-Defense Trees with exact Minimum Hitting Set (`optimal_cut_set`) + interactive What-If simulation.
- **Threat Frameworks & Export**: MITRE D3FEND countermeasure mapping, Diamond Model, Lockheed Martin 7-Stage Kill Chain, and **STIX 2.1 Attack Flow v2** JSON bundles (with `TAxxxx` tactic IDs and resolving `identity` SDO).
- **CTI Advisory Analyzer** (`POST /api/v1/cti/analyze`): Extracts CVEs, MITRE TTPs, and vendor/product mentions with word-boundary matching, maps them onto active topology nodes, and synthesizes ready-to-compile scenario prompts.
- **Best-of-N Scenario Engine & Interactive Storyboard**: Parallel `balanced`/`deep` candidate generation scored by `30% Deterministic Rubric + 70% Purple-Team LLM Judge` with critique-polish refinement, `requires_facts`/`produces_facts` runtime gating, selectable candidate tabs, step reorder/delete (`normalize_steps=true`), and live YAML edit/re-verify.
- **8 Pre-Verified Threat Groups & 20 Built-In Scenarios**: `scattered_spider`, `teamtnt`, `lockbit`, `lazarus`, `volt_typhoon`, `midnight_blizzard`, `fin7`, and `lapsus` — all verified `passed=True` across all **9 blueprints** in both `kill_chain` and `atomic` modes (**144 combinations**), plus 20 built-in MITRE ATT&CK scenarios and vulnerability-aware offline fallback (`CVE-*`, `imds_v1`, `public_bucket`, `ssh_password_auth`, `mfa_disabled`) with `stealth`/`noisy` pacing.

### Simulation, 15 Export Formats & Detection Rules

- **V2 Realism Engine**: 13 actor categories (external users, crawlers, auto-inferred employee/admin workstations with dept `/24` VLANs, developers, service accounts, CI/CD, security agents, B2B partners + 4 threat categories), stateful baseline episodes, gray-area benign SOC noise, `trace_id`/`X-Forwarded-For` correlation, diurnal traffic curves, adaptive evasion, and `--strip-labels` ground-truth scrubbing.
- **15 Export Formats**: `json`, `ndjson`, `ocsf` (v1.1), `syslog` (RFC 5424), `cef` (ArcSight), `cloudtrail` (v1.09), `okta`, `crowdstrike` (Falcon FDR), `wazuh`, `windows_event` (Security/Sysmon), `nginx`, `firewall` (PAN-OS), `suricata` (EVE JSON), `zeek` (Network JSON), and `native` auto-router.
- **Adversarial Closed-Loop Defense (`Live SIEM Lab`)**: Isolating a benign web/app host causes real HTTP `503` outages, lowers `sla_availability_pct`, and penalizes the AAR score (up to `-15 pts`). With `adaptive_evasion=True`, attackers blocked by `block_ip` rotate IPs and attackers locked via `lock_user` during cloud/IAM/K8s/data stages pivot via **stolen session/STS token persistence** (`svc-token-*`).
- **Auto-Generated Detection Rules** (`archsim rules`): Emits topology- & scenario-tailored **Wazuh XML** (with `{placeholder}` stripping, `low` severity regex support, and `<if_matched_sid>`/`<frequency>`/`<timeframe>` companion rules for `burst_count >= 3`) and **Sigma YAML**, plus per-step coverage diagnostics (`has_siem`, target validity, decoder accuracy).

### Interactive SOC Studio Web Dashboard

- Served offline-ready at `/` with **en / ko** localization, dark/light themes, and persistent workspace library (`~/.archsim/workspace/`).
- **Live SIEM Lab**: Configure Wazuh Virtual Agent Fleet, edit LLM `TelemetryPlan` candidates, inject live attacks, run **Blind Purple-Team Drills** with scored AAR history, and reset/purge Wazuh indices safely.
- **Live Topology Graph**: Fleet-scaled SVG graph with VLAN/department/role filters, SIEM `#000` badge, real-time pulsing attack hits (`LIVE ×N`), containment shields (`ISOLATED`), and one-click host isolation.
- **Security Audit View**: Visual Shift-Left findings, BFS attack paths, and copy-pasteable IaC remediation snippets.

---

## Quick Start

### 1. Local Python Virtual Environment

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"

# Launch Interactive Web Dashboard + REST API at http://127.0.0.1:8000/ (add --open to auto-open browser)
.venv/bin/archsim serve --port 8000 --open

# Or generate an offline OCSF telemetry dataset in one command (output -> ./archsim_output)
.venv/bin/archsim generate examples/enterprise_saas.yaml --format ocsf --no-llm
```

> **Windows (PowerShell):** Replace `.venv/bin/archsim` with `.\.venv\Scripts\archsim.exe`.

### 2. Docker & Docker Compose

```bash
# Build & launch ArchSim Dashboard + API on http://127.0.0.1:8000/
docker compose up --build -d

# Optional: include the demo UDP Syslog receiver on port 5514
docker compose --profile demo-siem up --build -d
```

### 3. Shift-Left CI/CD Security Gate (`archsim audit`)

```bash
# GitHub PR Markdown report (exits 2 if high/critical findings exist)
.venv/bin/archsim audit examples/aws_infra.tf --format markdown --fail-on high --no-llm

# SARIF v2.1.0 for GitHub Code Scanning
.venv/bin/archsim audit examples/aws_infra.tf --format sarif --fail-on none --out archsim-report.sarif --no-llm
```

Copy [labs/cicd/archsim-security-gate.yml](labs/cicd/archsim-security-gate.yml) into `.github/workflows/` to enable automated PR comments and SARIF uploads.

---

## Wazuh 4.9.2 Live Practice Lab

Practice real **Wazuh SIEM/SOC detection, triage, and Active Response** across dozens or hundreds of endpoints directly inside Wazuh Dashboard (`https://localhost:8443`).

```mermaid
flowchart LR
  subgraph ARCHSIM["ArchSim (v1.3.0)"]
    TP["LLM TelemetryPlan\n(URIs, SQL, Procs, Cloud, Payloads)"]
    ENG["Live Engine\n(High-EPS + Attack Injection + Noise)"]
    OA["OS Host Virtual Agents\n(#001..#N Servers & PCs)"]
    COL["archsim-log-collector\n(WAF, ALB, S3, Okta, IAM, PaaS)"]
    TP --> ENG --> OA
    ENG --> COL
  end

  subgraph WAZUH["Wazuh 4.9.2 Stack"]
    AUTH["wazuh-authd\n(1515/tcp TLS)"]
    REM["wazuh-remoted\n(1514/tcp AES-256-CBC)"]
    AN["wazuh-analysisd\n(archsim_rules.xml 100500-100518)"]
    DB["wazuh-db\n(Syscollector · SCA · FIM)"]
    IDX["Wazuh Indexer & Dashboard\n(https://localhost:8443)"]
    AUTH --> REM --> AN --> IDX
    REM --> DB --> IDX
  end

  OA -- "Enroll" --> AUTH
  OA -- "Logs + Syscollector + SCA + FIM" --> REM
  COL -- "/var/log/collector/<device>/..." --> REM
  REM -- "#!-execd Active Response" --> OA
```

### 1. Start the Wazuh 4.9.2 Stack

```bash
# Clones wazuh-docker v4.9.2, installs archsim_rules.xml & Active Response,
# and disables the ~55GB CVE RocksDB feed by default (DISABLE_VULN_DETECTION=1).
bash labs/wazuh/start-wazuh-lab.sh examples/enterprise_saas.yaml

# Optional: enable live Vulnerability Detection CVE matching (requires 60GB+ free disk):
# DISABLE_VULN_DETECTION=0 bash labs/wazuh/start-wazuh-lab.sh examples/enterprise_saas.yaml
```

*(Alternatively, run `docker compose -f labs/wazuh/docker-compose.wazuh.yml up -d` for a pre-mounted single-node lab.)*

### 2. Stream Live Virtual Agents

**CLI (`archsim live`):**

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

*(Reuse saved candidates with `--telemetry-plan-in ./saved_plan.json`, or disable deep modules with `--no-agent-modules`.)*

**Web Dashboard (`Live SIEM Lab`):**

1. Select **`Wazuh Virtual Agent Fleet (1515/1514 — Endpoints)`** and click **Test 1515/1514 Connection**.
2. Choose **Per-Agent Log Rate** (`Auto` / `15` / `60` / `180` / `360` / `600 /min`), **Auto-Stop Timer** (default `60 min`), and deep module/reset toggles.
3. Click **Start Live Stream**, then inject attacks via **On-Demand Attack Injection** or run a **Blind Purple-Team Drill**.

### What Appears in Wazuh Dashboard

| Wazuh Tab | What ArchSim Populates |
| :--- | :--- |
| **Endpoints → Summary** | `#001..#N` `Active` virtual OS hosts (`Ubuntu 22.04.4`, `Windows 11 Pro`, `macOS 14.5`) + 1 `archsim-log-collector` for agentless cloud/network devices (`siem` `#000` excluded) |
| **Inventory Data (`Syscollector`)** | `osinfo`, `hwinfo`, `netiface`, `netaddr`, open `ports` (from `edges.allowed_ports`), CVE-mapped `packages`, and running `processes` |
| **SCA (Compliance)** | OS-specific CIS checks & compliance scores reflecting asset misconfigurations (`imds_v1`, `mfa_enforced: false`, `ssh_password_auth`, `privileged`, `unencrypted`, CVEs) |
| **Integrity Monitoring (`FIM`)** | Real-time `8:syscheck:` `added`/`modified`/`deleted` alerts (built-in rule `550`, MD5/SHA1/SHA256 hashes) triggered by file-tampering/ransomware/webshell events |
| **Threat Hunting / Events** | Baseline episodes, gray-area noise, native OS/Sysmon/IDS logs (`Suricata EVE`, `Zeek JSON`), `vuln_scan.json` CVE baseline (`100518`), and MITRE-tagged attacks matched by [labs/wazuh/archsim_rules.xml](labs/wazuh/archsim_rules.xml) (`100500`–`100518`) |
| **Active Response** | Inbound `#!-execd` commands auto-block attacker IPs inside ArchSim in real time, plus optional webhook [labs/wazuh/archsim-active-response.sh](labs/wazuh/archsim-active-response.sh) |

> [!NOTE]
> Use **Live SIEM Lab → Wazuh Reset (#001) & Log Storage Cleanup** to inspect disk usage, safely purge `wazuh-alerts-*`/`monitoring-*`/`statistics-*`/`archives-*` indices (never `.kibana*`), or reset agent numbering to `#001`. For Windows/WSL2 networking and custom rule coexistence (`--parent-rule-id 100500`), see [docs/WAZUH_LAB_GUIDE.md](docs/WAZUH_LAB_GUIDE.md).

---

## End-to-End Demos

<details>
<summary><b>Demo A — Threat Modeling → Best-of-3 Scenario → Wazuh 4.9.2 Live Isolation</b></summary>

```bash
# 1. Start Dashboard & API
.venv/bin/archsim serve --host 127.0.0.1 --port 8000

# 2. Analyze DFD Trust Boundaries, STRIDE, Zero-Trust, Blast Radius & Optimal Cut Set
curl -s -X POST http://127.0.0.1:8000/api/v1/threat-model/analyze \
  -H 'Content-Type: application/json' \
  -d "{\"content\":$(jq -Rs . examples/enterprise_saas.yaml),\"format\":\"topology\",\"lang\":\"ko\"}"

# 3. Compile a verified scenario (Best-of-3 + 30/70 Rubric/LLM Judge + Auto-Refine)
curl -s -X POST http://127.0.0.1:8000/api/v1/scenarios/compile \
  -H 'Content-Type: application/json' \
  -d "{\"prompt\":\"Log4Shell (CVE-2021-44228) WAF bypass to EKS pod, IRSA token theft, and S3 exfiltration\",\"content\":$(jq -Rs . examples/enterprise_saas.yaml),\"format\":\"topology\",\"quality_mode\":\"deep\",\"lang\":\"ko\"}"

# 4. Stream Live Virtual Agents to Wazuh 4.9.2
curl -s -X POST http://127.0.0.1:8000/api/v1/live/start \
  -H 'Content-Type: application/json' \
  -d "{\"content\":$(jq -Rs . examples/enterprise_saas.yaml),\"format\":\"topology\",\"sink_type\":\"wazuh-agent\",\"host\":\"127.0.0.1\",\"port\":1514,\"auth_port\":1515,\"max_agents\":8}"

# 5. Inject a live attack & isolate the compromised host
curl -s -X POST http://127.0.0.1:8000/api/v1/live/inject \
  -H 'Content-Type: application/json' \
  -d '{"scenario_id":"external_web_to_db"}'

curl -s -X POST http://127.0.0.1:8000/api/v1/live/actions \
  -H 'Content-Type: application/json' \
  -d '{"action_type":"isolate_host","target":"MBP-ADM-001","reason":"Wazuh EDR alert triage"}'
```

</details>

<details>
<summary><b>Demo B — Shift-Left CI/CD Security Gate PR Comment (<code>archsim audit</code>)</b></summary>

```bash
.venv/bin/archsim audit examples/aws_infra.tf --format markdown --fail-on high --no-llm
# Exit code: 2 (blocks PR merge when High/Critical findings exist)
```

Sample output posted by [labs/cicd/archsim-security-gate.yml](labs/cicd/archsim-security-gate.yml):

```markdown
## 🛡️ ArchSim Shift-Left Security Gate — **FAILED** (`Risk Score: 85/100`)

| Severity | Rule | Target | Finding |
| :--- | :--- | :--- | :--- |
| **CRITICAL** | `ARCH-MISCFG-IMDSV1` | `aws_instance_app` | EC2 instance allows IMDSv1 (`http_tokens != required`) — enables SSRF credential theft (`T1552.005`). |
| **HIGH** | `ARCH-PATH-CROWN` | `aws_lb_public → aws_instance_app → aws_s3_bucket_data` | Reachable multi-hop attack path from public perimeter to Tier-0 Crown Jewel (ports: `443`). |
```

</details>

---

## CLI Reference

| Command | Purpose | Example |
| :--- | :--- | :--- |
| `archsim parse` | Parse & normalize YAML/JSON/Terraform/K8s/Compose/NL | `.venv/bin/archsim parse examples/aws_infra.tf --no-llm` |
| `archsim predict` | Predict 13 actor cohorts & scale distribution | `.venv/bin/archsim predict examples/enterprise_saas.yaml --scale medium --threat-ratio 0.05` |
| `archsim generate` | Stream & export dataset (`architecture.json`, `actors.json`, `summary.json`, `events.*`) | `.venv/bin/archsim generate examples/enterprise_saas.yaml --scale small --format ocsf --out ./out` |
| `archsim replay` | Replay logs into Syslog UDP/TCP, Splunk HEC, or OpenSearch | `.venv/bin/archsim replay examples/enterprise_saas.yaml --sink splunk-hec --target https://splunk.local:8088 --speed 10.0` |
| `archsim live` | Continuous real-time streaming to Wazuh Virtual Agents or SIEM sinks | `.venv/bin/archsim live examples/enterprise_saas.yaml --sink wazuh-agent --target 127.0.0.1:1514 --auth-port 1515` |
| `archsim audit` | Shift-Left CI/CD architecture & attack-path audit (`markdown`, `sarif`, `json`) | `.venv/bin/archsim audit examples/aws_infra.tf --format sarif --fail-on high --no-llm` |
| `archsim benchmark` | Benchmark telemetry against 12 emulated external rules or real **Sigma YAML** files (`--sigma-rules`) | `.venv/bin/archsim benchmark examples/enterprise_saas.yaml --scale small --format markdown` |
| `archsim verify-wazuh` | Query Wazuh Indexer `wazuh-alerts-*` (or offline fixtures) to score real detections & Before/After diff | `.venv/bin/archsim verify-wazuh --injections-file answer_key.json --alerts-file alerts.jsonl` |
| `archsim wazuh-logtest` | Test real Wazuh Manager rules/decoders via `PUT /logtest` API (`:55000`) | `.venv/bin/archsim wazuh-logtest --host 127.0.0.1 --source examples/enterprise_saas.yaml` |
| `archsim wazuh-deploy-rule` | Validate XML and deploy custom rules directly to Wazuh Manager API (`:55000`) | `.venv/bin/archsim wazuh-deploy-rule z_archsim_lab_rules.xml --host 127.0.0.1` |
| `archsim rules` | Generate **Wazuh Custom Rules XML** and **Sigma YAML** | `.venv/bin/archsim rules examples/enterprise_saas.yaml --format both --parent-rule-id 100500 --out ./rules_out --no-llm` |
| `archsim catalog` | List scale presets (`tiny`–`enterprise`) and built-in MITRE ATT&CK scenarios | `.venv/bin/archsim catalog` |
| `archsim serve` | Launch FastAPI server + SOC Studio Web Dashboard (`/`) + OpenAPI (`/docs`) | `.venv/bin/archsim serve --host 127.0.0.1 --port 8000` |

**Common flags:** `--input-format`, `--scale`, `--total-actors`, `--multiplier`, `--threat-ratio`, `--scenario`, `--custom-scenario`, `--scenario-prompt`, `--duration`, `--events-per-actor`, `--volume`, `--format` (`json|ndjson|ocsf|syslog|cef|cloudtrail|okta|crowdstrike|wazuh|windows_event|nginx|firewall|suricata|zeek|native`), `--strip-labels`, `--unsorted`, `--seed`, `--llm/--no-llm`, `--strict-llm`.

---

## REST API Reference (`archsim serve`)

Interactive OpenAPI / Swagger UI is served at `http://127.0.0.1:8000/docs`.

<details>
<summary><b>View Full Endpoint Table (25 Route Groups)</b></summary>

| Method & Path | Description |
| :--- | :--- |
| `GET /` | Interactive ArchSim SOC Studio Web Dashboard |
| `GET /health` | Health, release version (`1.3.0`), and LLM configuration status |
| `GET /api/v1/catalog` | Asset catalog (`29` types), actor categories, scale presets, `20` MITRE scenarios, `9` blueprints, & `8` threat groups |
| `GET /api/v1/examples` | Built-in example topologies (YAML, Terraform, K8s, Korean NL) |
| `POST /api/v1/parse` | Parse raw architecture input into normalized `ArchitectureSpec` |
| `POST /api/v1/topology/generate` | Generate & verify a topology YAML from natural language (rule or LLM harness) |
| `POST /api/v1/topology/attack-paths` | Discover BFS attack paths and choke points |
| `POST /api/v1/topology/review` | Deterministic `T-INV` + optional Purple-Team LLM architecture review |
| `POST /api/v1/topology/refine` | Surgically modify an existing topology YAML via NL instruction |
| `POST /api/v1/scenarios/compile` | Compile/validate custom scenario YAML or NL prompt (`balanced`/`deep` Best-of-N + coverage + Attack Flow v2) |
| `POST /api/v1/scenarios/refine` | Surgically modify a custom scenario YAML via NL instruction |
| `POST /api/v1/scenarios/compatibility` | Check scenario-to-topology compatibility & Auto-Adapt remapping |
| `POST /api/v1/cti/analyze` | Extract CVEs/TTPs/products from raw CTI text and map onto active topology |
| `POST /api/v1/threat-model/analyze` | DFD Trust Boundaries, STRIDE, Zero-Trust, Blast Radius & ADTree (`optimal_cut_set`) |
| `POST /api/v1/threat-model/what-if` | Simulate hardening selected ADTree cut-set nodes |
| `POST /api/v1/telemetry-plan/generate` | Generate inspectable/editable LLM log traffic candidates (`TelemetryPlan`) |
| `POST /api/v1/predict` | Predict actor cohorts, fleet sizing, and sampled `MockActor` profiles |
| `POST /api/v1/simulate` | Run Best-of-N simulation returning summary, cohorts, campaigns, scores, & events |
| `POST /api/v1/simulate/stream` | Bounded-memory streaming NDJSON/OCSF/Native/Syslog/CEF/JSON response |
| `POST /api/v1/export/preview` | Preview 1–5 real formatted log records before export or SIEM replay |
| `POST /api/v1/replay` | Stream simulated telemetry into Syslog UDP/TCP, Splunk HEC, or OpenSearch |
| `POST /api/v1/audit` | Shift-Left security & attack-path audit (`json`, `markdown`, `sarif`) |
| `POST /api/v1/benchmark/rules-compat` | External Wazuh built-in & SigmaHQ compatibility benchmark (`json` + `markdown`) |
| `POST /api/v1/rules/generate` | Generate topology- & scenario-tailored Wazuh XML & Sigma YAML |
| `GET/POST/DELETE /api/v1/live/*` | Live SIEM Lab lifecycle (`start`, `stop`, `status`, `telemetry-plan`, `inject`, `reinject`, `drill/*`, `actions/*`, `aar`, `answer-key`, `siem-plan`, `siem-provision`, `wazuh/*`) |
| `GET/POST /api/v1/llm/*` | Runtime LLM status, provider `/models` discovery, & local config (`0600`) |
| `GET/POST/PATCH/DELETE /api/v1/workspace/*` | Disk-backed saved topologies, scenarios, and AAR history (`~/.archsim/workspace/`) |

</details>

---

## LLM Configuration

All LLM-assisted features (NL parsing, `TelemetryPlan` candidates, scenario compilation, Judge evaluation, CTI analysis, and AI Refine) work with any OpenAI-compatible endpoint and fall back cleanly to deterministic offline rules when unconfigured:

```bash
export ARCHSIM_LLM_API_KEY="your-api-key"
export ARCHSIM_LLM_BASE_URL="https://generativelanguage.googleapis.com/v1beta/openai"
export ARCHSIM_LLM_MODEL="gemini-2.5-flash"

# Or standard provider environment variables
export OPENAI_API_KEY="sk-..."
export GEMINI_API_KEY="AIza..."

# Force deterministic offline mode
export ARCHSIM_LLM_DISABLED=1
```

### API Security (Optional)

When binding `archsim serve` on a shared network (e.g., Docker `0.0.0.0:8000`), enable bearer/`X-API-Key` authentication and per-IP rate limiting for `/api/v1/*` (`/health` and dashboard static assets remain accessible):

```bash
export ARCHSIM_API_TOKEN="your-strong-random-token"
export ARCHSIM_RATE_LIMIT_RPM="120"
```

---

## Repository Layout

```text
ARCHSIM/
├── src/archsim/
│   ├── api/                 # FastAPI bootstrap (app.py), security.py, routes/ & offline SOC Studio UI (static/)
│   ├── exporters/           # 15 format exporters (OCSF, CloudTrail, Wazuh, Suricata, Zeek, auditd...)
│   ├── llm/                 # OpenAI-compatible client, TelemetryPlan (content.py), & leak guardrails
│   ├── parsers/             # Topology, Terraform, K8s, Compose, NL, & 9 verified blueprints (blueprints.py)
│   ├── predictor/           # 13-category actor cohort predictor & endpoint/workstation factory
│   ├── security/            # audit.py, threat_model.py, cti_analyzer.py, verifier.py, scoring.py, rules_gen.py
│   ├── siem/                # Sinks, SIEM placement policy, Wazuh 4.9.2 fleet, admin cleanup & deep modules
│   ├── simulator/           # Batch & live engines, DSL compiler, 8 APT profiles (dsl_builders.py), 20 chains
│   ├── catalog.py           # 29 asset types & 20 built-in MITRE ATT&CK scenario metadata
│   ├── cli.py               # Typer CLI (parse, predict, generate, replay, live, audit, rules, catalog, serve)
│   └── models.py            # Canonical Pydantic domain models
├── examples/                # Sample YAML, Terraform, K8s, Korean NL & custom scenarios
├── labs/
│   ├── wazuh/               # Wazuh 4.9.2 compose, bootstrapper, rules XML (100500-100518), & AR script
│   └── cicd/                # GitHub Actions Shift-Left PR security gate workflow
├── docs/                    # USER_GUIDE_KO.md, ARCHITECTURE.md, RELEASE_NOTES.md & WAZUH_LAB_GUIDE.md
└── tests/                   # 285 unit, API, invariant, benchmark, & dashboard regression tests
```

---

## Verification & Documentation

- **CI Pipeline**: [.github/workflows/ci.yml](.github/workflows/ci.yml) runs `ruff check src tests`, `mypy src`, `node --check` across dashboard scripts, and `pytest --cov=archsim --cov-fail-under=80` on Python `3.10` / `3.11` / `3.12`.
- **Documentation**: [한국어 사용 가이드](docs/USER_GUIDE_KO.md) · [Codebase Architecture](docs/ARCHITECTURE.md) · [Release Notes (`v1.3.0`)](docs/RELEASE_NOTES.md) · [Wazuh 4.9.2 Lab Guide](docs/WAZUH_LAB_GUIDE.md) · [Wazuh Rules XML](labs/wazuh/archsim_rules.xml) · [CI/CD Security Gate Workflow](labs/cicd/archsim-security-gate.yml)
