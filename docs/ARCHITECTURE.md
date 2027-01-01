# ARCHSIM Codebase Architecture & Maintenance Guide

This guide maps every package in `src/archsim/` so you can find and modify any feature quickly.

## Pipeline Overview

```mermaid
flowchart LR
  IN["parsers/ (YAML, TF, K8s, Compose, NL)"] --> SEC["security/ (Audit, Threat Model, CTI, Verifier, Rules)"]
  IN --> PRED["predictor/ (13 Actor Cohorts & Endpoints)"]
  PRED --> SIM["simulator/ (Offline & Live Engine + 20 Chains + DSL)"]
  LLM["llm/ (Client, TelemetryPlan, Guardrails)"] --> IN
  LLM --> SIM
  SIM --> EXP["exporters/ (15 Native & Standard Formats)"]
  EXP --> SIEM["siem/ (Sinks, Wazuh 4.9.2 Virtual Agent Fleet)"]
  API["api/ (FastAPI + routes/ + SOC Studio UI)"] --> SIM
  CLI["cli.py (Typer CLI)"] --> SIM
```

## Package Layout (`src/archsim/`)

| Path | Responsibility | When to Edit Here |
| :--- | :--- | :--- |
| `models.py` | Core Pydantic domain schemas (`ArchitectureSpec`, `InfraComponent`, `SecurityEvent`, `ScaleConfig`) | Adding new asset types, log sources, or event fields |
| `catalog.py` | `ASSET_CATALOG` (29 asset types) & 20 built-in `ATTACK_SCENARIOS` metadata | Adding built-in attack scenarios or asset defaults |
| `cli.py` | Typer CLI (`parse`, `predict`, `generate`, `replay`, `live`, `audit`, `rules`, `catalog`, `serve`) | Adding CLI commands or options |
| `llm/` | `client.py` (OpenAI-compatible/Ollama client), `content.py` (`TelemetryPlan`), `guardrails.py` (`--strip-labels` scrubbing) | Tuning LLM prompts, providers, or label leak prevention |
| `parsers/` | `topology.py`, `terraform.py`, `kubernetes.py`, `docker_compose.py`, `natural_language.py`, `blueprints.py` (9 verified blueprints), `base.py` | Supporting new IaC resources, blueprints, or NL rules |
| `security/` | `audit.py` (Shift-Left IaC gate & SARIF), `threat_model.py` (DFD/STRIDE/ADTree/What-If/STIX), `cti_analyzer.py`, `verifier.py` (`T-INV`/`S-INV`), `scoring.py`, `rules_gen.py` (Wazuh XML / Sigma YAML) | Adding audit rules, threat model heuristics, or detection signatures |
| `predictor/` | `rules.py` (actor ratios & rules), `factory.py` (persona & workstation endpoint generation) | Adjusting actor distributions or endpoint OS/department profiles |
| `simulator/` | `__init__.py` (batch engine), `live_engine.py` & `live_models.py` (real-time streaming & Active Response), `dsl.py` & `dsl_builders.py` (custom YAML scenarios & 8 APT threat groups), `baseline.py`, `episodes.py`, `gray_area.py`, `adaptive.py`, `threats/` (20 built-in chains) | Modifying telemetry realism, attack chains, or live streaming |
| `exporters/` | `ocsf.py`, `native.py` (CloudTrail/Okta/CrowdStrike/DB/CICD/Email), `siem_native.py` (Wazuh/Nginx/PAN-OS/Windows), `ids_native.py` (Suricata/Zeek/auditd), `syslog_cef.py` | Adding or refining output log schemas |
| `siem/` | `sinks.py` (Syslog/Splunk/OpenSearch), `topology.py` (SIEM placement policy), `wazuh_agent.py` (1515/1514 protocol & fleet), `wazuh_admin.py` (API :55000 / Indexer :9200 cleanup), `wazuh_modules.py` (Syscollector/FIM/SCA/Vuln) | Updating SIEM connectors or Wazuh virtual agent fidelity |
| `api/` | `app.py` (bootstrap/middleware/router wiring), `security.py` (optional bearer auth & rate limit), `simulation_helpers.py`, `routes/` (`topology.py`, `simulate.py`, `live.py`, `llm.py`, `refine.py`, `replay.py`, `workspace.py`) | Adding REST endpoints or middleware |
| `api/static/` | `index.html`, `app.js`, `styles.css`, `css/`, `js/` (`i18n.js`, `utils.js`, `dashboard.js`, `events.js`, `mitre.js`, `topology.js`, `simulation.js`, `llm_modal.js`, `live_lab.js`, `audit_view.js`, `workspace.js`, `scenario_studio.js`) | Updating SOC Studio dashboard UI & localization |
