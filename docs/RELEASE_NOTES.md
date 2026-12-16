# archsim v1.0.1 Release Notes

**Release Date:** `2026-12-17`  
**Package Version:** `1.0.1`

## Highlights (`v1.0.1`)

- **Persistent Workspace Store (`POST/GET/DELETE /api/v1/workspace`) & Auto-Draft Recovery**:
  - User-created topologies and AI-generated custom attack scenarios are now automatically saved to disk (`~/.archsim/workspace/`) and auto-restored on browser refresh (`localStorage` draft + Saved Library dropdowns).
- **Human-Friendly Multilingual Asset Labels & Role Descriptions**:
  - Added a 29-type `ASSET_TYPE_INFO` glossary (`ko`/`en`/`ja`) across Asset Graph node cards, hover tooltips, Asset Inspector summary cards, attack playback HUD, and Simulation Replay Studio hop chains.
- **Fast Initial Load & Deduplicated Best-of-N LLM Calls**:
  - Initial dashboard load now renders immediately (`fastInit: true`, <250 ms) even when an external LLM is configured, and `api_simulate` generates the LLM `TelemetryPlan` once per simulation instead of repeating per candidate.
- **CI Quality Fixes**:
  - Added `networkx` mypy override in `pyproject.toml` so `mypy src` passes cleanly across all 40 modules, and expanded CI JS syntax checking to cover all `api/static/js/*.js` modules.

---

# archsim v1.0.0 Release Notes

**Release Date:** `2026-12-17`  
**Package Version:** `1.0.0`

## Overview

`archsim` is an infrastructure-aware security actor prediction and telemetry simulation engine. Given any infrastructure specification (YAML topology, Terraform HCL, Kubernetes manifests, Docker Compose, or natural language), it predicts realistic baseline and threat actor cohorts, executes causally verified MITRE ATT&CK kill-chains, and streams SIEM-ready security logs across multiple formats and live sinks.

## Key Capabilities (`v1.0.0`)

1. **Multi-Format Infrastructure Parsing & Formal Verification Harness**
   - Supports YAML/JSON topology, Terraform HCL2 (`python-hcl2`), Kubernetes manifests, Docker Compose, and Korean/English natural language (with optional LLM parsing + deterministic offline fallback).
   - 6 topology invariants (`T-INV-1..6`) and 5 attack-chain state-machine invariants (`S-INV-1..5`) powered by `networkx`, with automatic 1-shot LLM critique-and-repair (`src/archsim/verifier.py`).

2. **Scale-Aware Fleet Provisioning & Instance-Pool IP/FQDN Dispersion**
   - Organization scale presets (`tiny` → `startup` → `small` → `medium` → `enterprise`, up to 5,000+ actors) provision realistic multi-instance pools (`web-app-01..N`, deterministic conflict-free `IPv4Address` pools).
   - Simulated baseline and threat logs distribute `dst_ip`, `dst_instance`, `dst_fqdn`, and `fleet_size` across provisioned instances.

3. **Multi-Hypothesis Best-of-N Simulation & 3-Stage Scoring Pipeline**
   - Competes up to 5 distinct attack hypotheses (`balanced_multi`, `perimeter_cloud`, `endpoint_identity`, `stealth_exfil`, `high_impact`) per simulation run.
   - Evaluates candidates through a transparent 3-stage pipeline: **Stage 1 Hard Gate** (`T-INV`/`S-INV` compliance) → **Stage 2 Normalized 0–1 Quantitative Rubric** (`path_realism`, `kill_chain_progression`, `telemetry_visibility`, `signal_realism`) → **Stage 3 Optional Listwise LLM-as-a-Judge** (`src/archsim/scoring.py`).

4. **Domain-Tailored Attack Payloads (`AttackPayloadPool`) & Multi-Format Exporters**
   - Generates industry-tailored (`saas`, `fintech`, `healthcare`, `ecommerce`) and LLM-enriched SQLi URIs, SSRF probes, phishing lures, exfiltration SQL queries, and C2 domains (`src/archsim/llm_content.py`).
   - Exports to JSON, NDJSON, OCSF v1.1, RFC 5424 Syslog, ArcSight CEF, AWS CloudTrail, Okta System Log, and CrowdStrike Falcon formats, with optional ground-truth label stripping (`strip_labels`).

5. **Interactive Web Operations Console & Live SIEM Replay Sink**
   - **Dashboard, Simulation Replay Studio, Asset Graph (4-tier security lanes & device-role icons), Events & Traffic, MITRE ATT&CK Matrix, and Topology & Scope** views with `한국어` / `EN` / `日本語` localization and Light/Dark themes.
   - **Runtime Multi-Provider LLM Switcher** (`Rule Mode`, auto-detected `Local Ollama`, and 11+ cloud OpenAI-compatible providers) with zero server restart.
   - **Direct SIEM Real-Time / Burst Replay (`POST /api/v1/replay` + Dashboard `SIEM Replay` modal)** streaming directly to **Syslog (UDP/TCP)**, **Splunk HEC**, and **OpenSearch** with live delivery metrics.

6. **Packaging & Deployment**
   - Modular Python package (`src/archsim/`) and static JS/CSS bundle, multi-stage non-root `Dockerfile`, `docker-compose.yml` (with optional `demo-siem` Syslog receiver profile), and GitHub Actions CI.
