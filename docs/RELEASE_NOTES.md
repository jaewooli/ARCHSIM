# archsim v1.2.1 Release Notes

**Release Date:** `2026-12-16`  
**Package Version:** `1.2.1`

## Highlights (`v1.2.1`)

- **Standard Library Adoption & Codebase Slimming (-2,100+ LOC in `src/`)**:
  - Replaced the hand-rolled Terraform HCL2 lexer/block-splitter with `python-hcl2`, unifying `.tf` and `.tf.json` parsing into a single pipeline.
  - Replaced the custom HTTP retry client in `llm.py` with the official `openai` Python SDK.
  - Replaced hardcoded persona/MAC/User-Agent generators in `predictor/factory.py` with deterministic `Faker` seeding.
  - Replaced manual graph adjacency/2-hop loops in `verifier.py` with `networkx`.
  - Removed the obsolete Sigma benchmark engine (`evaluator.py`, `/api/v1/benchmark`, `archsim benchmark`, `examples/sigma_rules.yaml`) to keep the codebase focused strictly on security telemetry simulation.
- **Structural Modularization**:
  - Split `api/app.py` into focused `api/llm_routes.py` and `api/simulation_helpers.py` modules.
  - Split `api/static/app.js` by extracting localization/MITRE glossary (`js/i18n.js`) and Help Tour steps (`js/tour.js`).
- **Accurate LLM Fallback Warnings**:
  - Filtered topology enrichment notes out of `llm_warnings` and surfaced clear reconnect prompts when in-memory LLM config resets after a server restart.

---

# archsim v1.2.0 Release Notes

**Release Date:** `2026-12-16`  
**Package Version:** `1.2.0`

## Highlights (`v1.2.0`)

1. **Dedicated Simulation Replay Studio (`Simulation` View)**
   - Added a dedicated `Simulation` tab with campaign-grouped chronological kill-chain storyboards, an interactive replay player (`Play / Pause / Prev / Next / 1x·2x·4x`), live attack-path hop strip, and forensic step inspector with one-click jumps to Asset Graph and Raw Logs.
   - `/api/v1/simulate` now returns structured `campaigns` storyboards (respecting `strip_labels`) alongside `fleet` sizing metadata.

2. **Asset Fleet Scaling & Device-Role Visualization**
   - Added scale-aware provisioned fleet sizing (`tiny` → `startup` → `small` → `medium` → `enterprise`) across `/api/v1/predict`, `/api/v1/simulate`, Dashboard KPIs, Asset Graph stacked cards (`×N` badges), and Asset Inspector.
   - Resolved Perimeter vs DMZ label mismatch by distinguishing 5 device roles (`NET`, `SRV`, `END`, `DATA`, `SEC`) with appliance styling and aligned 4-tier lane titles.

3. **Universal Multi-Provider LLM Engine Switcher & Guided AI Workflow**
   - Expanded the runtime LLM modal to support 11+ major cloud providers (Google Gemini, OpenAI, DeepSeek, Kimi/Moonshot, Anthropic Claude, Qwen/DashScope, xAI Grok, Groq, OpenRouter, Together AI, Mistral AI), any Custom OpenAI-compatible endpoint, and Local Ollama — with transparent fallback error reporting.
   - Added a post-generation Next-Steps guide bar (`Create AI Scenario` / `Auto-Select Built-in` / `Run Simulation Now`), updated `? Help` tour, and fixed modal backdrop drag-close behavior.

---

# archsim v1.1.1 Release Notes

**Release Date:** `2026-12-15`  
**Package Version:** `1.1.1`

## Highlights (`v1.1.1`)

- **Editable Local LLM Settings in Dashboard**: Users can now directly edit the local model name (with `<datalist>` auto-complete from detected Ollama models), customize the local OpenAI-compatible endpoint URL (Ollama / LM Studio / vLLM), and refresh detected models in-place without restarting the server.

---

# archsim v1.1.0 Release Notes

**Release Date:** `2026-12-15`  
**Package Version:** `1.1.0`

## Highlights (`v1.1.0`)

1. **Formal LLM Verification Harness & Self-Repair Loop (`src/archsim/verifier.py`)**
   - Added 6 topology invariants (`T-INV-1..6`: graph integrity, forbidden cross-tier edges, vendor compatibility, non-destructive public data advisories, connectivity, and Korean/English negation fidelity) + universal security-tier edge auto-healing in `enrich_architecture`.
   - Added 5 state-machine attack-chain invariants (`S-INV-1..5`: closed-world asset/log-source binding, WAF-first perimeter entry, `foothold_set`/`cred_set` blocked-outcome causality, tactic/time ordering, and OS consistency) covering both custom LLM scenarios and all 10 built-in scenarios.
   - Added 1-shot LLM critique-and-repair + deterministic fallback in `generate_topology_with_harness` (`POST /api/v1/topology/generate`) and `generate_scenario_with_harness` (`POST /api/v1/scenarios/compile`), plus live `verification` reports on `/api/v1/simulate`.

2. **Interactive Web Dashboard & Runtime AI Mode Switcher**
   - **Multi-language UI** (`한국어` / `EN` / `日本語`) with browser auto-detection and `localStorage` persistence.
   - **Live Simulation Animations & Chronological Attack-Chain Playback**: 4-stage pipeline HUD, KPI count-up, staggered feed cascade, left-to-right security-tier Asset Graph lanes (`External / Outbound -> DMZ -> Internal`), and step-by-step `#1 -> #2 -> #3` attack replay (`Prev / Pause / Next`).
   - **Game-Style Interactive Spotlight Help Tour (`? Help`)**, enriched 37-technique MITRE ATT&CK glossary with log jump, and inline `?` option tooltips.
   - **Runtime LLM Switcher (`GET /api/v1/llm/status`, `POST /api/v1/llm/config`)**: switch seamlessly between offline Rule Mode, auto-detected local Ollama models, and Gemini/OpenAI APIs directly in the dashboard without restarting the server.
   - **Production-Aligned Defaults**: realistic `2%` production Threat Actor Ratio default (`0% / 2% / 5% / 15%` presets) and streamlined 5-view navigation focused on telemetry simulation.

---

# archsim v1.0.0 Release Notes

**Release Date:** `2026-12-10`  
**Package Version:** `1.0.0`

## Highlights

`archsim v1.0.0` completes Phases 1–5 across all planned engineering milestones:

1. **Multi-Source Infrastructure & IaC Parsing (Phases 1–3)**
   - Normalized AST/graph parsing for **YAML/JSON Topologies**, **Terraform** (HCL blocks, heredocs, `.tf.json`, `variable`/`locals`/`merge()`, local & registry modules, `terraform show -json` Plan/State JSON), **Kubernetes** (2-pass `Service`/`Ingress` routing, namespace isolation, RBAC & Pod security audits), **Docker Compose**, and **Korean/English Natural Language** (`--llm/--no-llm`, `--strict-llm`).
   - Deterministic zone IP/CIDR, FQDN, edge enrichment, and private workload subnet fidelity.

2. **Realistic 13-Cohort Actor Engine & Telemetry Simulation (Phases 2–3)**
   - Models external users/bots, corporate EDR endpoints (Windows/macOS/Linux with strict OS/command isolation), developers, privileged admins, service accounts, CI/CD runners, security agents, B2B partners, and 4 threat cohorts.
   - 10 built-in MITRE ATT&CK chains + **Custom Attack Scenario DSL** (YAML & NL/LLM compiler with strict guardrails and zero-exception blind-probing resilience).
   - 1-call LLM `DomainContext` + `TelemetryPlan` + `EpisodeGenerator` with offline fallback and zero dead fields.

3. **Streaming Pipeline, 9 Export Formats & SIEM Integration (Phase 4)**
   - Bounded-memory 64-way external merge sort (`stream_telemetry`) and `O(1)` unsorted streaming across **9 export formats**: `json`, `ndjson`, `ocsf` (v1.1), `syslog` (RFC 5424), `cef` (ArcSight), `cloudtrail` (v1.09), `okta`, `crowdstrike` (Falcon FDR), and `native` auto-routing.
   - SIEM delivery (`SyslogSink` UDP/TCP IPv4/IPv6, `SplunkHECSink` with `SecretStr` masking & JSON code checks, `OpenSearchSink` `_bulk`), timed replay (`archsim replay`), and **Interactive Web Dashboard** (`GET /` + `/static/*`).

4. **Safe Sigma Benchmark Evaluator, Scale QA & CI/CD (Phases 4–5)**
   - Zero-`eval()` Sigma YAML compiler & ground-truth evaluator (`archsim benchmark`, `POST /api/v1/benchmark`) measuring Precision, Recall, F1, FPR, MTTD/Median TTD, Kill-Chain Step Coverage, and MITRE ATT&CK coverage with strict anti-cheating label isolation.
   - **5,000-Actor Enterprise Scale Verification**: collision-free hostnames, endpoint/internal IPs, MACs, and EDR agent IDs; 35,000+ sorted events written with ~9.1 MiB peak traced Python memory.
   - **Production Tooling**: GitHub Actions CI (`ruff` 0 errors, `mypy` 0 errors across 32 source files, JS syntax check, 84.06% branch+line coverage with 80% CI gate), multi-stage non-root `Dockerfile`, and `docker-compose.yml` demo stack.

## Container Deployment Notes

```bash
docker compose up --build -d
# Dashboard: http://127.0.0.1:8000/
# Healthcheck: GET http://127.0.0.1:8000/health -> {"status": "ok", "version": "1.0.0", ...}
```

> Note: `ARCHSIM_LLM_DISABLED=1` defaults to offline rule-based parsing inside the container unless LLM environment variables are explicitly configured.
