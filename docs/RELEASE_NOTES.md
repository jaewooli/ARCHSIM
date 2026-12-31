# archsim v1.3.0 Release Notes

**Release Date:** `2026-12-31`  
**Package Version:** `1.3.0`

## Highlights (`v1.3.0`)

- **Topology Blueprints & Natural Language Parser Hardening (`natural_language.py`, `verifier.py`, `refine_routes.py`)**:
  - Added 3 production-ready blueprints (`healthcare_emr_hybrid`, `ecommerce_high_traffic`, `ai_rag_platform`) and mediated `onprem_ad_dmz` with `internal_api_gw` so all 7 blueprints pass `verify_topology()` with zero unmediated Trust Boundary crossings (`unmediated_crossings_count == 0`).
  - Fixed Korean multi-negation extraction (`"WAF와 VPN 없이"` / `"WAF, VPN 없이"`), auto-placed sole `WEB_APP` workloads in `dmz` (`public`) for minimal 2-tier prompts, added AI/RAG & OT/SCADA keywords, and unified posture metadata keys (`mfa_enforced`, `imds_v2_required`) across generator, DSL context, and `S-INV-POSTURE`.
  - Hardened LLM repair/refine harnesses with prior topology JSON injection, `exclusion_prompt` isolation, strict improvement gating, `allowed_ports` type guards, `strict_llm=True` HTTP 502 enforcement, and `tags`/`ip_address`/`fqdn` preservation.
- **Scenario Generation, Runtime Fidelity & Interactive Kill-Chain Storyboard (`dsl.py`, `scoring.py`, `cti_analyzer.py`, `threats/__init__.py`)**:
  - Added interactive Kill-Chain Storyboard & Editor (`#sc-killchain-editor`) with selectable Best-of-N candidate tabs, step reorder/delete (`normalize_steps=true`), live YAML editing/re-verification, and always-on deterministic verification/scoring on YAML-only compiles.
  - Fixed `build_threat_group_scenario()` priority ordering so `scattered_spider`, `teamtnt`, `lockbit`, and `lazarus` pass `verify_custom_scenario()` across all 7 blueprints; expanded CI/CD+ECR+EKS supply-chain fallback to 3+ steps; bounded generated scenario IDs (`<= 48`) and names (`<= 120`) for clean YAML round-tripping.
  - Enforced runtime `requires_facts`/`produces_facts` gating (supporting `burst_count >= 3` spray/fatigue failure facts), hashed unique `session_id`/`stolen_token`, unified internal `src_ip`, expanded `guardrails._STRIP_DETAIL_KEYS` (7 leak keys), added `parent_pid` fallback in `siem_native`, and honored per-step `os_filter` in live engine actors.
  - Hardened `cti_analyzer` and `_sanitize_llm_scenario_payload` with word-boundary matching, sanitized prose replacements, `llm_warnings`, and aligned `scoring.py` Judge context limits (`[:30]`/`[:50]`) with pairwise refine re-judging.
- **Wazuh Rules, Honest Coverage & Threat Modeling Upgrades (`rules_gen.py`, `threat_model.py`, `graph_path.py`)**:
  - Upgraded `rules_gen.py` to strip `{placeholder}` tokens, support `low` severity regexes, emit `<if_matched_sid>`/`<frequency>`/`<timeframe>` companion correlation rules for `burst_count >= 3`, and report `has_siem`, nonexistent `target_component`, and accurate decoders (`windows_eventchannel`/`syscheck`).
  - Excluded `SIEM` from Zero-Trust `has_pdp` credit, detected unmediated downward `DATA -> INTERNET` egress, deducted posture gap penalties, added reverse blast edges (AD/IdP/EDR → workstations, Git → CI/CD), expanded D3FEND mappings (`+16` technique families), added `TAxxxx` tactic IDs and `identity` SDO to STIX 2.1 Attack Flow v2 bundles, and enabled unlogged-node/shared-choke traversal in `find_attack_paths()`.
- **Dashboard Wiring & State Synchronization (`app.js`, `workspace.js`, `index.html`, `i18n.js`)**:
  - Wired missing listeners (`#btn-simulate`, `.llm-mode-tab[data-llm-mode]`, `#llm-api-provider`, `#btn-api-models-fetch`, LLM modal backdrop close), fixed `state.catalog.attack_scenarios` lookup, kept `#view-scope` active after generation (`stayOnCurrentView`), and synchronized saved/restored topology & scenario state across graph, threat model, storyboard, and Judge panels.

---

# archsim v1.2.0 Release Notes

**Release Date:** `2026-12-29`  
**Package Version:** `1.2.0`

## Highlights (`v1.2.0`)

- **Native OS Telemetry Formats & Virtual Network IDS (`src/archsim/exporters/ids_native.py`)**:
  - Emits Windows `f:EventChannel:` XML-in-JSON (`Security` `4624`/`4625`/`4634`/`4688`/`4720`/`4728`/`4662`/`4768`, `Sysmon` `1`/`3`/`11`/`22`), Linux `auditd` (`/var/log/audit/audit.log`), `sudo`, and `pam_unix(sshd:auth|session)` (`/var/log/auth.log`), plus OS-accurate routing so macOS endpoints never emit Linux `auditd` frames.
  - Emits Virtual Network IDS telemetry in **Suricata EVE JSON** (`/var/log/suricata/eve.json`) and **Zeek JSON** (`/var/log/zeek/current.json`) across Wazuh Virtual Agent Fleet, `SyslogSink`, CLI (`--format suricata|zeek`), API (`/api/v1/simulate`, `/api/v1/simulate/stream`, `/api/v1/export/preview`), and Dashboard UI.
  - Tuned Wazuh 4.9.2 baseline noise (`92652` NTLM PtH, `92653` RDP, `60109` IAM read, benign FIM `550`, Zeek `66002` flood, Windows background `4624`/`4634`).
- **Defense Mission Lab Packs, Multilingual AAR & Persistent History (`src/archsim/missions.py`, `workspace_routes.py`)**:
  - 5 built-in defense missions (`aws_imds_ssrf_breach`, `hospital_ransomware_outbreak`, `fintech_insider_exfil`, `cicd_supply_chain_takeover`, `full_spectrum_apt_defense`) with full `en`/`ko`/`ja` briefings and **fully localized AAR reports** (headings, feedback, timeline, Markdown export).
  - Fixed early containment scoring (`early_blocked_steps`, hostname/agent isolation matching, `delivered_targets` Crown Jewel checks) so fast defenders reliably achieve Grade `S`/`A` with `0` false positives.
  - Added disk-backed **AAR History & Personal Best** tracking (`GET/POST/DELETE /api/v1/workspace/aar-history`) and Live Mission Stage Tracker UI with auto-synced Topology Graph.
- **Live Topology Graph Real-Time Hit & Isolation Overlay (`js/topology.js`, `css/topology.css`, `live_engine.py`)**:
  - Real-time pulsing red hit badges (`LIVE ×N`) and emerald/teal containment shields (`ISOLATED`) updated in-place over the topology graph without resetting pan/zoom, plus one-click **Isolate Host (Live)** / **Revoke Isolation** directly from the Asset Inspector.
- **Complete Wazuh 4.9.2 Custom Rules Pack (`100500`–`100517`) & Security/UI Audit Hardening**:
  - Added PCRE2-verified rules `100515` (DNS Tunneling/TXT Exfiltration), `100516` (Container Escape / `hostPath` / `nsenter`), and `100517` (CI/CD Pipeline Poisoning / Supply Chain) in [labs/wazuh/archsim_rules.xml](../labs/wazuh/archsim_rules.xml).
  - Hardened parser error handling (all 10 content endpoints return `422` on malformed HCL/YAML), SSRF/IPv6-mapped cloud metadata guards, Terraform local module root boundary checks, `selectors.DefaultSelector` fleet draining, DOM XSS & dark-mode fixes, and `mypy 2.5.0` full strict compatibility.

---

# archsim v1.1.0 Release Notes

**Release Date:** `2026-12-29`  
**Package Version:** `1.1.0`

## Highlights (`v1.1.0`)

- **Wazuh 4.9.2 Agent Deep Module Emulation (`src/archsim/wazuh_modules.py`)**:
  - **`Syscollector` DBSync (`d:syscollector:`)**: Emits all 7 inventory tables (`osinfo`, `hwinfo`, `network_iface`, `network_address`, `ports` from topology `edges.allowed_ports`, `packages` with CVE-to-vulnerable-package mapping, and `processes`) directly into Wazuh DB.
  - **`FIM / Syscheck` (`8:syscheck:`)**: Emits `scan_start`/`scan_end` markers on connect and real-time `added`/`modified`/`deleted` events (with MD5/SHA1/SHA256 hashes, `old_attributes`, and `changed_attributes`) for file-tampering/ransomware/webshell events while excluding passive `file_read`/`fim_syscheck_scan` scans.
  - **`SCA` (`p:sca:`)**: Emits OS-tailored CIS benchmark checks & compliance scores (`cis_ubuntu22-04`, `cis_win11_enterprise`, `cis_apple_macOS_14`) reflecting asset misconfigurations (`imds_v1`, `mfa_enforced: false`, `ssh_password_auth`, `privileged`, `unencrypted`, `edr_enabled`, vulnerabilities).
  - Fixed collector-path detection blind spots in [labs/wazuh/archsim_rules.xml](../labs/wazuh/archsim_rules.xml) (`100500`) and `src/archsim/rules_gen.py` to match `/var/log/collector/` paths, and added a `severity` guard on rule `100511` to eliminate benign PowerShell false positives.
- **Realistic Wazuh Fleet Operations & Disk Protection**:
  - Separated OS host agents (servers + per-device PCs up to `500`, auto-inferred `corporate_workstations` with department `/24` VLANs and interactive Inspector filtering) from managed PaaS/network/cloud agentless sources routed through `archsim-log-collector` (`/var/log/collector/<device>/...`), excluding `siem` Server `#000`.
  - Added pure-HTTP clean `#001` agent reset (`reset_wazuh_manager_agents`), Wazuh Indexer storage stats & safe log purge (`get_wazuh_storage_stats`, `purge_wazuh_logs`), Live Lab auto-stop safety timer (`max_duration_minutes`, default `60` min), and `DISABLE_VULN_DETECTION=1` CVE-feed disk guard in [labs/wazuh/start-wazuh-lab.sh](../labs/wazuh/start-wazuh-lab.sh).
- **Per-Agent High-EPS Engine & Coalesced TCP Batching**:
  - Replaced legacy fixed per-tick caps with a realistic **`events_per_agent_per_min` × active agents** rate model (default `15`/`60`/`240 /min/agent` by volume profile, configurable up to `1,200 /min/agent` and `5,000 events/tick`), plus round-robin Windows Security/Sysmon & macOS/Linux endpoint OS background noise.
  - Optimized `wazuh_agent.py` with `zlib level=1`, per-agent coalesced TCP `send_messages_batch`, and single-`select()` socket draining (verified live on real Wazuh 4.9.2 at `184+ EPS`, `discarded_count=0`, `89/89` agents active).
- **LLM-First `TelemetryPlan` Candidates Viewer/Editor & Live Flow**:
  - Made `use_llm=True` the default across Batch & Live (graceful offline fallback when unconfigured), and expanded LLM-generated `TelemetryPlan` candidates to include domain-tailored `benign_win_processes`, `benign_unix_processes`, and `cloud_operations`.
  - Added `POST /api/v1/telemetry-plan/generate`, `GET /api/v1/live/telemetry-plan`, CLI `--telemetry-plan-in`/`--telemetry-plan-out`, and a Dashboard **LLM Log Traffic Candidates** panel to generate, inspect, edit, download, and reuse candidates.
  - Upgraded Live SIEM Lab to run stateful multi-step work episodes (`_episode_queue`) and periodic false-positive-inducing gray-area benign anomalies.
- **Native OS Event Formats, Virtual IDS (`Suricata EVE` / `Zeek JSON`) & Defense Mission Packs with AAR (`#13–#14`)**:
  - Added `src/archsim/exporters/ids_native.py` supporting Windows `EventChannel` (`f:EventChannel:`), Linux `auditd`/`sudo`/`pam_unix`, `Suricata EVE JSON`, and `Zeek JSON` across CLI, API (`/api/v1/simulate`, `/api/v1/simulate/stream`, `/api/v1/export/preview`), `SyslogSink`, and Dashboard UI (with real Wazuh 4.9.2 signal-to-noise tuning eliminating `92652`/`92653`/`60109`/benign FIM `550` false positives).
  - Added `src/archsim/missions.py` with 5 curated Defense Mission Lab Packs (`en`/`ko`/`ja`) and automated AAR scoring (`S`–`F`, MTTR, early interception %, Crown Jewel protection, FP action penalties, Markdown export) via `archsim missions`, `--mission`, `--aar-out`, `GET /api/v1/live/aar`, and Live SIEM Lab UI.

---

# archsim v1.0.3 Release Notes

**Release Date:** `2026-12-28`  
**Package Version:** `1.0.3`

## Highlights (`v1.0.3`)

- **V2 Realism, Adaptive Threats & AI Refine (`V2 #3–#9`)**:
  - Added diurnal traffic curves & gray-area SOC noise, consistent `session_id`/`tls_ja3` fingerprints & causal World State transitions, graph-traversal dynamic attack paths with SG/NetworkPolicy port checks, misconfig/CVE & Tier-0 Crown Jewel impact modeling, multi-custom YAML scenario execution, adaptive attacker evasion, and cross-actor Stage-2 pivots.
  - Added `src/archsim/api/refine_routes.py` (`POST /api/v1/topology/refine`, `/api/v1/scenarios/refine`, `/api/v1/scenarios/compatibility`, `/api/v1/export/preview`) with clause-scoped rule parsing and exposure/reachability-aware Auto-Adapt.
  - Added continuous **Live SIEM Lab** (`archsim live`, `src/archsim/simulator/live_engine.py`, `src/archsim/api/live_routes.py`) with live attack injection, Ground-Truth export, and Active Response containment (`block_ip`, `isolate_host`, `lock_user`).
- **Wazuh 4.x Native Virtual Agent Fleet (`1515/1514`) & Custom Rules Pack**:
  - Added `src/archsim/wazuh_agent.py` implementing byte-exact Wazuh `v4.9.2` TLS enrollment (`1515/tcp`), AES-256-CBC remoted framing (`1514/tcp|udp`), key persistence (`~/.archsim/wazuh_agents/`, `0600`), auto-reconnect with `#!-agent startup` + keepalive, `POST /api/v1/live/wazuh/test` probe, and native inbound `#!-execd` Active Response auto-blocking.
  - Added [labs/wazuh/archsim_rules.xml](../labs/wazuh/archsim_rules.xml) (`100500`–`100514`), [labs/wazuh/archsim-active-response.sh](../labs/wazuh/archsim-active-response.sh), and [docs/WAZUH_LAB_GUIDE.md](WAZUH_LAB_GUIDE.md).
- **Shift-Left CI/CD Security Gate (`archsim audit`)**:
  - Added `src/archsim/audit.py`, `archsim audit` CLI (`--format markdown|sarif|json`, `--fail-on`, exit code `0`/`2`), `POST /api/v1/audit`, and ready-to-use GitHub Actions workflow [labs/cicd/archsim-security-gate.yml](../labs/cicd/archsim-security-gate.yml).

---

# archsim v1.0.2 Release Notes

**Release Date:** `2026-12-26`  
**Package Version:** `1.0.2`

## Highlights (`v1.0.2`)

- **Real-World Wazuh & SIEM Native Exporters (`wazuh`, `windows_event`, `nginx`, `firewall`, `wazuh_raw`)**:
  - Added Wazuh Manager `alerts.json`/`archives.json` native JSON (`wazuh`), Windows EventChannel Security (`4624`/`4625`/`4688`/`4720`/`4728`) & Sysmon (`1`/`3`/`11`/`22`) JSON (`windows_event`), Nginx/Apache Combined access logs (`nginx`), and Palo Alto PAN-OS CSV `TRAFFIC`/`THREAT` firewall logs (`firewall`), all respecting `--strip-labels` zero-leak sanitization.
  - Expanded `SyslogSink`, `/api/v1/replay`, CLI `replay`, and the Dashboard SIEM Replay modal with `wazuh_raw` (Wazuh built-in decoder native lines for `sshd`, `web-accesslog`, `paloalto`, Windows Event, Linux auditd) plus `nginx` and `firewall` wire formats.
- **Wazuh-Scale Host Background Telemetry & Volume Profiles**:
  - Added `VolumeProfile` (`compact` / `realistic` / `high_noise`) and per-instance OS/cron/FIM/`wazuh-agentd`/Firewall scan drop/ALB healthcheck/K8s watch/DB keepalive/AD TGT/DNS background telemetry scaled proportionally to simulation duration.
- **LLM-First Business Context Profiling & Semantic Defense-in-Depth**:
  - Thinned hardcoded domain presets in favor of LLM-generated business workflows, actor weight multipliers, per-component cache/DLP/file telemetry, and semantic security control interception (WAF, Email Gateway, IdP MFA, EDR, DLP, K8s Admission, IAM, Firewall, DB/S3 controls) with explicit `defense_control`/`defense_rule`/`defense_reason`.
  - Added structured brief inputs for LLM Topology (`cloud_env`, `detail_level`, `solutions`, `business_context`) and LLM Scenario (`attacker_profile`, `attack_goal`, `detail_level`, `stealth_level`) generation.

---

# archsim v1.0.1 Release Notes

**Release Date:** `2026-12-17`  
**Package Version:** `1.0.1`

## Highlights (`v1.0.1`)

- **Persistent Workspace, LLM Config & Full Session Recovery**:
  - User topologies (with bound `scale_config`), AI custom scenarios (tagged & grouped by `topology_name`), and LLM runtime config (`~/.archsim/llm_config.json`, `chmod 600`) persist across refreshes and server restarts.
  - Refreshing the browser restores the active view, full parameter draft, and cached last simulation result without unnecessary re-runs.
- **Separated Topology vs. Scenario UX & Global Quick Switcher**:
  - Moved `Topology Scale` into the left Topology card and dedicated the right card to `Scenario Run Parameters`.
  - Added a clickable topology indicator and global quick scenario switcher (`#quick-scenario-select`) in the top command bar, plus unified UI terminology to **Scenario (`시나리오`)** with full `ko`/`en`/`ja` localization (zero extra LLM calls).
  - Added naming/rename (`PATCH`) for saved topologies and scenarios, 5-item structured prompt template, and Cloud vs. On-Premises 3-Tier architecture pattern selector.
- **Architecture & Scenario Quality (T-INV-7, 50/50 Hybrid LLM Judge & Live Model Discovery)**:
  - Fixed `WEB_APP` default (`private_app` + `internal`) and added `T-INV-7` zone/exposure & web ingress checks, plus `POST /api/v1/topology/review` (`🔍 AI Review`).
  - Upgraded scenario scoring to **50% Normalized Rubric + 50% Purple-Team LLM-as-a-Judge** (runs on 1+ surviving candidates, outputs localized rationale directly inside the AI Scenario panel).
  - Added `strict_llm` enforcement when LLM mode is active and `POST /api/v1/llm/models` for live provider `/models` discovery.
  - Added provisioned instance-pool & rarity inspection (`singleton` / `ha_pair` / `scaled_fleet`) in the Asset Inspector, fixed baseline `iam_audit` target routing, and fixed `POST /api/v1/predict` 422 when a custom scenario is active.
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
