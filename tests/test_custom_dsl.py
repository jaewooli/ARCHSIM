from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.catalog import ATTACK_SCENARIOS
from archsim.cli import app as cli_app
from archsim.exporters.ocsf import to_ocsf_record
from archsim.exporters.syslog_cef import to_syslog_line
from archsim.llm.client import LLMError
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    LogSourceType,
    NetworkZone,
    ScaleConfig,
    ScalePreset,
)
from archsim.parsers import parse_architecture_path, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.simulator import simulate_telemetry
from archsim.simulator.dsl import (
    build_fallback_custom_scenario,
    generate_custom_scenario_from_prompt,
    load_custom_scenarios_path,
    load_custom_scenarios_yaml,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_FIXED_TIME = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


class _MockScenarioLLM:
    def __init__(self, payload: dict[str, Any] | None = None, fail: Exception | None = None) -> None:
        self.payload = payload or {}
        self.fail = fail
        self.calls = 0

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self.calls += 1
        if self.fail is not None:
            raise self.fail
        return self.payload


def _cloud_spec():
    return enrich_architecture(
        ArchitectureSpec(
            name="FinBank Cloud Ledger",
            description="Fintech banking platform",
            environments=["production"],
            components=[
                InfraComponent(id="cloud_iam", name="AWS IAM", type=AssetType.IAM, zone=NetworkZone.CLOUD_CONTROL_PLANE, exposure="restricted"),
                InfraComponent(id="vault_kms", name="KMS Secrets", type=AssetType.SECRETS_MANAGER, zone=NetworkZone.MANAGEMENT, exposure="restricted"),
                InfraComponent(id="settlement_s3", name="Settlement S3", type=AssetType.OBJECT_STORAGE, zone=NetworkZone.DATA, exposure="restricted"),
                InfraComponent(id="ledger_db", name="Ledger DB", type=AssetType.DATABASE, zone=NetworkZone.DATA, exposure="restricted"),
                InfraComponent(id="eks_core", name="EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
            ],
        )
    )


def test_load_example_yaml_custom_scenario_and_simulate_with_placeholders():
    initial_builtin_count = len(ATTACK_SCENARIOS)
    custom_map = load_custom_scenarios_path(EXAMPLES / "custom_scenario.yaml")
    assert "kms_key_disable_and_s3_exfil" in custom_map

    spec = _cloud_spec()
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=20,
            threat_ratio=0.2,
            attack_scenarios=["kms_key_disable_and_s3_exfil"],
            events_per_actor=3.0,
            start_time=_FIXED_TIME,
            seed=42,
        ),
        use_llm=False,
        custom_scenarios=custom_map,
    )
    assert len(ATTACK_SCENARIOS) == initial_builtin_count

    custom_events = [
        e for e in sim.events
        if e.labels.get("is_custom_scenario") and e.labels.get("scenario_id") == "kms_key_disable_and_s3_exfil"
    ]
    assert len(custom_events) >= 3
    comp_ids = {c.id for c in spec.components}
    for ev in custom_events:
        assert ev.dst_component in comp_ids
        raw_details = json.dumps(ev.details)
        for token in ("{domain}", "{user}", "{db_name}", "{bucket}", "{namespace}", "{service}"):
            assert token not in raw_details
        ocsf = to_ocsf_record(ev)
        assert ocsf["type_uid"] == ocsf["class_uid"] * 100 + ocsf["activity_id"]
        assert to_syslog_line(ev).startswith("<")

    s3_ev = next(e for e in custom_events if e.log_source == LogSourceType.STORAGE_ACCESS)
    assert s3_ev.details["bucket"] == "settlement-s3"


def test_single_scenario_yaml_and_adversarial_guardrail_rejections():
    single_yaml = """
id: db_privilege_dump
name: Custom DB Role Abuse
actor_category: insider_threat
steps:
  - log_source: db_audit
    mitre_tactic: Collection
    mitre_technique: T1530
    event_type: custom_db_extract
    action: select
    delay_seconds: 15
    details:
      database: "{db_name}"
      sql_statement: "SELECT * FROM sensitive_rows LIMIT 1000;"
"""
    loaded = load_custom_scenarios_yaml(single_yaml)
    assert list(loaded.keys()) == ["db_privilege_dump"]

    bad_cases = [
        "id: bad_mitre\nname: Bad\nactor_category: insider_threat\nsteps:\n  - log_source: db_audit\n    mitre_tactic: Collection\n    mitre_technique: INVALID_99\n    event_type: bad_ev\n    action: select\n",
        "id: bad_cat\nname: Bad\nactor_category: internal_employee\nsteps:\n  - log_source: db_audit\n    mitre_tactic: Collection\n    mitre_technique: T1530\n    event_type: bad_ev\n    action: select\n",
        "id: bad_os\nname: Bad\nactor_category: compromised_endpoint\nsteps:\n  - log_source: edr_process\n    mitre_tactic: Execution\n    mitre_technique: T1059.004\n    event_type: bad_proc\n    action: process_start\n    os_filter: linux\n    details:\n      command_line: 'C:\\Windows\\evil.exe --run'\n",
        "id: bad_os_any\nname: Bad\nactor_category: compromised_endpoint\nsteps:\n  - log_source: edr_process\n    mitre_tactic: Execution\n    mitre_technique: T1059.001\n    event_type: bad_proc\n    action: process_start\n    details:\n      command_line: 'powershell.exe -c whoami'\n",
        "id: bad_dns\nname: Bad\nactor_category: compromised_endpoint\nsteps:\n  - log_source: dns_query\n    mitre_tactic: Command and Control\n    mitre_technique: T1071.004\n    event_type: bad_dns\n    action: resolve\n    details:\n      query_name: 'not a valid dns!'\n",
        "id: empty_steps\nname: Bad\nactor_category: external_attacker\nsteps: []\n",
        "id: [unclosed",
    ]
    for bad in bad_cases:
        with pytest.raises(ValueError):
            load_custom_scenarios_yaml(bad)


def test_llm_custom_scenario_compilation_guardrails_and_strict_fallback():
    spec = _cloud_spec()
    mock_payload = {
        "id": "llm_k8s_s3_pivot",
        "name": "LLM Compiled K8s to S3 Pivot",
        "actor_category": "compromised_service",
        "steps": [
            {
                "log_source": "k8s_audit",
                "mitre_tactic": "Credential Access",
                "mitre_technique": "T1552.007",
                "event_type": "custom_secret_list",
                "action": "list:secrets",
                "details": {"namespace": "{namespace}", "verb": "list"},
            },
            {
                "log_source": "cloud_audit",
                "mitre_tactic": "Impact",
                "mitre_technique": "NOT_MITRE",
                "event_type": "bad_step",
                "action": "noop",
            },
            {
                "log_source": "storage_access",
                "mitre_tactic": "Collection",
                "mitre_technique": "T1530",
                "event_type": "s3_pivot_read",
                "action": "GetObject",
                "details": {"bucket": "{bucket}"},
            },
        ],
    }
    client = _MockScenarioLLM(payload=mock_payload)
    compiled = generate_custom_scenario_from_prompt(
        "Hijacked pod reads K8s secrets and dumps S3",
        spec,
        llm_client=client,
        use_llm=True,
    )
    assert client.calls == 1
    assert compiled.id == "llm_k8s_s3_pivot"
    assert len(compiled.steps) == 2

    with pytest.raises(LLMError):
        generate_custom_scenario_from_prompt("Test prompt", spec, use_llm=True, allow_fallback=False)
    failing = _MockScenarioLLM(fail=LLMError("upstream 503"))
    with pytest.raises(LLMError):
        generate_custom_scenario_from_prompt("Test prompt", spec, llm_client=failing, use_llm=True, allow_fallback=False)

    ko_fallback = build_fallback_custom_scenario("내부자가 KMS 키 비활성화 후 S3 버킷 유출", spec)
    assert len(ko_fallback.steps) >= 2
    assert all(st.log_source in set(spec.detected_log_sources) for st in ko_fallback.steps)


def test_custom_scenario_never_emits_phantom_components_on_mismatched_topology():
    custom_map = load_custom_scenarios_path(EXAMPLES / "custom_scenario.yaml")
    db_only = parse_architecture_text("components:\n  - id: solo_db\n    type: database\n", fmt="topology")

    sim = simulate_telemetry(
        db_only,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=10,
            threat_ratio=0.3,
            attack_scenarios=["kms_key_disable_and_s3_exfil"],
            events_per_actor=2.0,
            start_time=_FIXED_TIME,
            seed=7,
        ),
        use_llm=False,
        custom_scenarios=custom_map,
    )
    malicious = [e for e in sim.events if e.labels.get("is_malicious")]
    assert len(malicious) >= 1
    assert all(e.dst_component == "solo_db" for e in malicious)
    assert all(e.labels.get("is_blind_probe") for e in malicious)


def test_cli_and_fastapi_custom_scenario_endpoints(tmp_path: Path):
    runner = CliRunner()
    out_dir = tmp_path / "cli_out"
    res = runner.invoke(
        cli_app,
        [
            "generate",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--scale",
            "tiny",
            "--threat-ratio",
            "0.2",
            "--custom-scenario",
            str(EXAMPLES / "custom_scenario.yaml"),
            "--scenario",
            "kms_key_disable_and_s3_exfil",
            "--format",
            "ndjson",
            "--out",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    ndjson_lines = (out_dir / "events.ndjson").read_text(encoding="utf-8").splitlines()
    assert any("kms_key_disable_and_s3_exfil" in line for line in ndjson_lines)

    client = TestClient(app)
    yaml_text = (EXAMPLES / "custom_scenario.yaml").read_text(encoding="utf-8")

    r_comp = client.post(
        "/api/v1/scenarios/compile",
        json={"yaml_content": yaml_text, "use_llm": False},
    )
    assert r_comp.status_code == 200
    assert r_comp.json()["count"] == 1
    assert r_comp.json()["scenarios"][0]["id"] == "kms_key_disable_and_s3_exfil"

    r_bad = client.post(
        "/api/v1/scenarios/compile",
        json={"yaml_content": "id: x\nsteps: []\n"},
    )
    assert r_bad.status_code == 422

    r_strict = client.post(
        "/api/v1/scenarios/compile",
        json={"prompt": "KMS attack", "strict_llm": True},
    )
    assert r_strict.status_code == 502

    arch_yaml = "name: FinBank Ops\ncomponents:\n  - id: db\n    type: database\n  - id: s3\n    type: object_storage\n"
    r_sim = client.post(
        "/api/v1/simulate",
        json={
            "content": arch_yaml,
            "format": "topology",
            "custom_scenario_prompt": "Database and S3 exfiltration attack",
            "scale": {"total_actors": 15, "threat_ratio": 0.2, "events_per_actor": 2.0, "seed": 5},
            "use_llm": False,
        },
    )
    assert r_sim.status_code == 200
    assert r_sim.json()["summary"]["malicious_events"] >= 1


def test_single_os_custom_edr_scenario_provisions_matching_endpoints():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    win_yaml = """
id: win_only_custom
name: Windows Only Custom
actor_category: compromised_endpoint
steps:
  - log_source: edr_process
    mitre_tactic: Execution
    mitre_technique: T1059.001
    event_type: win_ps
    action: process_start
    os_filter: windows
    details:
      process_name: powershell.exe
      command_line: "powershell.exe -c whoami"
"""
    custom_map = load_custom_scenarios_yaml(win_yaml)
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.CUSTOM,
            total_actors=25,
            threat_ratio=0.2,
            attack_scenarios=["win_only_custom"],
            start_time=_FIXED_TIME,
            seed=42,
        ),
        use_llm=False,
        custom_scenarios=custom_map,
    )
    mal = [e for e in sim.events if e.labels.get("is_custom_scenario") and e.event_type == "win_ps"]
    assert len(mal) == 5
    assert all(e.details["os_type"] == "windows" for e in mal)
    assert not any(e.labels.get("is_blind_probe") for e in sim.events if e.labels.get("is_malicious"))


def test_compile_scenarios_rule_mode_phishing_ransomware_and_controls() -> None:
    client = TestClient(app)
    spec_yaml = (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8")

    # 1. Phishing -> EDR PowerShell -> Ransomware in Rule mode (no LLM)
    r_phish = client.post(
        "/api/v1/scenarios/compile",
        json={
            "prompt": "피싱 메일로 임직원 단말 감염 후 랜섬웨어 파일 암호화 공격",
            "content": spec_yaml,
            "format": "topology",
            "attacker_profile": "compromised_endpoint",
            "attack_goal": "ransomware",
            "detail_level": "deep",
            "stealth_level": "stealth",
            "num_candidates": 3,
            "use_llm": False,
        },
    )
    assert r_phish.status_code == 200, r_phish.text
    body = r_phish.json()
    sc = body["scenarios"][0]
    assert sc["actor_category"] == "compromised_endpoint"
    techniques = [st["mitre_technique"] for st in sc["steps"]]
    assert any(t.startswith("T1566") for t in techniques)
    assert "T1486" in techniques
    assert all(st["delay_seconds"] >= 90 for st in sc["steps"][1:])
    assert any(st.get("target_component") for st in sc["steps"])

    # 2. Concise + noisy CI/CD supply chain
    r_cicd = client.post(
        "/api/v1/scenarios/compile",
        json={
            "prompt": "CI/CD 파이프라인 변조를 통한 공급망 공격 및 K8s 침투",
            "content": spec_yaml,
            "format": "topology",
            "attacker_profile": "compromised_service",
            "attack_goal": "supply_chain",
            "detail_level": "concise",
            "stealth_level": "noisy",
            "num_candidates": 1,
            "use_llm": False,
        },
    )
    assert r_cicd.status_code == 200, r_cicd.text
    sc2 = r_cicd.json()["scenarios"][0]
    assert sc2["actor_category"] == "compromised_service"
    assert len(sc2["steps"]) <= 4
    assert any(st["log_source"] == "cicd_audit" for st in sc2["steps"])
    assert all(st["delay_seconds"] <= 15 for st in sc2["steps"][1:])


def test_phase2_fact_chaining_burst_threat_groups_and_atomic():
    """Verify APT threat groups, Fact-Chaining correlation, burst_count, attack_path_hops, and atomic mode."""
    from fastapi.testclient import TestClient

    from archsim.api import app as app_mod
    from archsim.models import ScaleConfig, ScalePreset
    from archsim.parsers import parse_architecture_path
    from archsim.simulator import simulate_telemetry
    from archsim.simulator.dsl import THREAT_GROUP_PROFILES, build_fallback_custom_scenario

    spec = parse_architecture_path("examples/enterprise_saas.yaml", use_llm=False)

    # 1. All 4 APT threat groups produce valid scenarios with Fact-Chaining artifacts
    for tg in ("scattered_spider", "teamtnt", "lockbit", "lazarus"):
        assert tg in THREAT_GROUP_PROFILES
        sc = build_fallback_custom_scenario("", spec, threat_group=tg, execution_mode="kill_chain")
        assert len(sc.steps) == 4
        assert any(s.produces_facts for s in sc.steps)
        assert any(s.requires_facts for s in sc.steps)

        atomic_sc = build_fallback_custom_scenario("", spec, threat_group=tg, execution_mode="atomic")
        assert len(atomic_sc.steps) == 1
        assert atomic_sc.steps[0].delay_seconds == 0

    # 2. Simulate scattered_spider: burst_count emits 6 failures + correlated session_id & access_key_id
    sp_sc = build_fallback_custom_scenario("", spec, threat_group="scattered_spider")
    sim = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.1),
        custom_scenarios={sp_sc.id: sp_sc},
    )
    custom_events = [e for e in sim.events if e.labels.get("is_custom_scenario")]
    assert len(custom_events) >= 9  # 6 burst + 3 subsequent steps
    mfa_burst = [e for e in custom_events if e.event_type == "mfa_push_fatigue"]
    assert len(mfa_burst) == 6
    assert {e.details.get("attempt_number") for e in mfa_burst} == {1, 2, 3, 4, 5, 6}
    sessions = {e.details.get("correlation_session") for e in custom_events}
    assert len(sessions) == 1 and None not in sessions
    keys = {e.details.get("access_key_id") for e in custom_events if e.details.get("access_key_id")}
    assert len(keys) == 1 and next(iter(keys)).startswith("ASIA")

    # 3. API compile with threat_group or attack_path_hops works even without prompt
    client = TestClient(app_mod)
    r_apt = client.post(
        "/api/v1/scenarios/compile",
        json={
            "architecture": spec.model_dump(mode="json"),
            "threat_group": "teamtnt",
            "execution_mode": "kill_chain",
            "num_candidates": 1,
            "use_llm": False,
        },
    )
    assert r_apt.status_code == 200, r_apt.text
    assert r_apt.json()["scenarios"][0]["id"] == "apt_teamtnt_kill_chain"

    r_path = client.post(
        "/api/v1/scenarios/compile",
        json={
            "architecture": spec.model_dump(mode="json"),
            "attack_path_hops": ["edge_waf", "public_alb", "prod_eks", "aws_iam"],
            "execution_mode": "kill_chain",
            "num_candidates": 1,
            "use_llm": False,
        },
    )
    assert r_path.status_code == 200, r_path.text
    path_sc = r_path.json()["scenarios"][0]
    assert len(path_sc["steps"]) == 4
    assert path_sc["steps"][-1]["event_type"] == "crown_jewel_access" or path_sc["steps"][-1]["target_component"] == "aws_iam"

    # 4. Multi-line prompt with injected LLM directives must never trigger CRLF validation error
    multiline_prompt = (
        "Emulate threat group scattered_spider\n"
        "[Threat Group Profile: scattered_spider] Emulate TTPs.\n"
        "[Output Language] Write scenario 'name' and 'description' in Korean."
    )
    sc_ml = build_fallback_custom_scenario(multiline_prompt, spec, threat_group="scattered_spider")
    assert "\n" not in sc_ml.description and "\r" not in sc_ml.description
    assert "[Threat Group Profile" not in sc_ml.description
    assert "[Output Language]" not in sc_ml.description

    sc_path_ml = build_fallback_custom_scenario(multiline_prompt, spec, attack_path_hops=["edge_waf", "public_alb", "prod_eks"])
    assert "\n" not in sc_path_ml.description and "\r" not in sc_path_ml.description
    assert "[Output Language]" not in sc_path_ml.description


def test_sanitize_llm_scenario_fixes_mismatched_title():
    """Verify title referencing absent Log4Shell/RDS gets rewritten to actual step hops."""
    from archsim.models import LogSourceType
    from archsim.parsers import parse_architecture_path
    from archsim.simulator.dsl import _sanitize_llm_scenario_payload, build_fallback_custom_scenario

    spec = parse_architecture_path("examples/enterprise_saas.yaml", use_llm=False)
    fb = build_fallback_custom_scenario("Lazarus CI/CD", spec, threat_group="lazarus")
    raw = {
        "id": "lazarus_log4shell_rds",
        "name": "Lazarus Log4Shell→K8s IMDS→RDS 데이터 탈취",
        "actor_category": "compromised_service",
        "steps": [
            {
                "target_component": "corp_email",
                "log_source": "email_security",
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1566",
                "event_type": "spearphish",
                "action": "deliver",
                "outcome": "alert",
                "severity": "high",
                "delay_seconds": 0,
            },
            {
                "target_component": "gh_actions",
                "log_source": "cicd_audit",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1195.002",
                "event_type": "workflow_tamper",
                "action": "modify_pipeline",
                "outcome": "alert",
                "severity": "critical",
                "delay_seconds": 30,
            },
            {
                "target_component": "prod_eks",
                "log_source": "k8s_audit",
                "mitre_tactic": "Execution",
                "mitre_technique": "T1610",
                "event_type": "deploy_pod",
                "action": "create:deployment",
                "outcome": "alert",
                "severity": "critical",
                "delay_seconds": 30,
            },
        ],
    }
    cleaned = _sanitize_llm_scenario_payload(
        raw,
        fb,
        allowed_log_sources=set(LogSourceType),
        valid_component_ids={c.id for c in spec.components},
        component_log_sources={c.id: list(c.log_sources) for c in spec.components},
    )
    assert "Log4Shell" not in cleaned.name
    assert "RDS" not in cleaned.name
    assert "corp_email" in cleaned.name and "gh_actions" in cleaned.name and "prod_eks" in cleaned.name


def test_llm_judge_70_30_five_axis_auto_refine_and_movement_campaigns():
    """Verify 70/30 5-axis LLM Judge, closed-loop auto-refine when <75, and movement metadata in campaigns."""
    from archsim.api.simulation_helpers import build_simulation_campaigns
    from archsim.models import ScaleConfig, ScalePreset
    from archsim.parsers import parse_architecture_path
    from archsim.simulator import simulate_telemetry
    from archsim.simulator.dsl import build_fallback_custom_scenario, generate_scenarios_best_of_n

    spec = parse_architecture_path("examples/enterprise_saas.yaml", use_llm=False)

    # 1. Verify movement_type and movement_vector propagate from DSL -> SecurityEvent -> Campaigns
    sc = build_fallback_custom_scenario("", spec, threat_group="scattered_spider")
    assert all(s.movement_type and s.movement_vector and s.source_component for s in sc.steps)
    sim = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.1),
        custom_scenarios={sc.id: sc},
    )
    camps = build_simulation_campaigns(spec, sim.events)
    sp_camp = next(c for c in camps if c["scenario_id"] == sc.id)
    assert sp_camp["steps"][0]["movement_type"] == "initial_access"
    assert all(st["movement_vector"] for st in sp_camp["steps"])

    # 2. Verify 70% LLM Judge / 30% Rubric + closed-loop auto-refine when initial judge score < 75
    weak_sc = {
        "id": "weak_chain",
        "name": "Weak Entry",
        "actor_category": "external_attacker",
        "steps": [
            {"source_component": "external", "target_component": "edge_waf", "movement_type": "initial_access", "movement_vector": "HTTPS/443", "log_source": "http_access", "mitre_tactic": "Initial Access", "mitre_technique": "T1190", "event_type": "waf_probe", "action": "probe", "outcome": "alert", "severity": "high", "delay_seconds": 0, "details": {"src_ip": "{client_ip}"}},
        ],
    }
    strong_sc = {
        "id": "strong_chain",
        "name": "Strong Multi-Hop Exfil",
        "actor_category": "external_attacker",
        "steps": [
            {"source_component": "external", "target_component": "edge_waf", "movement_type": "initial_access", "movement_vector": "HTTPS/443 bypass", "log_source": "waf", "mitre_tactic": "Initial Access", "mitre_technique": "T1190", "event_type": "waf_bypass", "action": "exploit", "outcome": "alert", "severity": "high", "delay_seconds": 0, "burst_count": 5, "produces_facts": ["entry"], "details": {"src_ip": "{client_ip}", "session_id": "{session_id}", "uri_path": "/api"}},
            {"source_component": "edge_waf", "target_component": "public_alb", "movement_type": "horizontal_lateral", "movement_vector": "HTTPS/443 route", "log_source": "http_access", "mitre_tactic": "Lateral Movement", "mitre_technique": "T1021", "event_type": "alb_fwd", "action": "forward", "outcome": "alert", "severity": "high", "delay_seconds": 20, "requires_facts": ["entry"], "produces_facts": ["pod"], "details": {"src_ip": "{client_ip}", "session_id": "{session_id}", "uri_path": "/api/auth"}},
            {"source_component": "public_alb", "target_component": "prod_eks", "movement_type": "vertical_escalation", "movement_vector": "IRSA token theft", "log_source": "k8s_audit", "mitre_tactic": "Credential Access", "mitre_technique": "T1552.005", "event_type": "irsa_read", "action": "get:secret", "outcome": "alert", "severity": "critical", "delay_seconds": 25, "requires_facts": ["pod"], "produces_facts": ["creds"], "details": {"session_id": "{session_id}", "role_arn": "{assumed_role_arn}", "namespace": "prod"}},
            {"source_component": "prod_eks", "target_component": "prod_s3", "movement_type": "objective_impact", "movement_vector": "Temp key S3 GetObject", "log_source": "storage_access", "mitre_tactic": "Exfiltration", "mitre_technique": "T1530", "event_type": "s3_exfil", "action": "GetObject", "outcome": "alert", "severity": "critical", "delay_seconds": 30, "requires_facts": ["creds"], "details": {"session_id": "{session_id}", "access_key_id": "{temp_access_key}", "bucket": "exports"}},
        ],
    }

    class _JudgeAndRefineLLM:
        def __init__(self):
            self.calls = 0

        def complete_json(self, system_prompt: str, user_prompt: str):
            self.calls += 1
            if self.calls == 1:
                return weak_sc
            if self.calls == 2:
                # 5-axis Judge rates weak_chain low -> triggers auto-refine
                return {
                    "judgments": [
                        {
                            "candidate_id": "weak_chain",
                            "hop_progression_1_to_5": 2,
                            "movement_clarity_1_to_5": 2,
                            "causality_and_facts_1_to_5": 2,
                            "soc_triage_value_1_to_5": 2,
                            "topology_fit_1_to_5": 3,
                            "rationale": "Stops at ALB without reaching internal workloads or crown jewels.",
                            "critiques": ["Missing vertical escalation", "No Crown Jewel impact"],
                            "improvement_hint": "Pivot from public_alb to prod_eks to prod_s3 using IRSA credentials.",
                        }
                    ]
                }
            if self.calls == 3:
                return strong_sc
            return {
                "judgments": [
                    {
                        "candidate_id": "strong_chain",
                        "hop_progression_1_to_5": 5,
                        "movement_clarity_1_to_5": 5,
                        "causality_and_facts_1_to_5": 5,
                        "soc_triage_value_1_to_5": 5,
                        "topology_fit_1_to_5": 5,
                        "rationale": "Full vertical and horizontal chain with IRSA fact-chaining.",
                        "critiques": [],
                        "improvement_hint": "",
                    }
                ]
            }

    mock_llm = _JudgeAndRefineLLM()
    best_sc, best_rep, ranked = generate_scenarios_best_of_n(
        "External attacker steals S3 data via EKS",
        spec,
        num_candidates=1,
        llm_client=mock_llm,
        use_llm=True,
        allow_fallback=False,
    )
    assert mock_llm.calls == 4  # generate -> judge (low) -> auto-refine -> re-judge (high)
    assert best_sc.id == "strong_chain"
    assert best_rep.passed is True
    assert ranked[0]["score"]["llm_judge_score"] == 100.0
    assert ranked[0]["score"]["total"] == round(ranked[0]["score"]["rubric_score"] * 0.3 + 100.0 * 0.7, 1)


def test_bundle_ab_teamtnt_supply_chain_runtime_and_negation() -> None:
    import random
    from datetime import datetime, timezone

    from archsim.exporters.siem_native import to_windows_event_record
    from archsim.llm.guardrails import sanitize_event_details
    from archsim.models import (
        ActorCategory,
        ActorNature,
        AssetType,
        BehaviorProfile,
        LogSourceType,
        MockActor,
        NetworkZone,
        SecurityEvent,
        Severity,
    )
    from archsim.parsers.base import enrich_architecture
    from archsim.parsers.natural_language import (
        TOPOLOGY_BLUEPRINTS,
        _parse_natural_language_rules,
        parse_topology_dict,
    )
    from archsim.security.threat_model import analyze_topology_threat_model
    from archsim.security.verifier import extract_excluded_asset_types, verify_custom_scenario, verify_topology
    from archsim.simulator.dsl import (
        CustomAttackScenario,
        CustomScenarioStep,
        _sanitize_llm_scenario_payload,
        build_fallback_custom_scenario,
        build_threat_group_scenario,
    )
    from archsim.simulator.threats import generate_threat_chain

    def _bp_spec(key: str):
        bp = TOPOLOGY_BLUEPRINTS[key]
        d = {
            "name": key,
            "components": [
                {"id": c[0], "name": c[1], "type": c[2].value, "zone": c[3].value, "vendor": c[4], "exposure": c[5], "criticality": c[6]}
                for c in bp["components"]
            ],
            "edges": [
                {"source": e[0], "target": e[1], "protocol": e[2], "edge_type": e[3], "allowed_ports": e[4]}
                for e in bp["edges"]
            ],
        }
        return enrich_architecture(parse_topology_dict(d))

    # 1. teamtnt passes S-INV-6 on aws_eks_saas
    eks_spec = _bp_spec("aws_eks_saas")
    tnt_sc = build_threat_group_scenario("teamtnt", eks_spec)
    tnt_rep = verify_custom_scenario(tnt_sc, eks_spec)
    assert tnt_rep.passed is True, tnt_rep.errors

    # 2. CI/CD supply-chain fallback emits >= 3 steps
    fb = build_fallback_custom_scenario(
        "내부 개발자가 GitHub Actions 파이프라인에 악성 코드를 심어 ECR 이미지를 변조하고 EKS에 배포",
        eks_spec,
    )
    assert len(fb.steps) >= 3

    # 3. Sanitizer word-boundary check: "records" must not trigger "rds" mismatch
    san = _sanitize_llm_scenario_payload(
        {
            "id": "records_probe",
            "name": "Exfiltrating sensitive records via WAF",
            "actor_category": "external_attacker",
            "steps": [
                {
                    "target_component": "edge_waf",
                    "log_source": "waf",
                    "mitre_tactic": "Initial Access",
                    "mitre_technique": "T1190",
                    "event_type": "waf_probe",
                    "action": "GET",
                    "outcome": "alert",
                    "severity": "high",
                    "delay_seconds": 0,
                    "details": {"uri_path": "/api/records"},
                }
            ],
        },
        fb,
        allowed_log_sources=set(eks_spec.detected_log_sources),
        valid_component_ids={c.id for c in eks_spec.components},
        component_log_sources={c.id: list(c.log_sources) for c in eks_spec.components},
    )
    assert san.name == "Exfiltrating sensitive records via WAF"

    # 4. Runtime fact enforcement + unique hashed session_id + non-anonymous {user}
    fact_sc = CustomAttackScenario(
        id="fact_gate",
        name="Fact Gate",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                target_component="edge_waf",
                log_source=LogSourceType.WAF,
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                event_type="blocked_probe",
                action="GET",
                outcome="blocked",
                severity=Severity.HIGH,
                delay_seconds=0,
                produces_facts=["waf_bypassed"],
                details={"session_id": "{session_id}", "user": "{user}"},
            ),
            CustomScenarioStep(
                target_component="prod_eks",
                log_source=LogSourceType.K8S_AUDIT,
                mitre_tactic="Execution",
                mitre_technique="T1609",
                event_type="should_skip",
                action="exec",
                outcome="alert",
                severity=Severity.CRITICAL,
                delay_seconds=10,
                requires_facts=["waf_bypassed"],
            ),
        ],
    )
    actor1 = MockActor(
        actor_id="live_t1",
        category=ActorCategory.EXTERNAL_ATTACKER,
        nature=ActorNature.THREAT,
        display_name="A1",
        username="anonymous",
        role="threat",
        source_ip="203.0.113.10",
        geo_country="US",
        behavior=BehaviorProfile(),
        is_threat=True,
        assigned_scenario="fact_gate",
    )
    actor2 = actor1.model_copy(update={"actor_id": "live_t2"})
    evs1 = generate_threat_chain(random.Random(1), eks_spec, actor1, datetime.now(timezone.utc), custom_scenarios={"fact_gate": fact_sc})
    evs2 = generate_threat_chain(random.Random(2), eks_spec, actor2, datetime.now(timezone.utc), custom_scenarios={"fact_gate": fact_sc})
    assert len(evs1) == 1 and evs1[0].event_type == "blocked_probe"
    assert evs1[0].details["session_id"] != evs2[0].details["session_id"]
    assert evs1[0].details["user"] != "anonymous"

    # 5. Guardrails strips 7 new leak keys & siem_native reads parent_pid
    cleaned = sanitize_event_details(
        {
            "movement_type": "lateral",
            "movement_vector": "ssh",
            "src_component": "a",
            "path_hop": 2,
            "correlation_session": "s1",
            "evasion_technique": "b64",
            "exploited_vulnerability": "imds_v1",
            "uri_path": "/ok",
        },
        strip_labels=True,
    )
    assert cleaned == {"uri_path": "/ok"}
    edr_ev = SecurityEvent(
        event_id="evt-test-1",
        timestamp=datetime.now(timezone.utc),
        log_source=LogSourceType.EDR_PROCESS,
        vendor="crowdstrike",
        dst_component="corporate_workstations",
        actor_id="a1",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        actor_nature=ActorNature.THREAT,
        username="u1",
        src_ip="10.0.0.5",
        event_type="proc",
        action="exec",
        outcome="success",
        severity=Severity.LOW,
        details={"parent_pid": 4321, "process_name": "cmd.exe"},
    )
    win_rec = to_windows_event_record(edr_ev)
    assert win_rec["win"]["eventdata"]["ParentProcessId"] == "4321"

    # 6. P1-5: Korean multi-negation, onprem_ad_dmz & ai_rag_platform unmed=0, minimal 2-tier DMZ placement
    excluded = extract_excluded_asset_types("WAF와 VPN 없이 AWS EKS와 PostgreSQL RDS, S3로만 구성된 클라우드")
    assert AssetType.WAF in excluded and AssetType.VPN in excluded
    assert analyze_topology_threat_model(_bp_spec("onprem_ad_dmz"))["unmediated_crossings_count"] == 0
    assert analyze_topology_threat_model(_bp_spec("ai_rag_platform"))["unmediated_crossings_count"] == 0
    mini2 = _parse_natural_language_rules("간단한 Node.js 웹서버 하나와 MySQL DB")
    web_c = next(c for c in mini2.components if c.type == AssetType.WEB_APP)
    assert web_c.zone == NetworkZone.DMZ
    assert not any(w.code == "T-INV-7" for w in verify_topology(mini2).warnings)


def test_all_blueprints_threat_groups_and_best_of_n_yaml_roundtrip() -> None:
    from archsim.parsers.natural_language import (
        TOPOLOGY_BLUEPRINTS,
        _parse_natural_language_rules,
        apply_topology_generation_options,
    )
    from archsim.security.verifier import verify_custom_scenario
    from archsim.simulator.dsl import (
        THREAT_GROUP_PROFILES,
        build_fallback_custom_scenario,
        build_threat_group_scenario,
        generate_scenarios_best_of_n,
        load_custom_scenarios_yaml,
    )

    base = _parse_natural_language_rules("aws eks")
    assert len(THREAT_GROUP_PROFILES) >= 8
    for bp_key in TOPOLOGY_BLUEPRINTS:
        spec = apply_topology_generation_options(base, blueprint=bp_key, security_posture="vulnerable_lab")
        for tg in THREAT_GROUP_PROFILES:
            for mode in ("kill_chain", "atomic"):
                sc = build_threat_group_scenario(tg, spec, execution_mode=mode)
                rep = verify_custom_scenario(sc, spec)
                assert rep.passed is True, (bp_key, tg, mode, rep.errors)

    # Fallback enriches ssh_password_auth / mfa_disabled and adjusts noisy vs stealth bursts
    vuln_spec = apply_topology_generation_options(base, blueprint="onprem_ad_dmz", security_posture="vulnerable_lab")
    for c in vuln_spec.components:
        if c.id == "mgmt_bastion":
            c.vulnerabilities = ["ssh_password_auth"]
    sc_noisy = build_fallback_custom_scenario("web attack to db", vuln_spec, stealth_level="noisy")
    sc_stealth = build_fallback_custom_scenario("web attack to db", vuln_spec, stealth_level="stealth")
    assert sc_noisy.steps[0].burst_count >= 4
    assert all(s.burst_count == 1 for s in sc_stealth.steps)
    assert all(s.delay_seconds >= 90 for s in sc_stealth.steps[1:])

    # Long prompt + Best-of-N fallback angle suffixes stay <=48 id / <=120 name and round-trip cleanly
    long_prompt = "External attack to crown jewel database and object storage via WAF and Kubernetes cluster"
    eks_spec = apply_topology_generation_options(base, blueprint="healthcare_emr_hybrid", security_posture="hardened")
    _, _, ranked = generate_scenarios_best_of_n(long_prompt, eks_spec, num_candidates=3, use_llm=False)
    assert len(ranked) >= 2
    for cand in ranked:
        loaded = load_custom_scenarios_yaml(cand["yaml"])
        for sc in loaded.values():
            assert len(sc.id) <= 48
            assert len(sc.name) <= 120



