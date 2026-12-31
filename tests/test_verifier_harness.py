from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.catalog import ATTACK_SCENARIOS
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    NetworkZone,
    ScaleConfig,
    SecurityEvent,
    Severity,
)
from archsim.parsers import parse_architecture_text
from archsim.parsers.natural_language import generate_topology_with_harness
from archsim.security.verifier import (
    repair_topology_deterministic,
    verify_attack_events,
    verify_custom_scenario,
    verify_topology,
)
from archsim.simulator import simulate_telemetry
from archsim.simulator.dsl import (
    CustomAttackScenario,
    CustomScenarioStep,
    generate_scenario_with_harness,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


class _MockLLMClient:

    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.calls: int = 0

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self.calls += 1
        if self._responses:
            return self._responses.pop(0)
        return {}


def _base_enterprise_spec() -> ArchitectureSpec:
    return parse_architecture_text(
        (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8"),
        fmt="topology",
        use_llm=False,
    )


def test_topology_invariants_and_deterministic_repair():
    spec = ArchitectureSpec(
        name="TestBrokenArch",
        components=[
            InfraComponent(id="edge_waf", name="WAF", type=AssetType.WAF, zone=NetworkZone.DMZ, exposure="public"),
            InfraComponent(id="public_alb", name="ALB", type=AssetType.LOAD_BALANCER, zone=NetworkZone.DMZ, exposure="public"),
            InfraComponent(id="prod_eks", name="EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
            InfraComponent(id="prod_db", name="PublicDB", type=AssetType.DATABASE, zone=NetworkZone.DATA, vendor="aws_waf", exposure="public"),
        ],
        edges=[InfraEdge(source="edge_waf", target="prod_db", protocol="tcp/5432")],
    )
    prompt = "AWS EKS와 DB 구성이고 WAF 없이 만들어줘"
    rep = verify_topology(spec, user_prompt=prompt)
    codes = {e.code for e in rep.errors}
    warn_codes = {w.code for w in rep.warnings}
    assert rep.passed is False
    assert {"T-INV-2", "T-INV-6"}.issubset(codes)
    assert {"T-INV-3", "T-INV-4"}.issubset(warn_codes)

    repaired, repairs = repair_topology_deterministic(spec, user_prompt=prompt)
    assert repairs
    assert all(c.type != AssetType.WAF for c in repaired.components)
    assert all(e.source != "edge_waf" for e in repaired.edges)
    prod_db = next(c for c in repaired.components if c.id == "prod_db")
    assert prod_db.exposure == "public"
    assert prod_db.vendor == "postgresql"

    final_rep = verify_topology(repaired, user_prompt=prompt)
    assert final_rep.passed is True
    assert any(w.code == "T-INV-4" for w in final_rep.warnings)

    vague_spec, vague_rep = generate_topology_with_harness(
        "중소 쇼핑몰 만들어줘 WAF 없이",
        use_llm=False,
    )
    assert vague_rep.passed is True
    assert len(vague_spec.components) >= 5
    assert all(c.type != AssetType.WAF for c in vague_spec.components)


def test_attack_chain_state_machine_invariants():
    spec = _base_enterprise_spec()
    t0 = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)

    sc_teleport = CustomAttackScenario(
        id="bad_teleport",
        name="Direct DB Teleport",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                target_component="prod_rds",
                log_source=LogSourceType.DB_AUDIT,
                mitre_tactic="Collection",
                mitre_technique="T1530",
                event_type="direct_db_dump",
                action="select",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=0,
            )
        ],
    )
    rep_tp = verify_custom_scenario(sc_teleport, spec)
    assert rep_tp.passed is False
    assert {"S-INV-2", "S-INV-3"}.issubset({e.code for e in rep_tp.errors})

    sc_blocked_prop = CustomAttackScenario(
        id="bad_blocked_prop",
        name="Blocked WAF Then Restricted EKS",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                target_component="edge_waf",
                log_source=LogSourceType.WAF,
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                event_type="waf_block",
                action="block",
                outcome="blocked",
                severity=Severity.HIGH,
                delay_seconds=0,
            ),
            CustomScenarioStep(
                target_component="prod_eks",
                log_source=LogSourceType.K8S_AUDIT,
                mitre_tactic="Execution",
                mitre_technique="T1609",
                event_type="k8s_exec",
                action="create:pods/exec",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=30,
            ),
        ],
    )
    rep_bp = verify_custom_scenario(sc_blocked_prop, spec)
    assert rep_bp.passed is False
    assert any(e.code == "S-INV-3" for e in rep_bp.errors)

    sc_valid_pivot = CustomAttackScenario(
        id="valid_cred_pivot",
        name="WAF Blocked Then SSO Cred Pivot to S3",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                target_component="edge_waf",
                log_source=LogSourceType.WAF,
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                event_type="waf_block",
                action="block",
                outcome="blocked",
                severity=Severity.MEDIUM,
                delay_seconds=0,
            ),
            CustomScenarioStep(
                target_component="corp_okta",
                log_source=LogSourceType.IDP_AUTH,
                mitre_tactic="Initial Access",
                mitre_technique="T1078",
                event_type="sso_login",
                action="user_login",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=30,
            ),
            CustomScenarioStep(
                target_component="aws_iam",
                log_source=LogSourceType.IAM_AUDIT,
                mitre_tactic="Privilege Escalation",
                mitre_technique="T1098",
                event_type="iam_role_attach",
                action="iam:AttachUserPolicy",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=30,
            ),
            CustomScenarioStep(
                target_component="prod_s3",
                log_source=LogSourceType.STORAGE_ACCESS,
                mitre_tactic="Collection",
                mitre_technique="T1530",
                event_type="s3_bulk_get",
                action="GetObject",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=30,
            ),
        ],
    )
    rep_ok = verify_custom_scenario(sc_valid_pivot, spec)
    assert rep_ok.passed is True, rep_ok.errors

    exfil_first_ev = SecurityEvent(
        event_id="ev-exfil-01",
        timestamp=t0 + timedelta(seconds=10),
        log_source=LogSourceType.HTTP_ACCESS,
        vendor="aws_alb",
        event_type="data_exfil",
        action="post",
        outcome="alert",
        severity=Severity.CRITICAL,
        actor_id="ext_01",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="ext_attacker",
        src_ip="198.51.100.10",
        dst_component="public_alb",
        correlation_id="corr-exfil-first",
        labels={"is_malicious": True, "mitre_tactic": "Exfiltration", "mitre_technique": "T1567"},
    )
    rep_ex = verify_attack_events(spec, [exfil_first_ev])
    assert rep_ex.passed is False
    assert any(e.code == "S-INV-4" for e in rep_ex.errors)


def test_one_shot_llm_repair_and_deterministic_fallback_harness():
    bad_topo_json = {
        "name": "ShopNet",
        "components": [
            {"id": "edge_waf", "name": "WAF", "type": "waf", "zone": "dmz", "exposure": "public"},
            {"id": "db1", "name": "DB", "type": "database", "zone": "data", "exposure": "restricted"},
        ],
        "edges": [{"source": "edge_waf", "target": "db1", "protocol": "tcp/5432"}],
    }
    good_topo_json = {
        "name": "ShopNet",
        "components": [
            {"id": "alb1", "name": "ALB", "type": "load_balancer", "zone": "dmz", "exposure": "public"},
            {"id": "app1", "name": "WebApp", "type": "web_app", "zone": "private_app", "exposure": "internal"},
            {"id": "db1", "name": "DB", "type": "database", "zone": "data", "exposure": "restricted"},
        ],
        "edges": [
            {"source": "alb1", "target": "app1", "protocol": "https"},
            {"source": "app1", "target": "db1", "protocol": "tcp/5432"},
        ],
    }
    topo_mock = _MockLLMClient([bad_topo_json, good_topo_json])
    spec, topo_rep = generate_topology_with_harness(
        "WAF 없이 ALB와 웹앱, DB 구성해줘",
        llm_client=topo_mock,
        use_llm=True,
        allow_fallback=True,
    )
    assert topo_mock.calls == 2
    assert topo_rep.passed is True
    assert topo_rep.repair_attempts == 1
    assert all(c.type != AssetType.WAF for c in spec.components)

    ent = _base_enterprise_spec()
    bad_sc_json = {
        "id": "llm_bad_sc",
        "name": "Bad Direct DB",
        "actor_category": "external_attacker",
        "steps": [
            {
                "target_component": "prod_rds",
                "log_source": "db_audit",
                "mitre_tactic": "Collection",
                "mitre_technique": "T1530",
                "event_type": "db_dump",
                "action": "select",
                "outcome": "alert",
                "severity": "high",
                "delay_seconds": 0,
            }
        ],
    }
    good_sc_json = {
        "id": "llm_good_sc",
        "name": "Repaired Perimeter to S3",
        "actor_category": "external_attacker",
        "steps": [
            {
                "target_component": "corp_okta",
                "log_source": "idp_auth",
                "mitre_tactic": "Initial Access",
                "mitre_technique": "T1078",
                "event_type": "sso_compromise",
                "action": "user_login",
                "outcome": "alert",
                "severity": "high",
                "delay_seconds": 0,
            },
            {
                "target_component": "prod_s3",
                "log_source": "storage_access",
                "mitre_tactic": "Collection",
                "mitre_technique": "T1530",
                "event_type": "s3_read",
                "action": "GetObject",
                "outcome": "alert",
                "severity": "high",
                "delay_seconds": 30,
            },
        ],
    }
    sc_mock = _MockLLMClient([bad_sc_json, good_sc_json])
    repaired_sc, sc_rep = generate_scenario_with_harness(
        "외부 공격자가 S3를 조회하는 시나리오",
        ent,
        llm_client=sc_mock,
        use_llm=True,
        allow_fallback=True,
    )
    assert sc_mock.calls == 2
    assert repaired_sc.id == "llm_good_sc"
    assert sc_rep.passed is True
    assert sc_rep.repair_attempts == 1

    double_bad_mock = _MockLLMClient([bad_sc_json, bad_sc_json])
    fb_sc, fb_rep = generate_scenario_with_harness(
        "외부 공격자가 S3 데이터를 유출하는 시나리오",
        ent,
        llm_client=double_bad_mock,
        use_llm=True,
        allow_fallback=True,
    )
    assert double_bad_mock.calls == 2
    assert fb_rep.passed is True
    assert fb_rep.repair_attempts == 1
    assert fb_rep.repairs and fb_sc.steps


def test_all_builtin_scenarios_and_api_endpoints_verify_cleanly():
    spec = _base_enterprise_spec()
    assert verify_topology(spec).passed is True

    for sc_id in ATTACK_SCENARIOS:
        scale = ScaleConfig(preset="tiny", total_actors=15, threat_ratio=0.25, attack_scenarios=[sc_id], seed=42)
        sim = simulate_telemetry(spec, scale)
        rep = verify_attack_events(spec, sim.events)
        assert rep.passed is True, f"Scenario {sc_id} failed invariants: {rep.errors}"

    client = TestClient(app)
    r_topo = client.post(
        "/api/v1/topology/generate",
        json={"prompt": "핀테크 결제 플랫폼 만들어줘", "use_llm": False},
    )
    assert r_topo.status_code == 200
    assert r_topo.json()["verification"]["passed"] is True

    r_sc = client.post(
        "/api/v1/scenarios/compile",
        json={
            "prompt": "외부 공격자가 API를 통해 S3 버킷 데이터를 유출하는 공격",
            "content": (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8"),
            "format": "topology",
            "use_llm": False,
        },
    )
    assert r_sc.status_code == 200
    sc_body = r_sc.json()
    assert sc_body["verification"]["passed"] is True
    assert "scenarios:" in sc_body["yaml"]

    r_sim = client.post(
        "/api/v1/simulate",
        json={
            "content": (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8"),
            "format": "topology",
            "scale": {"preset": "tiny", "threat_ratio": 0.02, "seed": 42},
            "use_llm": False,
        },
    )
    assert r_sim.status_code == 200
    sim_verify = r_sim.json()["verification"]
    assert sim_verify["topology"]["passed"] is True
    assert sim_verify["attack_chains"]["passed"] is True


def test_same_node_stalling_rejected_and_penalized():
    """S-INV-6 rejects 3+ consecutive steps stalled on one component, and 5-axis rubric penalizes stalling."""
    from archsim.models import ActorCategory, LogSourceType, Severity
    from archsim.security.scoring import score_scenario_candidate
    from archsim.security.verifier import VerificationReport, verify_custom_scenario
    from archsim.simulator.dsl import CustomAttackScenario, CustomScenarioStep

    spec = _base_enterprise_spec()
    stalled = CustomAttackScenario(
        id="stalled_eks",
        name="Stalled EKS Only",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(target_component="edge_waf", log_source=LogSourceType.HTTP_ACCESS, mitre_tactic="Initial Access", mitre_technique="T1190", event_type="waf_hit", action="exploit", severity=Severity.HIGH, delay_seconds=0),
            CustomScenarioStep(target_component="prod_eks", log_source=LogSourceType.K8S_AUDIT, mitre_tactic="Execution", mitre_technique="T1609", event_type="pod_exec", action="exec", severity=Severity.HIGH, delay_seconds=20),
            CustomScenarioStep(target_component="prod_eks", log_source=LogSourceType.CLOUD_AUDIT, mitre_tactic="Credential Access", mitre_technique="T1552.005", event_type="imds_read", action="get_token", severity=Severity.HIGH, delay_seconds=20),
            CustomScenarioStep(target_component="prod_eks", log_source=LogSourceType.CLOUD_AUDIT, mitre_tactic="Defense Evasion", mitre_technique="T1562.008", event_type="stop_log", action="StopLogging", severity=Severity.CRITICAL, delay_seconds=20),
        ],
    )
    rep_stalled = verify_custom_scenario(stalled, spec)
    assert rep_stalled.passed is False
    assert any(e.code == "S-INV-6" for e in rep_stalled.errors)

    pivoted = CustomAttackScenario(
        id="pivoted_eks_iam_s3",
        name="Pivoted EKS to IAM to S3",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(source_component="external", target_component="edge_waf", movement_type="initial_access", movement_vector="HTTPS/443 exploit", log_source=LogSourceType.HTTP_ACCESS, mitre_tactic="Initial Access", mitre_technique="T1190", event_type="waf_hit", action="exploit", severity=Severity.HIGH, delay_seconds=0, burst_count=5, produces_facts=["entry"], details={"src_ip": "{client_ip}", "session_id": "{session_id}", "uri_path": "/api"}),
            CustomScenarioStep(source_component="edge_waf", target_component="public_alb", movement_type="horizontal_lateral", movement_vector="HTTPS/443 forward", log_source=LogSourceType.HTTP_ACCESS, mitre_tactic="Lateral Movement", mitre_technique="T1021", event_type="alb_fwd", action="forward", severity=Severity.HIGH, delay_seconds=20, requires_facts=["entry"], produces_facts=["pod"], details={"src_ip": "{client_ip}", "session_id": "{session_id}", "uri_path": "/admin"}),
            CustomScenarioStep(source_component="public_alb", target_component="prod_eks", movement_type="vertical_escalation", movement_vector="IRSA token read", log_source=LogSourceType.K8S_AUDIT, mitre_tactic="Credential Access", mitre_technique="T1552.005", event_type="irsa_read", action="get:secret", severity=Severity.CRITICAL, delay_seconds=20, requires_facts=["pod"], produces_facts=["cred"], details={"session_id": "{session_id}", "namespace": "prod", "role_arn": "{assumed_role_arn}"}),
            CustomScenarioStep(source_component="prod_eks", target_component="prod_s3", movement_type="objective_impact", movement_vector="Stolen temp key GetObject", log_source=LogSourceType.STORAGE_ACCESS, mitre_tactic="Exfiltration", mitre_technique="T1530", event_type="s3_exfil", action="GetObject", severity=Severity.CRITICAL, delay_seconds=20, requires_facts=["cred"], details={"session_id": "{session_id}", "access_key_id": "{temp_access_key}", "bucket": "exports"}),
        ],
    )
    rep_piv = verify_custom_scenario(pivoted, spec)
    assert rep_piv.passed is True
    assert rep_piv.checks_passed == 6 and rep_piv.checks_total == 6

    fake_ok = VerificationReport(passed=True, checks_passed=6, checks_total=6)
    s_stalled = score_scenario_candidate(stalled, spec, fake_ok)
    s_pivoted = score_scenario_candidate(pivoted, spec, fake_ok)
    assert s_pivoted.total > s_stalled.total + 25.0
    stalled_path = next(m for m in s_stalled.metrics if m.key == "path_realism")
    pivoted_path = next(m for m in s_pivoted.metrics if m.key == "path_realism")
    assert pivoted_path.raw_ratio > stalled_path.raw_ratio

