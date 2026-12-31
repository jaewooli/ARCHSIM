from __future__ import annotations

import random
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.api.simulation_helpers import build_simulation_campaigns
from archsim.llm.content import generate_telemetry_plan
from archsim.models import (
    ActorCategory,
    ActorNature,
    ArchitectureSpec,
    AssetType,
    BehaviorProfile,
    InfraComponent,
    LogSourceType,
    MockActor,
    NetworkZone,
    SecurityEvent,
    Severity,
)
from archsim.parsers import parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.parsers.natural_language import _parse_natural_language_rules
from archsim.security.verifier import verify_custom_scenario
from archsim.simulator.context import TopologyContext
from archsim.simulator.dsl import CustomAttackScenario, CustomScenarioStep, _build_llm_scenario_context
from archsim.simulator.threats.external_chains import run_external_chain
from archsim.simulator.threats.graph_path import find_attack_paths


def _load_enterprise_spec() -> ArchitectureSpec:
    return parse_architecture_text(
        Path("examples/enterprise_saas.yaml").read_text(encoding="utf-8"),
        fmt="topology",
        use_llm=False,
    )


def test_auto_heal_edges_are_realistic() -> None:
    spec = ArchitectureSpec(
        name="AutoHealRealism",
        components=[
            InfraComponent(id="ws", name="PC", type=AssetType.WORKSTATION, zone=NetworkZone.CORPORATE, exposure="internal"),
            InfraComponent(id="mail", name="Email", type=AssetType.EMAIL_GATEWAY, zone=NetworkZone.INTERNET, exposure="public"),
            InfraComponent(id="bastion", name="Bastion", type=AssetType.BASTION, zone=NetworkZone.MANAGEMENT, exposure="restricted"),
            InfraComponent(id="eks", name="EKS", type=AssetType.KUBERNETES, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
            InfraComponent(id="idp", name="Okta", type=AssetType.IDP_SSO, zone=NetworkZone.CLOUD_CONTROL_PLANE, exposure="public"),
            InfraComponent(id="iam", name="IAM", type=AssetType.IAM, zone=NetworkZone.CLOUD_CONTROL_PLANE, exposure="restricted"),
            InfraComponent(id="siem", name="Wazuh", type=AssetType.SIEM, zone=NetworkZone.MANAGEMENT, exposure="restricted"),
        ],
        edges=[],
    )
    enriched = enrich_architecture(spec)
    assert any(e.source == "ws" and e.target == "mail" and e.protocol == "https" for e in enriched.edges)
    assert not any(e.source == "mail" and e.target == "ws" and e.protocol == "smtp" for e in enriched.edges)
    assert any(e.source == "bastion" and e.target == "eks" and e.protocol == "https" for e in enriched.edges)
    assert any(e.source == "idp" and e.target == "iam" and e.edge_type == "identity_trust" for e in enriched.edges)
    assert any(e.target == "siem" for e in enriched.edges)


def test_nl_multi_env_and_read_replica() -> None:
    spec = _parse_natural_language_rules("AWS EKS, PostgreSQL RDS read replica, 운영(prod) 및 스테이징(staging) 환경")
    assert "prod" in spec.environments
    assert "staging" in spec.environments
    assert any(c.id == "read_replica_db" for c in spec.components)
    assert any(e.target == "read_replica_db" and 5432 in e.allowed_ports for e in spec.edges)


def test_attack_paths_cover_internal_and_supply_chain() -> None:
    spec = _load_enterprise_spec()
    paths = find_attack_paths(TopologyContext(spec), max_hops=5, include_internal=True)
    starts = {p[0][0].id for p in paths if p}
    assert any(sid in starts for sid in ("edge_waf", "public_alb", "api_gw"))
    assert any(sid in starts for sid in ("corp_email", "corporate_workstations", "corp_okta", "gh_actions", "prod_ecr", "corp_vpn"))


def test_llm_context_includes_edge_type_and_posture_controls() -> None:
    spec = _load_enterprise_spec()
    spec.components[0].metadata["imds_v2_required"] = True
    ctx = _build_llm_scenario_context("test prompt", spec)
    assert ctx["attack_paths_hint"]
    assert all("edge_type" in e for e in ctx["edges"])
    assert ctx["security_posture_controls"]


def test_verifier_port_telem_and_posture_warnings() -> None:
    spec = _load_enterprise_spec()
    waf = next(c for c in spec.components if c.type == AssetType.WAF)
    eks = next(c for c in spec.components if c.type == AssetType.KUBERNETES)
    alb = next(c for c in spec.components if c.type == AssetType.LOAD_BALANCER)
    eks.metadata["imds_v2_required"] = True
    eks.vulnerabilities = []
    sc = CustomAttackScenario(
        id="diag_warn_test",
        name="Diagnostics Warning Test",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                source_component="external",
                target_component=waf.id,
                log_source=LogSourceType.WAF,
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                event_type="waf_bypass_none",
                action="post",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=0,
                details={"payload": "${jndi:ldap://x}", "cve": "CVE-2021-44228"},
            ),
            CustomScenarioStep(
                source_component=waf.id,
                target_component=alb.id,
                log_source=LogSourceType.HTTP_ACCESS,
                mitre_tactic="Lateral Movement",
                mitre_technique="T1021",
                event_type="bad_port",
                action="connect",
                outcome="alert",
                severity=Severity.MEDIUM,
                delay_seconds=20,
                details={"dst_port": 22},
            ),
            CustomScenarioStep(
                source_component=alb.id,
                target_component=eks.id,
                log_source=LogSourceType.CLOUD_AUDIT,
                mitre_tactic="Credential Access",
                mitre_technique="T1552.005",
                event_type="imds_v1_theft",
                action="GetCallerIdentity",
                outcome="alert",
                severity=Severity.CRITICAL,
                delay_seconds=20,
                details={"url": "http://169.254.169.254/latest/meta-data/"},
            ),
        ],
    )
    rep = verify_custom_scenario(sc, spec)
    warn_codes = {w.code for w in rep.warnings}
    assert "S-INV-PORT" in warn_codes
    assert "S-INV-TELEM" in warn_codes
    assert "S-INV-POSTURE" in warn_codes


def test_builtin_web_chain_no_ping_pong_and_custom_priority() -> None:
    spec = _load_enterprise_spec()
    topo = TopologyContext(spec)
    plan = generate_telemetry_plan(spec, use_llm=False)
    actor = MockActor(
        actor_id="act-1",
        username="anon",
        category=ActorCategory.EXTERNAL_ATTACKER,
        nature=ActorNature.THREAT,
        display_name="External Actor",
        role="external_attacker",
        behavior=BehaviorProfile(),
        source_ip="198.51.100.5",
        geo_country="XX",
        user_agent="Mozilla/5.0",
        assigned_scenario="web_exploit_and_bruteforce",
    )
    evs: list[SecurityEvent] = []
    seq = 0

    def _next() -> int:
        nonlocal seq
        seq += 1
        return seq

    run_external_chain(
        "web_exploit_and_bruteforce",
        random.Random(42),
        actor,
        datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc),
        topo,
        plan,
        plan.domain,
        "corr-web-1",
        evs,
        _next,
    )
    targets = [e.dst_component for e in evs]
    # No WAF -> ALB -> WAF ping-pong
    assert not any(
        targets[i] == "edge_waf" and targets[i + 1] == "public_alb" and targets[i + 2] == "edge_waf"
        for i in range(max(0, len(targets) - 2))
    )

    # Custom scenario campaign appears before built-in campaign
    custom_ev = evs[0].model_copy(deep=True)
    custom_ev.correlation_id = "corr-custom-1"
    custom_ev.labels["scenario_id"] = "my_custom_ai_scenario"
    custom_ev.labels["scenario_name"] = "My Custom AI Scenario"
    custom_ev.labels["is_malicious"] = True
    builtin_ev = evs[0].model_copy(deep=True)
    builtin_ev.correlation_id = "corr-builtin-1"
    builtin_ev.labels["scenario_id"] = "web_exploit_and_bruteforce"
    builtin_ev.labels["is_malicious"] = True
    camps = build_simulation_campaigns(spec, [builtin_ev, custom_ev])
    assert camps[0]["scenario_id"] == "my_custom_ai_scenario"
    assert camps[0]["is_custom"] is True


def test_favicon_returns_204() -> None:
    client = TestClient(app)
    r = client.get("/favicon.ico")
    assert r.status_code == 204
