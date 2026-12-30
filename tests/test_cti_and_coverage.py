from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.cti_analyzer import analyze_cti_text
from archsim.guardrails import has_leak_marker
from archsim.models import ActorCategory, LogSourceType, Severity
from archsim.parsers import parse_architecture_text
from archsim.rules_gen import evaluate_scenario_detection_coverage
from archsim.simulator.dsl import (
    CustomAttackScenario,
    CustomScenarioStep,
    _infer_missing_movement_fields,
)
from archsim.verifier import verify_custom_scenario


def _load_enterprise_spec():
    yaml_path = Path("examples/enterprise_saas.yaml")
    return parse_architecture_text(yaml_path.read_text(encoding="utf-8"), fmt="topology", use_llm=False)


def test_fact_chain_closure_auto_wiring_and_verifier_warning() -> None:
    spec = _load_enterprise_spec()
    comp_ids = [c.id for c in spec.components]
    src_id = comp_ids[0]
    dst_id = next((c.id for c in spec.components if c.id != src_id and LogSourceType.CLOUD_AUDIT in c.log_sources), comp_ids[1])

    steps = [
        CustomScenarioStep(
            target_component=src_id,
            log_source=spec.components[0].log_sources[0],
            mitre_tactic="Initial Access",
            mitre_technique="T1190",
            event_type="edge_entry",
            action="exploit",
            outcome="alert",
            severity=Severity.HIGH,
            delay_seconds=0,
            requires_facts=["ghost_prior_fact"],
        ),
        CustomScenarioStep(
            target_component=dst_id,
            log_source=LogSourceType.CLOUD_AUDIT if LogSourceType.CLOUD_AUDIT in next(c.log_sources for c in spec.components if c.id == dst_id) else next(c.log_sources for c in spec.components if c.id == dst_id)[0],
            mitre_tactic="Privilege Escalation",
            mitre_technique="T1078",
            event_type="role_pivot",
            action="AssumeRole",
            outcome="alert",
            severity=Severity.CRITICAL,
            delay_seconds=30,
            requires_facts=["missing_handoff_fact"],
        ),
    ]

    # Raw dangling fact triggers S-INV-FACT warning (non-blocking).
    raw_sc = CustomAttackScenario(
        id="dangling_fact_test",
        name="Dangling Fact Test",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=steps,
    )
    raw_rep = verify_custom_scenario(raw_sc, spec)
    assert any(w.code == "S-INV-FACT" for w in raw_rep.warnings)

    # Auto-wiring closes the chain and removes S-INV-FACT warnings.
    wired_steps = _infer_missing_movement_fields(steps, spec, actor_category=ActorCategory.EXTERNAL_ATTACKER)
    assert wired_steps[0].requires_facts == []
    assert "missing_handoff_fact" in wired_steps[0].produces_facts
    assert "missing_handoff_fact" in wired_steps[1].requires_facts
    wired_sc = raw_sc.model_copy(update={"steps": wired_steps})
    wired_rep = verify_custom_scenario(wired_sc, spec)
    assert not any(w.code == "S-INV-FACT" for w in wired_rep.warnings)


def test_analyze_cti_text_deterministic_and_api() -> None:
    spec = _load_enterprise_spec()
    advisory = (
        "CISA Advisory: Critical CVE-2021-44228 (Log4Shell) and CVE-2024-21626 actively exploited "
        "against public web applications, Kubernetes (EKS) clusters, and AWS IAM IMDS endpoints "
        "using T1190 and T1552.005."
    )
    res = analyze_cti_text(advisory, spec, use_llm=False, lang="en")
    assert "CVE-2021-44228" in res["cves"]
    assert "CVE-2024-21626" in res["cves"]
    assert "T1190" in res["mitre_techniques"]
    assert "T1552.005" in res["mitre_techniques"]
    assert len(res["matched_components"]) >= 1
    assert res["recommended_threat_group"] == "teamtnt"
    assert not has_leak_marker(res["synthesized_prompt"])

    client = TestClient(app)
    r = client.post(
        "/api/v1/cti/analyze",
        json={
            "cti_text": advisory,
            "architecture": spec.model_dump(mode="json"),
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["used_llm"] is False
    assert "CVE-2021-44228" in body["cves"]
    assert body["synthesized_prompt"]
    assert not has_leak_marker(body["synthesized_prompt"])


def test_detection_coverage_and_compile_payload() -> None:
    spec = _load_enterprise_spec()
    first = spec.components[0]
    sc = CustomAttackScenario(
        id="cov_diag_test",
        name="Coverage Diagnostic Test",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                target_component=first.id,
                source_component="external",
                movement_type="initial_access",
                movement_vector="HTTPS/443 brute force",
                log_source=first.log_sources[0],
                mitre_tactic="Credential Access",
                mitre_technique="T1110",
                event_type="http_brute_force",
                action="login_attempt",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=0,
                burst_count=1,
                produces_facts=["stolen_credentials"],
                details={"src_ip": "{client_ip}", "user": "{user}", "session_id": "{session_id}", "uri_path": "/login"},
            ),
            CustomScenarioStep(
                target_component=None,
                log_source=LogSourceType.EMAIL_SECURITY,
                mitre_tactic="Impact",
                mitre_technique="T1486",
                event_type="bare_step",
                action="modify",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=30,
                details={},
            ),
        ],
    )
    cov = evaluate_scenario_detection_coverage(sc, spec)
    assert cov["total_steps"] == 2
    assert 0 <= cov["coverage_pct"] <= 100
    assert 0 <= cov["triage_readiness_pct"] <= 100
    assert cov["steps"][0]["burst_gap"] is True
    assert cov["steps"][0]["status"] == "partial"

    client = TestClient(app)
    r = client.post(
        "/api/v1/scenarios/compile",
        json={
            "prompt": "External web intrusion pivoting to S3 data exfiltration",
            "architecture": spec.model_dump(mode="json"),
            "num_candidates": 1,
            "use_llm": False,
        },
    )
    assert r.status_code == 200
    data = r.json()
    assert "detection_coverage" in data
    assert data["detection_coverage"]["total_steps"] >= 1
