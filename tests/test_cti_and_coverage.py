from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.llm.guardrails import has_leak_marker
from archsim.models import ActorCategory, LogSourceType, Severity
from archsim.parsers import parse_architecture_text
from archsim.security.cti_analyzer import analyze_cti_text
from archsim.security.rules_gen import evaluate_scenario_detection_coverage
from archsim.security.verifier import verify_custom_scenario
from archsim.simulator.dsl import (
    CustomAttackScenario,
    CustomScenarioStep,
    _infer_missing_movement_fields,
)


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


def test_cti_helpers_and_edge_cases() -> None:
    import pytest

    from archsim.llm.client import LLMConfig, LLMError, OpenAICompatibleLLMClient
    from archsim.models import ArchitectureSpec, AssetType, InfraComponent, InfraEdge, NetworkZone
    from archsim.security.cti_analyzer import _infer_threat_group, _sanitize_no_leak_text

    # _sanitize_no_leak_text
    assert _sanitize_no_leak_text("The attacker and attackers moved", "fb") == "The adversary and adversaries moved"
    assert _sanitize_no_leak_text("   ", "fallback_val") == "fallback_val"
    assert _sanitize_no_leak_text("benign", "fb", max_len=3) == "ben"
    assert _sanitize_no_leak_text("threat_actor marker", "safe_fb") == "safe_fb"

    # _infer_threat_group
    assert _infer_threat_group("eks container escape via runc") == "teamtnt"
    assert _infer_threat_group("okta mfa push fatigue") == "scattered_spider"
    assert _infer_threat_group("lockbit ransomware using vssadmin") == "lockbit"
    assert _infer_threat_group("github actions ci/cd supply chain") == "lazarus"
    assert _infer_threat_group("unrelated legacy printer bug") is None

    # Short input validation
    ent = _load_enterprise_spec()
    with pytest.raises(ValueError, match="at least 5 characters"):
        analyze_cti_text("hi", ent, use_llm=False)

    # Direct CVE match, Vendor match, and unmatched_products
    custom_spec = ArchitectureSpec(
        name="CTIMatchSpec",
        components=[
            InfraComponent(
                id="web_vuln",
                name="Web Node",
                type=AssetType.WEB_APP,
                zone=NetworkZone.DMZ,
                vendor="nginx",
                exposure="public",
                vulnerabilities=["CVE-2024-99999"],
            ),
            InfraComponent(
                id="db_vendor",
                name="DB Node",
                type=AssetType.DATABASE,
                zone=NetworkZone.DATA,
                vendor="postgresql",
                exposure="restricted",
            ),
        ],
        edges=[InfraEdge(source="web_vuln", target="db_vendor", protocol="tcp/5432", allowed_ports=[5432])],
    )
    res_match = analyze_cti_text(
        "Advisory covers CVE-2024-99999 on postgresql deployments alongside Redis and Active Directory clusters.",
        custom_spec,
        use_llm=False,
        lang="en",
    )
    reasons = {m["id"]: m["match_reason"] for m in res_match["matched_components"]}
    assert reasons["web_vuln"].startswith("CVE match:")
    assert reasons["db_vendor"].startswith("Vendor match:")
    assert "Cache / Redis" in res_match["unmatched_products"]
    assert "Active Directory" in res_match["unmatched_products"]

    # Zero-match fallback summaries in EN and KO
    res_en_empty = analyze_cti_text("Notice about obscure mainframe CVE-2025-11111.", custom_spec, use_llm=False, lang="en")
    assert "no direct asset match found" in res_en_empty["impact_summary"]
    res_ko_empty = analyze_cti_text("Notice about obscure mainframe CVE-2025-11111.", custom_spec, use_llm=False, lang="ko")
    assert "직접 일치하는 토폴로지 자산이 없어" in res_ko_empty["impact_summary"]

    # LLM-backed path: leak sanitization, threat group validation, closed-world component filtering
    class _MockCTIClient(OpenAICompatibleLLMClient):
        def __init__(self, fail: bool = False) -> None:
            self.cfg = LLMConfig(base_url="http://localhost:0/v1", api_key="test", model="mock")
            self.fail = fail

        def complete_json(self, system_prompt: str, user_prompt: str) -> dict:
            if self.fail:
                raise LLMError("mock error")
            return {
                "title": "Attacker Exploits CVE-2024-99999",
                "impact_summary": "The attackers pivot from web_vuln into db_vendor.",
                "synthesized_prompt": "Emulate attacker hitting web_vuln then db_vendor",
                "recommended_threat_group": "scattered_spider",
                "mapped_component_ids": ["web_vuln", "db_vendor", "nonexistent_node"],
            }

    res_llm = analyze_cti_text(
        "CVE-2024-99999 campaign targeting web_vuln",
        custom_spec,
        use_llm=True,
        lang="en",
        llm_client=_MockCTIClient(fail=False),
    )
    assert res_llm["used_llm"] is True
    assert "attacker" not in res_llm["title"].lower()
    assert "adversary" in res_llm["title"].lower()
    assert "attacker" not in res_llm["synthesized_prompt"].lower()
    assert res_llm["recommended_threat_group"] == "scattered_spider"
    mapped_ids = {m["id"] for m in res_llm["matched_components"]}
    assert "web_vuln" in mapped_ids
    assert "db_vendor" in mapped_ids
    assert "nonexistent_node" not in mapped_ids

    # LLMError graceful fallback
    res_fb = analyze_cti_text(
        "CVE-2024-99999 campaign targeting web_vuln",
        custom_spec,
        use_llm=True,
        lang="en",
        llm_client=_MockCTIClient(fail=True),
    )
    assert res_fb["used_llm"] is False
    assert res_fb["llm_warnings"]


def test_bundle_ab_cti_word_boundaries_rules_and_coverage() -> None:
    from archsim.security.rules_gen import generate_detection_rules

    spec = _load_enterprise_spec()
    # Generic English words must not trigger sts/rds/ecr/aks false positives
    cti_res = analyze_cti_text(
        "Multiple hosts processed requests containing secrets, records, and leaks.",
        spec,
        use_llm=False,
    )
    assert cti_res["matched_components"] == []

    # Coverage flags nonexistent explicit target_component and reports has_siem
    no_siem_spec = spec.model_copy(
        update={"components": [c for c in spec.components if c.type.value != "siem"]}
    )
    sc = CustomAttackScenario(
        id="cov_honest",
        name="Honest Coverage",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        steps=[
            CustomScenarioStep(
                target_component="does_not_exist",
                log_source=LogSourceType.HTTP_ACCESS,
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                event_type="http_probe",
                action="GET",
                outcome="alert",
                severity=Severity.LOW,
                delay_seconds=0,
                burst_count=4,
                burst_interval_seconds=2,
                details={"uri_path": "/api/{service}/login"},
            )
        ],
    )
    cov = evaluate_scenario_detection_coverage(sc, no_siem_spec)
    assert cov["has_siem"] is False
    assert cov["steps"][0]["has_log_source"] is False

    # Rules gen: strips {placeholder}, emits burst <frequency> rule, supports low severity regex
    rules_res = generate_detection_rules(
        spec,
        scenario_ids=["cov_honest"],
        custom_scenarios={"cov_honest": sc},
        base_rule_id=100800,
    )
    assert rules_res.rule_count == 1
    assert all("{" not in p and "}" not in p for p in rules_res.rules[0].match_patterns)
    assert 'frequency="4"' in rules_res.wazuh_xml
    assert "<if_matched_sid>" in rules_res.wazuh_xml
