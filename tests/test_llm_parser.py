from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.llm.client import LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import AssetType
from archsim.parsers import parse_architecture_text
from archsim.parsers.natural_language import parse_natural_language

_LLM_ENV_VARS = (
    "ARCHSIM_LLM_DISABLED",
    "ARCHSIM_LLM_BASE_URL",
    "ARCHSIM_LLM_API_KEY",
    "ARCHSIM_LLM_MODEL",
    "ARCHSIM_LLM_TIMEOUT",
    "ARCHSIM_LLM_MAX_TOKENS",
    "OPENAI_API_KEY",
    "GEMINI_API_KEY",
)


def _clear_llm_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in _LLM_ENV_VARS:
        monkeypatch.delenv(var, raising=False)


class _StubLLMClient:
    def __init__(self, payload: dict[str, Any] | None = None, error: Exception | None = None) -> None:
        self.payload = payload or {}
        self.error = error
        self.calls: list[tuple[str, str]] = []

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self.calls.append((system_prompt, user_prompt))
        if self.error is not None:
            raise self.error
        return self.payload


def test_llm_config_from_env_variants(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    _clear_llm_env(monkeypatch)
    assert LLMConfig.from_env() is None

    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-test-1234")
    cfg_openai = LLMConfig.from_env()
    assert cfg_openai is not None
    assert cfg_openai.base_url == "https://api.openai.com/v1"
    assert cfg_openai.model == "gpt-4o-mini"
    assert cfg_openai.api_key is not None
    assert cfg_openai.api_key.get_secret_value() == "sk-secret-test-1234"
    assert "sk-secret-test-1234" not in repr(cfg_openai)
    assert "sk-secret-test-1234" not in str(cfg_openai)

    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("GEMINI_API_KEY", "AIza-test")
    cfg_gemini = LLMConfig.from_env()
    assert cfg_gemini is not None
    assert "generativelanguage.googleapis.com" in cfg_gemini.base_url
    assert cfg_gemini.model == "gemini-2.5-flash"

    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("ARCHSIM_LLM_BASE_URL", "http://localhost:11434/v1")
    monkeypatch.setenv("ARCHSIM_LLM_MODEL", "llama3.1")
    monkeypatch.setenv("ARCHSIM_LLM_MAX_TOKENS", "1024")
    cfg_local = LLMConfig.from_env()
    assert cfg_local is not None
    assert cfg_local.base_url == "http://localhost:11434/v1"
    assert cfg_local.model == "llama3.1"
    assert cfg_local.max_tokens == 1024
    assert cfg_local.api_key is None

    monkeypatch.setenv("ARCHSIM_LLM_DISABLED", "1")
    assert LLMConfig.from_env() is None


def test_llm_config_dotenv_loading_respects_existing_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    _clear_llm_env(monkeypatch)
    env_file = tmp_path / ".env"
    env_file.write_text(
        '# comment\n'
        'export ARCHSIM_LLM_BASE_URL="https://custom.llm/v1"\n'
        "ARCHSIM_LLM_API_KEY='dotenv-key'\n"
        "ARCHSIM_LLM_MODEL=dotenv-model\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("ARCHSIM_LLM_MODEL", "override-model")
    cfg = LLMConfig.from_env(dotenv_path=env_file)
    assert cfg is not None
    assert cfg.base_url == "https://custom.llm/v1"
    assert cfg.api_key is not None
    assert cfg.api_key.get_secret_value() == "dotenv-key"
    assert cfg.model == "override-model"


def test_openai_compatible_client_mock_transport():
    def handler_ok(request: httpx.Request) -> httpx.Response:
        assert request.url.path.endswith("/chat/completions")
        assert request.headers.get("Authorization") == "Bearer test-key"
        body = json.loads(request.content.decode("utf-8"))
        assert body["response_format"] == {"type": "json_object"}
        assert body["max_tokens"] == 512
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '```json\n{"name": "Demo", "components": [{"id": "alb", "type": "load_balancer"}]}\n```'
                        }
                    }
                ]
            },
        )

    client_ok = OpenAICompatibleLLMClient(
        LLMConfig(api_key="test-key", base_url="https://llm.local/v1", model="test-model", max_tokens=512),
        http_client=httpx.Client(transport=httpx.MockTransport(handler_ok)),
        sleep_fn=lambda _: None,
    )
    out = client_ok.complete_json("sys", "usr")
    assert out["name"] == "Demo"
    assert out["components"][0]["id"] == "alb"

    client_500 = OpenAICompatibleLLMClient(
        LLMConfig(api_key="test-key", max_retries=0),
        http_client=httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(500, text="boom"))),
        sleep_fn=lambda _: None,
    )
    with pytest.raises(LLMError, match="HTTP 500"):
        client_500.complete_json("sys", "usr")

    client_bad_json = OpenAICompatibleLLMClient(
        LLMConfig(api_key="test-key"),
        http_client=httpx.Client(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(200, json={"choices": [{"message": {"content": "not-json"}}]})
            )
        ),
        sleep_fn=lambda _: None,
    )
    with pytest.raises(LLMError, match="invalid JSON"):
        client_bad_json.complete_json("sys", "usr")


def test_openai_compatible_client_retries_429_and_not_401():
    attempts_429 = 0

    def handler_429_then_200(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_429
        attempts_429 += 1
        if attempts_429 == 1:
            return httpx.Response(429, text="rate limited")
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"components": []}'}}]})

    client_retry = OpenAICompatibleLLMClient(
        LLMConfig(api_key="test-key", max_retries=2),
        http_client=httpx.Client(transport=httpx.MockTransport(handler_429_then_200)),
    )
    res = client_retry.complete_json("sys", "usr")
    assert res == {"components": []}
    assert attempts_429 == 2

    attempts_401 = 0

    def handler_401(request: httpx.Request) -> httpx.Response:
        nonlocal attempts_401
        attempts_401 += 1
        return httpx.Response(401, text="invalid api key")

    client_401 = OpenAICompatibleLLMClient(
        LLMConfig(api_key="bad-key", max_retries=2),
        http_client=httpx.Client(transport=httpx.MockTransport(handler_401)),
        sleep_fn=lambda _: None,
    )
    with pytest.raises(LLMError, match="HTTP 401"):
        client_401.complete_json("sys", "usr")
    assert attempts_401 == 1


def test_parse_nl_with_llm_handles_negation_multi_instance_and_sanitization():
    stub = _StubLLMClient(
        payload={
            "name": "Prod & Staging EKS",
            "description": "ALB + two EKS clusters + RDS; WAF intentionally excluded.",
            "environments": ["production", "staging"],
            "components": [
                {"id": "edge_alb", "name": "Public ALB", "type": "load_balancer", "zone": "dmz", "exposure": "public"},
                {"id": "eks_prod", "name": "Prod EKS", "type": "kubernetes", "tags": {"env": "production"}},
                {"id": "eks_stg", "name": "Staging EKS", "type": "kubernetes", "tags": {"env": "staging"}},
                {"id": "hallucinated", "name": "Unknown", "type": "quantum_flux_router"},
            ],
            "edges": [
                {"source": "edge_alb", "target": "eks_prod", "protocol": "https"},
                {"source": "edge_alb", "target": "eks_stg", "protocol": "https"},
            ],
        }
    )

    spec = parse_architecture_text(
        "WAF는 아직 도입 전이고 ALB 뒤에 운영 EKS와 스테이징 EKS 두 개를 둡니다.",
        fmt="natural_language",
        llm_client=stub,
    )
    assert spec.source_format == "natural_language_llm"
    assert spec.name == "Prod & Staging EKS"
    assert spec.environments == ["production", "staging"]
    types = [c.type for c in spec.components]
    assert AssetType.WAF not in types
    assert types.count(AssetType.KUBERNETES) == 2
    assert len(spec.edges) == 2
    assert any("quantum_flux_router" in w for w in spec.warnings)
    assert len(stub.calls) == 1

    spec_no_llm = parse_architecture_text(
        "WAF와 EKS 사용",
        fmt="natural_language",
        llm_client=stub,
        use_llm=False,
    )
    assert spec_no_llm.source_format == "natural_language"
    assert len(stub.calls) == 1


def test_parse_nl_fallback_and_strict_error_and_offline_mode(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.chdir(tmp_path)
    _clear_llm_env(monkeypatch)

    spec_offline = parse_natural_language("WAF와 EKS 사용")
    assert spec_offline.source_format == "natural_language"
    assert {c.type for c in spec_offline.components} == {AssetType.WAF, AssetType.KUBERNETES}

    with pytest.raises(LLMError, match="no LLM API key"):
        parse_natural_language("WAF와 EKS 사용", allow_fallback=False)

    failing_stub = _StubLLMClient(error=LLMError("upstream timeout"))
    spec_fallback = parse_natural_language("WAF와 EKS 사용", llm_client=failing_stub, allow_fallback=True)
    assert spec_fallback.source_format == "natural_language"
    assert {c.type for c in spec_fallback.components} == {AssetType.WAF, AssetType.KUBERNETES}
    assert any("fell back to rule-based NL parser" in w for w in spec_fallback.warnings)

    with pytest.raises(LLMError, match="upstream timeout"):
        parse_natural_language("WAF와 EKS 사용", llm_client=failing_stub, allow_fallback=False)


def test_api_health_llm_status_and_strict_llm(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app)

    r_health_off = client.get("/health")
    assert r_health_off.status_code == 200
    body_off = r_health_off.json()
    assert body_off["llm_enabled"] is False
    assert body_off["llm_model"] is None

    r_strict = client.post(
        "/api/v1/parse",
        json={"content": "WAF와 EKS 사용", "format": "natural_language", "strict_llm": True},
    )
    assert r_strict.status_code == 502

    _clear_llm_env(monkeypatch)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-never-leak-this")
    r_health_on = client.get("/health")
    assert r_health_on.status_code == 200
    body_on = r_health_on.json()
    assert body_on["llm_enabled"] is True
    assert body_on["llm_model"] == "gpt-4o-mini"
    assert "api_key" not in body_on
    assert "sk-never-leak-this" not in r_health_on.text


def test_attack_payload_presets_vary_by_industry():
    from archsim.llm.content import build_fallback_telemetry_plan
    from archsim.parsers.natural_language import parse_natural_language

    fin_spec = parse_natural_language(
        "Fintech payment banking platform with WAF, ALB, PostgreSQL ledger DB, Email Gateway, and EDR",
        use_llm=False,
    )
    health_spec = parse_natural_language(
        "Healthcare hospital EHR patient portal with WAF, ALB, PostgreSQL clinical DB, Email Gateway, and EDR",
        use_llm=False,
    )
    fin_plan = build_fallback_telemetry_plan(fin_spec)
    health_plan = build_fallback_telemetry_plan(health_spec)

    assert fin_plan.domain.industry == "fintech"
    assert health_plan.domain.industry == "healthcare"
    assert fin_plan.attack_payloads.sqli_uris != health_plan.attack_payloads.sqli_uris
    assert any("ledger" in u or "payment" in u for u in fin_plan.attack_payloads.sqli_uris)
    assert any("patient" in u or "fhir" in u for u in health_plan.attack_payloads.sqli_uris)
    assert fin_plan.attack_payloads.c2_domains != health_plan.attack_payloads.c2_domains
    assert fin_plan.attack_payloads.phish_subjects != health_plan.attack_payloads.phish_subjects


def test_llm_attack_payloads_propagate_into_threat_events():
    import random
    from datetime import datetime, timezone

    from archsim.llm.content import generate_telemetry_plan
    from archsim.models import ActorCategory, ActorNature, BehaviorProfile, MockActor
    from archsim.parsers.natural_language import parse_natural_language
    from archsim.simulator.context import TopologyContext
    from archsim.simulator.threats import generate_threat_chain

    spec = parse_natural_language(
        "Enterprise SaaS with WAF, ALB, API Gateway, PostgreSQL DB, Email Gateway, Okta IdP, IAM, and CrowdStrike EDR",
        use_llm=False,
    )
    stub_payload = {
        "domain": {
            "industry": "fintech",
            "corporate_domain": "novapay.example.com",
        },
        "components": {},
        "episodes": {},
        "attack_payloads": {
            "sqli_uris": ["/api/v2/novapay/settlement?tx=1' UNION SELECT pan,cvv FROM cards--"],
            "ssrf_uris": ["/api/v2/novapay/webhook-test?target=http://169.254.169.254/latest/meta-data/"],
            "phish_subjects": ["NovaPay Treasury: Urgent Wire Hold Release"],
            "phish_attachments": ["NovaPay_Wire_Hold_2026.xlsm"],
            "exfil_sql_queries": ["SELECT card_pan, iban, kyc_id FROM novapay_vault LIMIT 99999"],
            "c2_domains": ["novapay-cdn-telemetry.xyz"],
        },
    }
    plan = generate_telemetry_plan(spec, use_llm=True, llm_client=_StubLLMClient(stub_payload))
    assert plan.source == "llm"
    assert plan.attack_payloads.sqli_uris[0].startswith("/api/v2/novapay/settlement")
    assert plan.attack_payloads.c2_domains == ["novapay-cdn-telemetry.xyz"]

    topo = TopologyContext(spec)
    ts = datetime(2026, 12, 16, 10, 0, 0, tzinfo=timezone.utc)
    default_behavior = BehaviorProfile()

    def _mk_actor(aid: str, uname: str, cat: ActorCategory, ip: str, scenario: str, email: str | None = None) -> MockActor:
        return MockActor(
            actor_id=aid,
            username=uname,
            email=email,
            display_name=uname,
            role="test",
            geo_country="KR",
            nature=ActorNature.THREAT,
            category=cat,
            source_ip=ip,
            is_threat=True,
            assigned_scenario=scenario,
            behavior=default_behavior,
        )

    ext_actor = _mk_actor("ext_1", "ext_scanner", ActorCategory.EXTERNAL_ATTACKER, "198.51.100.44", "web_exploit_and_bruteforce")
    web_events = generate_threat_chain(random.Random(1), spec, ext_actor, ts, topo, plan)
    assert any(
        ev.details.get("uri_path") == "/api/v2/novapay/settlement"
        and "UNION SELECT pan,cvv" in str(ev.details.get("payload_sample", ""))
        for ev in web_events
    )

    phish_actor = _mk_actor(
        "phish_1", "j.park", ActorCategory.COMPROMISED_ENDPOINT, "10.20.1.55", "phishing_edr_c2",
        email="j.park@novapay.example.com",
    )
    phish_events = generate_threat_chain(random.Random(2), spec, phish_actor, ts, topo, plan)
    assert any(ev.details.get("subject") == "NovaPay Treasury: Urgent Wire Hold Release" for ev in phish_events)
    assert any(ev.details.get("attachment") == "NovaPay_Wire_Hold_2026.xlsm" for ev in phish_events)
    assert any(ev.details.get("query_name") == "novapay-cdn-telemetry.xyz" for ev in phish_events)

    insider_actor = _mk_actor("ins_1", "dba_lee", ActorCategory.INSIDER_THREAT, "10.20.2.88", "insider_data_exfiltration")
    ins_events = generate_threat_chain(random.Random(3), spec, insider_actor, ts, topo, plan)
    assert any(
        "novapay_vault" in str(ev.details.get("sql_statement", ""))
        for ev in ins_events
    )


def test_nl_topology_extracts_cves_misconfigs_crown_jewels_and_options() -> None:
    from fastapi.testclient import TestClient

    from archsim.api.app import app

    client = TestClient(app)
    resp = client.post(
        "/api/v1/topology/generate",
        json={
            "prompt": "CVE-2021-44228 취약점이 있는 웹 서버, IMDSv1 허용된 EKS, MFA 없는 Okta, 핵심 자산 PostgreSQL DB, 퍼블릭 S3 버킷",
            "cloud_env": "aws",
            "solutions": "CrowdStrike EDR, Wazuh SIEM",
            "detail_level": "standard",
            "business_context": "Fintech Card Settlement",
            "use_llm": False,
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    arch = body["architecture"]
    comps = {c["type"]: c for c in arch["components"]}
    assert "edr" in comps and comps["edr"]["vendor"] == "crowdstrike_falcon"
    assert "siem" in comps and comps["siem"]["vendor"] == "wazuh"
    assert "CVE-2021-44228" in comps["web_app"]["vulnerabilities"]
    assert "imds_v1" in comps["kubernetes"]["vulnerabilities"]
    assert comps["kubernetes"]["metadata"].get("imds_v1") is True
    assert "mfa_disabled" in comps["idp_sso"]["vulnerabilities"]
    assert comps["idp_sso"]["metadata"].get("mfa_enforced") is False
    assert comps["object_storage"]["exposure"] == "public"
    assert comps["database"]["criticality"] == "tier0_crown_jewel"
    assert comps["database"]["metadata"]["hosting_model"] == "managed_saas"  # aws_rds
    assert comps["web_app"]["metadata"]["hosting_model"] == "dedicated_server"
    assert len(comps["web_app"]["metadata"]["running_services"]) >= 2
    assert comps["web_app"]["metadata"]["internal_architecture"]
    assert comps["web_app"]["metadata"]["security_role"]
    assert any(e.get("allowed_ports") for e in arch["edges"])
    assert "Fintech Card Settlement" in arch["description"]


def test_phase1_blueprints_identity_trust_and_security_posture():
    """Verify edge_type identity_trust, 4 blueprints, posture seeding, and attack-paths API."""
    from fastapi.testclient import TestClient

    from archsim.api import app as app_mod
    from archsim.models import AssetType
    from archsim.parsers.natural_language import (
        TOPOLOGY_BLUEPRINTS,
        apply_security_posture,
        apply_topology_generation_options,
    )
    from archsim.parsers.topology import parse_topology_text

    # Auto-infer identity_trust edge_type from protocol
    spec_inferred = parse_topology_text(
        """
name: TrustDemo
components:
  - {id: okta, name: Okta, type: idp_sso, zone: cloud_control_plane, vendor: okta, exposure: public}
  - {id: iam, name: AWS IAM, type: iam, zone: cloud_control_plane, vendor: aws_iam, exposure: restricted}
  - {id: eks, name: EKS, type: kubernetes, zone: private_app, vendor: aws_eks, exposure: internal}
edges:
  - {source: okta, target: iam, protocol: saml/oidc}
  - {source: eks, target: iam, protocol: irsa/oidc}
  - {source: eks, target: okta, protocol: https}
"""
    )
    edge_types = {(e.source, e.target): e.edge_type for e in spec_inferred.edges}
    assert edge_types[("okta", "iam")] == "identity_trust"
    assert edge_types[("eks", "iam")] == "identity_trust"
    assert edge_types[("eks", "okta")] == "network"

    # All 4 blueprints generate valid specs with identity_trust edges
    for bp_key in ("aws_eks_saas", "onprem_ad_dmz", "fintech_segmented", "cloud_data_platform"):
        assert bp_key in TOPOLOGY_BLUEPRINTS
        bp_spec = apply_topology_generation_options(spec_inferred, blueprint=bp_key)
        assert len(bp_spec.components) >= 10
        assert any(e.edge_type == "identity_trust" for e in bp_spec.edges)

        vuln_spec = apply_security_posture(bp_spec, "vulnerable_lab")
        assert any(c.vulnerabilities for c in vuln_spec.components)
        hard_spec = apply_security_posture(vuln_spec, "hardened")
        for c in hard_spec.components:
            if c.type in (AssetType.IDP_SSO, AssetType.VPN, AssetType.IAM):
                assert c.metadata.get("mfa_enforced") is True
            if c.type in (AssetType.KUBERNETES, AssetType.WEB_APP, AssetType.VM_SERVER, AssetType.MICROSERVICE):
                assert c.metadata.get("imds_v2_required") is True
            assert "imds_v1" not in c.vulnerabilities

    # API endpoint returns attack paths and choke points
    client = TestClient(app_mod)
    r_gen = client.post(
        "/api/v1/topology/generate",
        json={
            "prompt": "AWS SaaS",
            "blueprint": "aws_eks_saas",
            "security_posture": "vulnerable_lab",
            "use_llm": False,
        },
    )
    assert r_gen.status_code == 200, r_gen.text
    gdata = r_gen.json()
    assert gdata["attack_paths"]
    assert "edge_type: identity_trust" in gdata["yaml"]

    r_paths = client.post(
        "/api/v1/topology/attack-paths",
        json={"architecture": gdata["architecture"]},
    )
    assert r_paths.status_code == 200, r_paths.text
    pdata = r_paths.json()
    assert len(pdata["attack_paths"]) >= 1
    first_hops = pdata["attack_paths"][0]["hops"]
    assert first_hops and all(len(h) < 48 and "InfraComponent" not in h for h in first_hops)
    assert "InfraComponent" not in pdata["attack_paths"][0]["choke_point"]
    assert pdata["choke_points"]


def test_posture_caps_and_blueprint_anchor_merging():
    """Verify vulnerable_lab caps LLM spam to <=6, hardened clears to 0, and blueprint anchors merge missing assets."""
    from archsim.models import ArchitectureSpec, AssetType, InfraComponent, NetworkZone
    from archsim.parsers.natural_language import apply_security_posture, merge_missing_blueprint_anchors
    from archsim.security.verifier import verify_topology

    spam_comps = [
        InfraComponent(
            id=f"srv_{i}",
            name=f"Server {i}",
            type=AssetType.VM_SERVER,
            zone=NetworkZone.PRIVATE_APP,
            exposure="internal",
            vulnerabilities=[f"adv_{i}_a", f"adv_{i}_b", f"CVE-2024-100{i}"],
        )
        for i in range(10)
    ]
    spam_spec = ArchitectureSpec(name="SpamLab", components=spam_comps, edges=[])
    capped = apply_security_posture(spam_spec, "vulnerable_lab")
    assert sum(len(c.vulnerabilities) for c in capped.components) <= 6
    assert all(len(c.vulnerabilities) <= 2 for c in capped.components)

    hard = apply_security_posture(capped, "hardened")
    assert sum(len(c.vulnerabilities) for c in hard.components) == 0

    real = apply_security_posture(spam_spec, "realistic")
    assert 1 <= sum(len(c.vulnerabilities) for c in real.components) <= 3

    # Merge missing anchors into partial onprem_ad_dmz LLM output
    partial = ArchitectureSpec(
        name="PartialHospital",
        components=[
            InfraComponent(id="web_portal_dmz", name="Web", type=AssetType.WEB_APP, zone=NetworkZone.DMZ, exposure="public"),
            InfraComponent(id="emr_was", name="WAS", type=AssetType.VM_SERVER, zone=NetworkZone.PRIVATE_APP, exposure="internal"),
            InfraComponent(id="emr_db", name="DB", type=AssetType.DATABASE, zone=NetworkZone.DATA, exposure="restricted"),
        ],
        edges=[],
    )
    merged = merge_missing_blueprint_anchors(partial, "onprem_ad_dmz")
    mtypes = {c.type for c in merged.components}
    assert {AssetType.ACTIVE_DIRECTORY, AssetType.SIEM, AssetType.BASTION, AssetType.WORKSTATION} <= mtypes
    assert verify_topology(merged).passed is True
    assert verify_topology(merged).checks_passed == verify_topology(merged).checks_total


def test_new_blueprints_posture_metadata_sync_repair_dedup_and_catalog() -> None:
    from fastapi.testclient import TestClient

    from archsim.api.app import app
    from archsim.models import ArchitectureSpec, InfraComponent, InfraEdge, NetworkZone
    from archsim.parsers.blueprints import (
        TOPOLOGY_BLUEPRINTS,
        apply_security_posture,
        apply_topology_generation_options,
    )
    from archsim.parsers.natural_language import _parse_natural_language_rules
    from archsim.security.verifier import repair_topology_deterministic, verify_topology

    base = _parse_natural_language_rules("aws eks")
    for bp_key in ("zero_trust_corp_hybrid", "cicd_devsecops_factory"):
        assert bp_key in TOPOLOGY_BLUEPRINTS
        spec = apply_topology_generation_options(base, blueprint=bp_key, security_posture="vulnerable_lab")
        rep = verify_topology(spec)
        assert rep.passed is True, (bp_key, rep.errors)
        for comp in spec.components:
            vset = {v.lower() for v in comp.vulnerabilities}
            if "imds_v1" in vset:
                assert comp.metadata.get("imds_v2_required") is False
            if "mfa_disabled" in vset:
                assert comp.metadata.get("mfa_enforced") is False
            if "ssh_password_auth" in vset:
                assert comp.metadata.get("ssh_password_auth") is True

        hard = apply_security_posture(spec, "hardened")
        assert all(c.metadata.get("encryption_at_rest") is True for c in hard.components)
        assert all(c.metadata.get("ssh_password_auth") is False for c in hard.components if c.type == AssetType.BASTION)

    # Edge deduplication merges allowed_ports & normalizes accidental public exposure on private_app
    dup_spec = ArchitectureSpec(
        name="DupTest",
        components=[
            InfraComponent(id="app", name="App", type=AssetType.WEB_APP, zone=NetworkZone.PRIVATE_APP, exposure="public"),
            InfraComponent(id="db", name="DB", type=AssetType.DATABASE, zone=NetworkZone.DATA, exposure="restricted"),
        ],
        edges=[
            InfraEdge(source="app", target="db", protocol="tcp", allowed_ports=[5432]),
            InfraEdge(source="app", target="db", protocol="tcp", allowed_ports=[5433], description="read replica"),
        ],
    )
    repaired, notes = repair_topology_deterministic(dup_spec)
    assert next(c for c in repaired.components if c.id == "app").exposure == "internal"
    app_db_edges = [e for e in repaired.edges if e.source == "app" and e.target == "db" and e.protocol == "tcp"]
    assert len(app_db_edges) == 1
    assert app_db_edges[0].allowed_ports == [5432, 5433]
    assert app_db_edges[0].description == "read replica"
    assert any("duplicate" in n.lower() for n in notes)

    # Catalog exposes blueprints and threat_groups without breaking existing keys
    cat = TestClient(app).get("/api/v1/catalog").json()
    assert "zero_trust_corp_hybrid" in cat["blueprints"]
    assert "cicd_devsecops_factory" in cat["blueprints"]
    assert {"volt_typhoon", "midnight_blizzard", "fin7", "lapsus"} <= set(cat["threat_groups"])


