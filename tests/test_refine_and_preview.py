from __future__ import annotations

import importlib
import json
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from archsim.llm.client import LLMConfig, LLMError
from archsim.llm.guardrails import has_leak_marker
from archsim.simulator.dsl import load_custom_scenarios_yaml

app_mod = importlib.import_module("archsim.api.app")
refine_mod = importlib.import_module("archsim.api.routes.refine")

BASE_TOPO = """\
name: FintechDemo
description: Sample payment stack
environments:
  - production
components:
  - id: edge-waf
    name: Edge WAF
    type: waf
    zone: dmz
    vendor: aws_waf
    exposure: public
  - id: api-gw
    name: API Gateway
    type: api_gateway
    zone: dmz
    vendor: aws_apigw
    exposure: public
  - id: app-eks
    name: Payment EKS
    type: kubernetes
    zone: private_app
    vendor: aws_eks
    exposure: internal
    vulnerabilities:
      - imds_v1
  - id: prod-db
    name: Core DB
    type: database
    zone: data
    vendor: postgresql
    exposure: restricted
  - id: prod-s3
    name: Audit Bucket
    type: object_storage
    zone: data
    vendor: aws_s3
    exposure: restricted
  - id: okta-sso
    name: Okta SSO
    type: idp_sso
    zone: cloud_control_plane
    vendor: okta
    exposure: internal
  - id: corp-edr
    name: CrowdStrike EDR
    type: edr
    zone: corporate
    vendor: crowdstrike
    exposure: internal
edges:
  - source: edge-waf
    target: api-gw
    protocol: https
  - source: api-gw
    target: app-eks
    protocol: https
  - source: app-eks
    target: prod-db
    protocol: tcp
"""

BASE_SCENARIO_YAML = """\
scenarios:
  - id: api_to_db_exfil
    name: API Exploit to DB Exfil
    description: External attacker pivots from API gateway to PostgreSQL and S3.
    actor_category: external_attacker
    required_any_assets:
      - api_gateway
      - database
    steps:
      - log_source: http_access
        mitre_tactic: Initial Access
        mitre_technique: T1190
        event_type: api_exploit_probe
        action: http_post
        outcome: success
        severity: medium
        delay_seconds: 20
        target_component: api-gw
        preferred_asset_types: [api_gateway, web_app]
      - log_source: db_audit
        mitre_tactic: Collection
        mitre_technique: T1005
        event_type: bulk_db_select
        action: query_records
        outcome: alert
        severity: high
        delay_seconds: 40
        target_component: prod-db
        preferred_asset_types: [database]
"""


def test_topology_refine_offline_rules_add_port_harden_remove():
    client = TestClient(app_mod.app)

    r_add = client.post(
        "/api/v1/topology/refine",
        json={
            "content": BASE_TOPO,
            "format": "topology",
            "instruction": "Redis 캐시 추가하고 DB 앞단 포트 5432만 열어줘. IMDSv2 적용하고 prod-db는 핵심 자산(crown jewel) 지정, CVE-2024-1234 반영.",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_add.status_code == 200, r_add.text
    d = r_add.json()
    assert d["used_llm"] is False
    comps = {c["id"]: c for c in d["architecture"]["components"]}
    assert any(c["type"] == "cache" for c in comps.values())
    assert comps["prod-db"]["criticality"] == "tier0_crown_jewel"
    assert comps["app-eks"]["metadata"].get("imds_v2_required") is True
    assert "imds_v1" not in comps["app-eks"]["vulnerabilities"]
    assert "CVE-2024-1234" in comps["prod-db"]["vulnerabilities"]
    db_edges = [e for e in d["architecture"]["edges"] if e["target"] == "prod-db"]
    assert db_edges and db_edges[0]["allowed_ports"] == [5432]
    redis_edges = [e for e in d["architecture"]["edges"] if "redis" in e["target"]]
    assert redis_edges and redis_edges[0]["allowed_ports"] == [6379]
    assert d["diff"]["added_components"]
    assert "components:" in d["yaml"]
    assert d["verification"]["checks_total"] >= 1

    r_combo = client.post(
        "/api/v1/topology/refine",
        json={
            "content": BASE_TOPO,
            "format": "topology",
            "instruction": "edge-waf 제거하고 Redis 캐시 추가해줘",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_combo.status_code == 200, r_combo.text
    combo_diff = r_combo.json()["diff"]
    assert combo_diff["removed_components"] == ["edge-waf"]
    assert combo_diff["added_components"] == ["redis-cache"]

    r_multi = client.post(
        "/api/v1/topology/refine",
        json={
            "content": BASE_TOPO,
            "format": "topology",
            "instruction": "DB 포트 5432, 5433만 허용해줘",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_multi.status_code == 200, r_multi.text
    m_db_edges = [e for e in r_multi.json()["architecture"]["edges"] if e["target"] == "prod-db"]
    assert m_db_edges and m_db_edges[0]["allowed_ports"] == [5432, 5433]

    r_rem = client.post(
        "/api/v1/topology/refine",
        json={
            "content": BASE_TOPO,
            "format": "topology",
            "instruction": "remove edge-waf",
            "use_llm": False,
            "lang": "en",
        },
    )
    assert r_rem.status_code == 200, r_rem.text
    rem_d = r_rem.json()
    assert "edge-waf" in rem_d["diff"]["removed_components"]
    assert all(e["source"] != "edge-waf" and e["target"] != "edge-waf" for e in rem_d["architecture"]["edges"])

    r_mfa = client.post(
        "/api/v1/topology/refine",
        json={
            "content": BASE_TOPO,
            "format": "topology",
            "instruction": "mfa 비활성화하고 imdsv1 허용",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_mfa.status_code == 200
    mfa_comps = {c["id"]: c for c in r_mfa.json()["architecture"]["components"]}
    assert mfa_comps["okta-sso"]["metadata"].get("mfa_enforced") is False
    assert "mfa_disabled" in mfa_comps["okta-sso"]["vulnerabilities"]
    assert "imds_v1" in mfa_comps["app-eks"]["vulnerabilities"]


def test_topology_refine_llm_mock_and_strict_fallback(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app_mod.app)
    fake_cfg = LLMConfig(api_key="test-key", base_url="http://localhost:9999/v1", model="fake-model")
    monkeypatch.setattr(refine_mod.LLMConfig, "from_env", classmethod(lambda cls: fake_cfg))

    class _OkClient:
        def __init__(self, _cfg: LLMConfig):
            pass

        def complete_json(self, _sys: str, _usr: str) -> dict[str, Any]:
            parsed = yaml.safe_load(BASE_TOPO)
            parsed["components"].append(
                {
                    "id": "vault-secrets",
                    "name": "HashiCorp Vault",
                    "type": "secrets_manager",
                    "zone": "data",
                    "vendor": "hashicorp_vault",
                    "exposure": "restricted",
                }
            )
            return {"topology": parsed, "diff_summary": "Added HashiCorp Vault"}

    monkeypatch.setattr(refine_mod, "OpenAICompatibleLLMClient", _OkClient)
    r_ok = client.post(
        "/api/v1/topology/refine",
        json={"content": BASE_TOPO, "format": "topology", "instruction": "Add Vault", "use_llm": True},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["used_llm"] is True
    assert "vault-secrets" in r_ok.json()["diff"]["added_components"]

    class _FailClient:
        def __init__(self, _cfg: LLMConfig):
            pass

        def complete_json(self, _sys: str, _usr: str) -> dict[str, Any]:
            raise LLMError("upstream down")

    monkeypatch.setattr(refine_mod, "OpenAICompatibleLLMClient", _FailClient)
    r_strict = client.post(
        "/api/v1/topology/refine",
        json={"content": BASE_TOPO, "format": "topology", "instruction": "Add Redis", "use_llm": True, "strict_llm": True},
    )
    assert r_strict.status_code == 502

    r_fb = client.post(
        "/api/v1/topology/refine",
        json={"content": BASE_TOPO, "format": "topology", "instruction": "Add Redis", "use_llm": True, "strict_llm": False},
    )
    assert r_fb.status_code == 200
    assert r_fb.json()["used_llm"] is False
    assert r_fb.json()["llm_warnings"]


def test_scenarios_refine_offline_and_llm(monkeypatch: pytest.MonkeyPatch):
    client = TestClient(app_mod.app)

    r_edr = client.post(
        "/api/v1/scenarios/refine",
        json={
            "yaml_content": BASE_SCENARIO_YAML,
            "instruction": "EDR 탐지 회피 단계 추가하고 마지막에 S3 유출로 바꿔줘. 은밀하게 진행",
            "content": BASE_TOPO,
            "format": "topology",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_edr.status_code == 200, r_edr.text
    d = r_edr.json()
    assert d["used_llm"] is False
    assert d["step_count_after"] == 3
    sc = d["scenarios"][0]
    techs = [s["mitre_technique"] for s in sc["steps"]]
    assert "T1562.001" in techs
    assert "T1537" in techs
    assert load_custom_scenarios_yaml(d["yaml"])

    r_more = client.post(
        "/api/v1/scenarios/refine",
        json={
            "yaml_content": BASE_SCENARIO_YAML,
            "instruction": "1단계 삭제하고 DNS 터널링, 랜섬웨어 암호화, 측면 이동 추가, 빠르게",
            "content": BASE_TOPO,
            "format": "topology",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_more.status_code == 200, r_more.text
    techs_more = [s["mitre_technique"] for s in r_more.json()["scenarios"][0]["steps"]]
    assert "T1190" not in techs_more
    assert {"T1048.003", "T1486", "T1021"} <= set(techs_more)

    fake_cfg = LLMConfig(api_key="test-key", base_url="http://localhost:9999/v1", model="fake-model")
    monkeypatch.setattr(refine_mod.LLMConfig, "from_env", classmethod(lambda cls: fake_cfg))

    class _ScClient:
        def __init__(self, _cfg: LLMConfig):
            pass

        def complete_json(self, _sys: str, _usr: str) -> dict[str, Any]:
            loaded = load_custom_scenarios_yaml(BASE_SCENARIO_YAML)
            sc_obj = next(iter(loaded.values())).model_dump(mode="json")
            sc_obj["steps"].append(
                {
                    "log_source": "storage_access",
                    "mitre_tactic": "Exfiltration",
                    "mitre_technique": "T1537",
                    "event_type": "s3_bulk_download",
                    "action": "get_object",
                    "outcome": "alert",
                    "severity": "critical",
                    "delay_seconds": 30,
                    "target_component": "prod-s3",
                    "preferred_asset_types": ["object_storage"],
                }
            )
            return {"scenarios": [sc_obj], "diff_summary": "Added S3 bulk download"}

    monkeypatch.setattr(refine_mod, "OpenAICompatibleLLMClient", _ScClient)
    r_llm = client.post(
        "/api/v1/scenarios/refine",
        json={
            "yaml_content": BASE_SCENARIO_YAML,
            "instruction": "Add S3 exfil",
            "content": BASE_TOPO,
            "format": "topology",
            "use_llm": True,
        },
    )
    assert r_llm.status_code == 200
    assert r_llm.json()["used_llm"] is True
    assert r_llm.json()["step_count_after"] == 3


def test_scenario_compatibility_and_auto_remap():
    client = TestClient(app_mod.app)

    r_ok = client.post(
        "/api/v1/scenarios/compatibility",
        json={"yaml_content": BASE_SCENARIO_YAML, "content": BASE_TOPO, "format": "topology", "lang": "ko"},
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["compatible"] is True
    assert r_ok.json()["score"] == 100
    assert r_ok.json()["auto_remapped_yaml"] is None

    minimal_topo = """\
name: MinimalWebOnly
components:
  - id: frontend-web
    type: web_app
    zone: dmz
    exposure: public
  - id: audit-bucket
    type: object_storage
    zone: data
    exposure: restricted
"""
    r_mis = client.post(
        "/api/v1/scenarios/compatibility",
        json={"yaml_content": BASE_SCENARIO_YAML, "content": minimal_topo, "format": "topology", "lang": "ko"},
    )
    assert r_mis.status_code == 200, r_mis.text
    mis = r_mis.json()
    assert mis["compatible"] is False
    assert mis["score"] < 100
    assert "api-gw" in mis["missing_components"]
    assert "prod-db" in mis["missing_components"]
    assert "db_audit" in mis["missing_log_sources"]
    assert mis["auto_remapped_yaml"]
    remapped = load_custom_scenarios_yaml(mis["auto_remapped_yaml"])
    assert remapped

    r_recheck = client.post(
        "/api/v1/scenarios/compatibility",
        json={"yaml_content": mis["auto_remapped_yaml"], "content": minimal_topo, "format": "topology", "lang": "ko"},
    )
    assert r_recheck.status_code == 200
    assert r_recheck.json()["compatible"] is True
    assert r_recheck.json()["score"] == 100


@pytest.mark.parametrize(
    "fmt",
    ["json", "wazuh", "windows_event", "nginx", "firewall", "ocsf", "syslog", "cef", "wazuh_raw"],
)
def test_export_preview_all_formats_and_zero_leak(fmt: str):
    client = TestClient(app_mod.app)
    r = client.post(
        "/api/v1/export/preview",
        json={
            "content": BASE_TOPO,
            "format": "topology",
            "export_format": fmt,
            "strip_labels": True,
            "sample_count": 3,
            "use_llm": False,
        },
    )
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["format"] == fmt
    assert d["strip_labels"] is True
    assert 1 <= d["sample_count"] <= 3
    assert len(d["samples"]) == d["sample_count"]
    assert d["preview_text"].strip()
    assert d["extension"].startswith(".")

    if fmt in ("json", "wazuh", "windows_event", "ocsf"):
        for s in d["samples"]:
            parsed = json.loads(s)
            assert isinstance(parsed, dict)
            assert "labels" not in parsed
            assert "archsim_ground_truth" not in parsed
    assert not has_leak_marker(d["preview_text"])


def test_auto_adapted_scenario_simulates_and_passes_verifier_on_k8s():
    from pathlib import Path

    examples_dir = Path(__file__).resolve().parent.parent / "examples"
    ent_yaml = (examples_dir / "enterprise_saas.yaml").read_text(encoding="utf-8")
    k8s_yaml = (examples_dir / "k8s_workloads.yaml").read_text(encoding="utf-8")
    client = TestClient(app_mod.app)

    r_comp = client.post(
        "/api/v1/scenarios/compile",
        json={
            "prompt": "External attacker exploits web API and dumps database records",
            "content": ent_yaml,
            "format": "topology",
            "num_candidates": 1,
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_comp.status_code == 200, r_comp.text
    sc_id = r_comp.json()["scenarios"][0]["id"]

    r_ref = client.post(
        "/api/v1/scenarios/refine",
        json={
            "yaml_content": r_comp.json()["yaml"],
            "instruction": "EDR 탐지 회피 추가하고 마지막에 S3 유출로 바꿔줘. 은밀하게",
            "content": ent_yaml,
            "format": "topology",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_ref.status_code == 200, r_ref.text
    techs = [s["mitre_technique"] for s in r_ref.json()["scenarios"][0]["steps"]]
    assert "T1562.001" in techs and "T1537" in techs
    assert techs.index("T1562.001") < techs.index("T1537"), f"Wrong kill-chain order: {techs}"

    r_compat = client.post(
        "/api/v1/scenarios/compatibility",
        json={"yaml_content": r_ref.json()["yaml"], "content": k8s_yaml, "format": "kubernetes", "lang": "ko"},
    )
    assert r_compat.status_code == 200, r_compat.text
    compat = r_compat.json()
    assert compat["compatible"] is False
    adapted_yaml = compat["auto_remapped_yaml"]
    assert adapted_yaml

    r_recheck = client.post(
        "/api/v1/scenarios/compatibility",
        json={"yaml_content": adapted_yaml, "content": k8s_yaml, "format": "kubernetes", "lang": "ko"},
    )
    assert r_recheck.status_code == 200
    assert r_recheck.json()["compatible"] is True
    assert r_recheck.json()["score"] == 100

    r_sim = client.post(
        "/api/v1/simulate",
        json={
            "content": k8s_yaml,
            "format": "kubernetes",
            "scale": {
                "preset": "tiny",
                "threat_ratio": 0.2,
                "attack_scenarios": [sc_id],
                "events_per_actor": 2,
                "seed": 42,
            },
            "custom_scenarios_yaml": adapted_yaml,
            "use_llm": False,
            "include_architecture": True,
        },
    )
    assert r_sim.status_code == 200, r_sim.text
    sim_data = r_sim.json()
    assert sim_data["summary"]["malicious_events"] > 0
    assert sim_data["verification"]["topology"]["passed"] is True
    assert sim_data["verification"]["attack_chains"]["passed"] is True, sim_data["verification"]["attack_chains"]["errors"]


def test_topology_refine_zone_exposure_and_edge_connect():
    client = TestClient(app_mod.app)
    r = client.post(
        "/api/v1/topology/refine",
        json={
            "content": BASE_TOPO,
            "format": "topology",
            "instruction": "prod-db exposure를 restricted로 변경하고, app-eks를 dmz로 옮기고, api-gw와 prod-db를 연결해줘",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r.status_code == 200, r.text
    arch = r.json()["architecture"]
    by_id = {c["id"]: c for c in arch["components"]}
    assert by_id["prod-db"]["exposure"] == "restricted"
    assert by_id["app-eks"]["zone"] == "dmz"
    assert any(e["source"] == "api-gw" and e["target"] == "prod-db" for e in arch["edges"])
    body = r.json()
    assert "threat_model" in body and isinstance(body["threat_model"].get("zero_trust_score"), (int, float))
    assert "attack_paths" in body and isinstance(body["attack_paths"], list)
    assert "choke_points" in body and isinstance(body["choke_points"], list)


def test_topology_refine_posture_and_scenario_refine_verification_payload():
    client = TestClient(app_mod.app)
    r_hard = client.post(
        "/api/v1/topology/refine",
        json={
            "content": BASE_TOPO,
            "format": "topology",
            "instruction": "전체 보안 posture를 hardened(하드닝)으로 적용해줘",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_hard.status_code == 200, r_hard.text
    hard_comps = r_hard.json()["architecture"]["components"]
    assert all(len(c["vulnerabilities"]) == 0 for c in hard_comps)

    r_sc = client.post(
        "/api/v1/scenarios/refine",
        json={
            "yaml_content": BASE_SCENARIO_YAML,
            "content": BASE_TOPO,
            "format": "topology",
            "instruction": "S3 유출 단계를 추가해줘",
            "use_llm": False,
            "lang": "ko",
        },
    )
    assert r_sc.status_code == 200, r_sc.text
    sc_body = r_sc.json()
    assert "verification" in sc_body and "passed" in sc_body["verification"]
    assert "score" in sc_body and isinstance(sc_body["score"].get("total"), (int, float))
    assert "detection_coverage" in sc_body
    assert "threat_frameworks" in sc_body and "diamond_model" in sc_body["threat_frameworks"]


def test_bundle_ab_strict_llm_posture_and_yaml_compile_verify(monkeypatch):
    from archsim.llm.client import LLMConfig
    from archsim.parsers.natural_language import _parse_natural_language_rules, apply_security_posture
    from archsim.simulator.dsl import _summarize_security_posture_controls

    # 1. Canonical posture keys flow end-to-end
    spec = _parse_natural_language_rules("AWS EKS, Okta SSO, VPN, RDS, S3, IAM")
    hard = apply_security_posture(spec, "hardened")
    summary = _summarize_security_posture_controls(hard)
    assert any(row["controls"].get("imds_v2_required") is True for row in summary)
    assert any(row["controls"].get("mfa_enforced") is True for row in summary)

    # 2. strict_llm=True returns HTTP 502 when no LLM is configured
    monkeypatch.setattr(LLMConfig, "from_env", classmethod(lambda cls: None))
    client = TestClient(app_mod.app)
    r_topo_strict = client.post(
        "/api/v1/topology/refine",
        json={"content": BASE_TOPO, "format": "topology", "instruction": "Add Redis cache", "use_llm": True, "strict_llm": True},
    )
    assert r_topo_strict.status_code == 502
    r_sc_strict = client.post(
        "/api/v1/scenarios/refine",
        json={"yaml_content": BASE_SCENARIO_YAML, "content": BASE_TOPO, "instruction": "Add S3 step", "use_llm": True, "strict_llm": True},
    )
    assert r_sc_strict.status_code == 502

    # 3. YAML-only compile returns verification & best_score, normalize_steps fills movement fields
    bare_yaml = """
scenarios:
  - id: bare_compile
    name: Bare Compile
    actor_category: external_attacker
    steps:
      - target_component: edge-waf
        log_source: waf
        mitre_tactic: Initial Access
        mitre_technique: T1190
        event_type: waf_probe
        action: exploit
        outcome: alert
        severity: high
        delay_seconds: 0
"""
    r_comp = client.post(
        "/api/v1/scenarios/compile",
        json={"yaml_content": bare_yaml, "content": BASE_TOPO, "normalize_steps": True, "use_llm": False},
    )
    assert r_comp.status_code == 200, r_comp.text
    cbody = r_comp.json()
    assert "verification" in cbody and "passed" in cbody["verification"]
    assert "best_score" in cbody and isinstance(cbody["best_score"].get("total"), (int, float))
    assert cbody["scenarios"][0]["steps"][0]["movement_vector"]

