from __future__ import annotations

import importlib
import json
import time
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from archsim.llm.client import LLMConfig, LLMError
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    LogSourceType,
    NetworkZone,
)
from archsim.parsers import detect_format, parse_architecture_path, parse_architecture_text
from archsim.simulator.dsl import (
    _sanitize_llm_scenario_payload,
    build_fallback_custom_scenario,
    load_custom_scenarios_yaml,
)


def test_parsers_detect_format_and_directory_modes(tmp_path: Path) -> None:
    assert detect_format("anything", filename="infra/main.tf") == "terraform"
    assert detect_format("anything", filename="infra/main.hcl") == "terraform"
    assert detect_format("anything", filename="infra/stack.tf.json") == "terraform"
    assert detect_format("anything", filename="docker-compose.prod.yml") == "docker_compose"
    assert detect_format("anything", filename="notes.md") == "natural_language"

    tf_json_obj = {"resource": {"aws_s3_bucket": {"logs": {"bucket": "logs"}}}}
    assert detect_format(json.dumps(tf_json_obj)) == "terraform"
    k8s_json_obj = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "api"}}
    assert detect_format(json.dumps(k8s_json_obj)) == "kubernetes"
    dc_json_obj = {"services": {"web": {"image": "nginx:1.25"}}}
    assert detect_format(json.dumps(dc_json_obj)) == "docker_compose"
    topo_json_obj = {"name": "Mini", "components": [{"id": "web", "type": "web_app"}]}
    assert detect_format(json.dumps(topo_json_obj)) == "topology"
    assert detect_format("{not valid json") == "natural_language"
    assert detect_format("a: [1, 2\nb: {") == "natural_language"

    with pytest.raises(ValueError):
        parse_architecture_text("   ")
    with pytest.raises(ValueError):
        parse_architecture_text("hello", fmt="bogus")  # type: ignore[arg-type]

    # Single .tf.json directory
    d_tf1 = tmp_path / "tf_single"
    d_tf1.mkdir()
    (d_tf1 / "a.tf.json").write_text(json.dumps(tf_json_obj), encoding="utf-8")
    spec_tf1 = parse_architecture_path(d_tf1)
    assert any(c.type == AssetType.OBJECT_STORAGE for c in spec_tf1.components)

    # Multi .tf.json directory merge (dicts & lists)
    d_tf2 = tmp_path / "tf_multi"
    d_tf2.mkdir()
    (d_tf2 / "01.tf.json").write_text(
        json.dumps({"resource": [{"aws_s3_bucket": {"b1": {"bucket": "b1"}}}], "variable": {"env": {"default": "prod"}}}),
        encoding="utf-8",
    )
    (d_tf2 / "02.tf.json").write_text(
        json.dumps({"resource": [{"aws_db_instance": {"db1": {"identifier": "main"}}}], "variable": {"tier": {"default": "gold"}}}),
        encoding="utf-8",
    )
    spec_tf2 = parse_architecture_path(d_tf2)
    types_tf2 = {c.type for c in spec_tf2.components}
    assert AssetType.OBJECT_STORAGE in types_tf2 and AssetType.DATABASE in types_tf2

    # Docker compose directory
    d_dc = tmp_path / "dc_dir"
    d_dc.mkdir()
    (d_dc / "docker-compose.yml").write_text("services:\n  web:\n    image: nginx:1.25\n    ports: ['80:80']\n", encoding="utf-8")
    spec_dc = parse_architecture_path(d_dc)
    assert len(spec_dc.components) >= 1

    # Multi-file topology directory (components + edges + connections)
    d_topo = tmp_path / "topo_dir"
    d_topo.mkdir()
    (d_topo / "01_edge.yaml").write_text(
        "components:\n  - id: waf\n    type: waf\nedges:\n  - source: waf\n    target: app\n",
        encoding="utf-8",
    )
    (d_topo / "02_app.yml").write_text(
        "components:\n  - id: app\n    type: web_app\n  - id: db\n    type: database\nconnections:\n  - source: app\n    target: db\n",
        encoding="utf-8",
    )
    spec_topo = parse_architecture_path(d_topo, fmt="topology")
    assert {c.id for c in spec_topo.components} >= {"waf", "app", "db"}
    assert any(e.source == "app" and e.target == "db" for e in spec_topo.edges)

    # K8s directory skips docker-compose.yml
    d_k8s = tmp_path / "k8s_dir"
    d_k8s.mkdir()
    (d_k8s / "docker-compose.yml").write_text("services:\n  ignored:\n    image: busybox\n", encoding="utf-8")
    (d_k8s / "deploy.yaml").write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: billing\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          image: nginx:1.25\n",
        encoding="utf-8",
    )
    spec_k8s = parse_architecture_path(d_k8s, fmt="kubernetes")
    assert len(spec_k8s.components) >= 1

    # Empty directory raises FileNotFoundError
    d_empty = tmp_path / "empty_dir"
    d_empty.mkdir()
    with pytest.raises(FileNotFoundError):
        parse_architecture_path(d_empty)


def test_dsl_fallback_entry_prepend_and_llm_payload_sanitization() -> None:
    idp_db_spec = ArchitectureSpec(
        name="IdP+DB",
        components=[
            InfraComponent(
                id="okta_sso",
                name="Okta",
                type=AssetType.IDP_SSO,
                zone=NetworkZone.CLOUD_CONTROL_PLANE,
                exposure="public",
                log_sources=[LogSourceType.IDP_AUTH],
            ),
            InfraComponent(
                id="internal_svc",
                name="Internal Svc",
                type=AssetType.MICROSERVICE,
                zone=NetworkZone.PRIVATE_APP,
                exposure="internal",
                log_sources=[LogSourceType.HTTP_ACCESS],
            ),
            InfraComponent(
                id="core_db",
                name="Core DB",
                type=AssetType.DATABASE,
                zone=NetworkZone.DATA,
                exposure="restricted",
                log_sources=[LogSourceType.DB_AUDIT],
            ),
        ],
        detected_log_sources=[LogSourceType.IDP_AUTH, LogSourceType.HTTP_ACCESS, LogSourceType.DB_AUDIT],
    )
    sc_idp = build_fallback_custom_scenario("외부 공격자가 데이터베이스를 유출", idp_db_spec)
    assert sc_idp.actor_category == ActorCategory.EXTERNAL_ATTACKER
    assert sc_idp.steps[0].log_source == LogSourceType.IDP_AUTH

    http_db_spec = ArchitectureSpec(
        name="HTTP+DB",
        components=[
            InfraComponent(
                id="internal_svc",
                name="Internal Svc",
                type=AssetType.MICROSERVICE,
                zone=NetworkZone.PRIVATE_APP,
                exposure="internal",
                log_sources=[LogSourceType.HTTP_ACCESS],
            ),
            InfraComponent(
                id="core_db",
                name="Core DB",
                type=AssetType.DATABASE,
                zone=NetworkZone.DATA,
                exposure="restricted",
                log_sources=[LogSourceType.DB_AUDIT],
            ),
        ],
        detected_log_sources=[LogSourceType.HTTP_ACCESS, LogSourceType.DB_AUDIT],
    )
    sc_http = build_fallback_custom_scenario("외부 공격자가 데이터베이스를 유출", http_db_spec)
    assert sc_http.actor_category == ActorCategory.EXTERNAL_ATTACKER
    assert sc_http.steps[0].event_type == "custom_perimeter_entry"
    assert sc_http.steps[0].log_source == LogSourceType.HTTP_ACCESS

    # Sanitizer edge cases
    assert _sanitize_llm_scenario_payload("not-a-dict", sc_http) == sc_http
    san = _sanitize_llm_scenario_payload(
        {
            "id": "malicious_archsim_attack",
            "name": "evil\nnewline",
            "description": "bad\nline",
            "actor_category": "invalid_cat",
            "required_any_assets": ["database", "nonexistent_asset"],
            "steps": [
                "not-a-dict",
                {"bad": "schema"},
                {
                    "target_component": "missing_comp",
                    "log_source": "db_audit",
                    "mitre_tactic": "Collection",
                    "mitre_technique": "T1005",
                    "event_type": "bulk_select_dump",
                    "action": "select",
                    "outcome": "alert",
                    "severity": "high",
                    "delay_seconds": 30,
                    "details": {"tags": ["normal_tag"]},
                },
                {
                    "target_component": "core_db",
                    "log_source": "k8s_audit",
                    "mitre_tactic": "Execution",
                    "mitre_technique": "T1609",
                    "event_type": "pod_exec",
                    "action": "exec",
                    "outcome": "alert",
                    "severity": "high",
                    "delay_seconds": 30,
                },
                {
                    "target_component": "core_db",
                    "log_source": "db_audit",
                    "mitre_tactic": "Collection",
                    "mitre_technique": "T1005",
                    "event_type": "ok_event",
                    "action": "select",
                    "outcome": "alert",
                    "severity": "high",
                    "delay_seconds": 30,
                    "details": {"tags": ["threat_actor_leak"]},
                },
            ],
        },
        sc_http,
        allowed_log_sources={LogSourceType.DB_AUDIT, LogSourceType.HTTP_ACCESS},
        valid_component_ids={"web_gw", "core_db"},
    )
    assert san.id == sc_http.id
    assert san.actor_category == sc_http.actor_category
    assert len(san.steps) == 1 and san.steps[0].target_component is None

    # Multi-doc YAML loading
    multi_yaml = """
scenarios:
  - id: sc_one
    name: One
    actor_category: external_attacker
    steps:
      - log_source: http_access
        mitre_tactic: Initial Access
        mitre_technique: T1190
        event_type: web_probe
        action: get
        outcome: alert
        severity: high
        delay_seconds: 0
---
id: sc_two
name: Two
actor_category: insider_threat
steps:
  - log_source: db_audit
    mitre_tactic: Collection
    mitre_technique: T1005
    event_type: db_dump
    action: select
    outcome: alert
    severity: high
    delay_seconds: 0
"""
    loaded = load_custom_scenarios_yaml(multi_yaml)
    assert set(loaded.keys()) == {"sc_one", "sc_two"}


def test_api_app_generate_review_stream_and_live_overlay(monkeypatch: pytest.MonkeyPatch) -> None:
    app_mod = importlib.import_module("archsim.api.app")
    topo_route_mod = importlib.import_module("archsim.api.routes.topology")
    client = TestClient(app_mod.app)

    # Empty parse returns 422
    assert client.post("/api/v1/parse", json={"content": "   ", "format": "auto"}).status_code == 422

    # Mock LLM enabled for /api/v1/topology/generate prompt enrichment & onprem_3tier + 502 error
    fake_cfg = LLMConfig(api_key="sk-test", base_url="https://api.openai.com/v1", model="gpt-4o-mini")  # type: ignore[arg-type]
    monkeypatch.setattr(topo_route_mod.LLMConfig, "from_env", classmethod(lambda cls: fake_cfg))

    seen_prompts: list[str] = []
    real_harness = topo_route_mod.generate_topology_with_harness

    def _spy_harness(prompt: str, **kwargs: Any) -> Any:
        seen_prompts.append(prompt)
        return real_harness(prompt, name=kwargs.get("name", "Test"), use_llm=False, allow_fallback=True)

    monkeypatch.setattr(topo_route_mod, "generate_topology_with_harness", _spy_harness)
    r_gen = client.post(
        "/api/v1/topology/generate",
        json={
            "prompt": "Hospital EMR web server and PostgreSQL database",
            "scale_preset": "medium",
            "arch_pattern": "onprem_3tier",
            "cloud_env": "onprem",
            "detail_level": "detailed",
            "solutions": "Wazuh, PostgreSQL",
            "business_context": "Hospital EMR",
            "lang": "ko",
            "use_llm": True,
        },
    )
    assert r_gen.status_code == 200
    assert seen_prompts and "[Architecture Pattern: On-Premises 3-Tier]" in seen_prompts[0]
    assert "[Output Language]" in seen_prompts[0]

    r_gen_sm = client.post(
        "/api/v1/topology/generate",
        json={
            "prompt": "AWS web app",
            "scale_preset": "small",
            "arch_pattern": "cloud_standard",
            "detail_level": "simple",
            "lang": "ja",
            "use_llm": True,
        },
    )
    assert r_gen_sm.status_code == 200

    def _fail_harness(*_a: Any, **_kw: Any) -> Any:
        raise LLMError("upstream timeout")

    monkeypatch.setattr(topo_route_mod, "generate_topology_with_harness", _fail_harness)
    assert client.post("/api/v1/topology/generate", json={"prompt": "test", "use_llm": True}).status_code == 502
    monkeypatch.setattr(topo_route_mod, "generate_topology_with_harness", real_harness)

    # /api/v1/topology/review with mocked LLM returning non-numeric score string
    class _FakeReviewClient:
        def __init__(self, _cfg: Any) -> None:
            pass

        def complete_json(self, _sys: str, _usr: str) -> dict[str, Any]:
            return {"score": "not-a-number", "verdict": "warn", "summary": "ok", "issues": []}

    monkeypatch.setattr("archsim.llm.client.OpenAICompatibleLLMClient", _FakeReviewClient)
    topo_yaml = "name: RevTest\ncomponents:\n  - id: waf\n    type: waf\n  - id: app\n    type: web_app\nedges:\n  - source: waf\n    target: app\n"
    r_rev = client.post("/api/v1/topology/review", json={"content": topo_yaml, "format": "topology", "use_llm": True})
    assert r_rev.status_code == 200 and r_rev.json()["score"] == 70

    # /api/v1/simulate/stream across formats
    for fmt in ("ndjson", "syslog", "suricata", "zeek"):
        r_st = client.post(
            "/api/v1/simulate/stream",
            json={
                "content": topo_yaml,
                "format": "topology",
                "scale": {"total_actors": 6, "events_per_actor": 1, "seed": 7},
                "export_format": fmt,
                "use_llm": False,
            },
        )
        assert r_st.status_code == 200 and r_st.text.strip()

    # Live topology overlay E2E (hits + isolated_components + revoke)
    r_live = client.post(
        "/api/v1/live/start",
        json={
            "content": topo_yaml,
            "format": "topology",
            "sink_type": "preview-only",
            "tick_seconds": 0.25,
            "use_llm": False,
        },
    )
    assert r_live.status_code == 200
    try:
        r_inj = client.post("/api/v1/live/inject", json={"scenario_id": "web_exploit_and_bruteforce", "time_scale": 10.0})
        assert r_inj.status_code == 200
        time.sleep(0.8)
        st1 = client.get("/api/v1/live/status").json()
        ov1 = st1.get("live_overlay") or {}
        assert ov1.get("running") is True
        assert sum((ov1.get("hits_by_component") or {}).values()) >= 1

        r_iso = client.post(
            "/api/v1/live/actions",
            json={"action_type": "isolate_host", "target": "app-01", "reason": "overlay test"},
        )
        assert r_iso.status_code == 200
        ov2 = client.get("/api/v1/live/status").json()["live_overlay"]
        assert "app" in ov2["isolated_components"]

        r_rev_act = client.post(
            "/api/v1/live/actions/revoke",
            json={"action_type": "isolate_host", "target": "app-01", "reason": "done"},
        )
        assert r_rev_act.status_code == 200
        ov3 = client.get("/api/v1/live/status").json()["live_overlay"]
        assert "app" not in ov3["isolated_components"]
    finally:
        client.post("/api/v1/live/stop")
