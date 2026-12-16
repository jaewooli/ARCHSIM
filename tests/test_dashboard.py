"""Tests for WBS 4.4: Interactive Web Dashboard & API Contract."""

from __future__ import annotations

import importlib
import re
from pathlib import Path
from typing import get_args

from fastapi.testclient import TestClient

from archsim.exporters import ExportFormat
from archsim.models import InfraComponent
from archsim.parsers import InputFormat

app_mod = importlib.import_module("archsim.api.app")

STATIC_DIR = Path(__file__).resolve().parent.parent / "src" / "archsim" / "api" / "static"


def test_dashboard_static_assets_dom_ids_and_api_routes_match():
    client = TestClient(app_mod.app)

    r_html = client.get("/")
    assert r_html.status_code == 200
    assert "text/html" in r_html.headers["content-type"]
    html = r_html.text

    r_css = client.get("/static/styles.css")
    assert r_css.status_code == 200
    assert "text/css" in r_css.headers["content-type"]

    r_js = client.get("/static/app.js")
    assert r_js.status_code == 200
    assert "javascript" in r_js.headers["content-type"]
    js = r_js.text

    # No external CDN references (100% offline/air-gapped ready)
    assert "https://" not in html and "http://" not in html
    assert "escapeHtml" in js

    # Every DOM ID queried via $('...') in app.js MUST exist in index.html
    html_ids = set(re.findall(r'id="([^"]+)"', html))
    js_ids = set(re.findall(r"\$\(\s*'([^']+)'\s*\)", js))
    missing_ids = js_ids - html_ids
    assert missing_ids == set(), f"app.js references missing HTML IDs: {missing_ids}"

    # Every API route called by app.js MUST be registered in FastAPI app
    registered_paths = {getattr(r, "path", "") for r in app_mod.app.routes}
    js_paths = set(re.findall(r"'(/(?:health|api/v1/[a-z0-9_/]+))'", js))
    missing_routes = js_paths - registered_paths
    assert missing_routes == set(), f"app.js calls unregistered API routes: {missing_routes}"

    # Every <option value> inside #input-format and #export-format must match backend Literals
    input_sel = re.search(r'<select id="input-format"[^>]*>(.*?)</select>', html, re.S)
    assert input_sel is not None
    input_opts = set(re.findall(r'<option value="([^"]+)"', input_sel.group(1)))
    assert input_opts == set(get_args(InputFormat))

    export_sel = re.search(r'<select id="export-format"[^>]*>(.*?)</select>', html, re.S)
    assert export_sel is not None
    export_opts = set(re.findall(r'<option value="([^"]+)"', export_sel.group(1)))
    assert export_opts == set(get_args(ExportFormat))

    # InfraComponent field contract check: prevent schema drift (e.g. zone vs network_zone)
    comp_attrs = set(re.findall(r"\b(?:comp|c)\.(zone|network_zone|exposure|internet_exposed|subnet_cidr|ip_address|fqdn|vendor|type|log_sources|id|name)\b", js))
    assert comp_attrs <= set(InfraComponent.model_fields.keys()), (
        f"app.js accesses invalid InfraComponent attributes: {comp_attrs - set(InfraComponent.model_fields.keys())}"
    )

    # #total-actors must not hardcode value=... so scale presets remain active
    total_actors_tag = re.search(r'<input[^>]*id="total-actors"[^>]*>', html)
    assert total_actors_tag is not None
    assert "value=" not in total_actors_tag.group(0)

    # ARTEX Console navigation views & interactive tools present
    for expected_id in ("activity-feed", "severity-strip", "zone-filter-pills", "cmd-palette-modal", "btn-theme-toggle"):
        assert expected_id in html_ids
    for view_name in ("dashboard", "graph", "events", "mitre", "scope"):
        assert f'data-view="{view_name}"' in html and f'id="view-{view_name}"' in html


def test_examples_endpoint_and_fallback_when_directory_absent(tmp_path: Path, monkeypatch):
    client = TestClient(app_mod.app)
    resp = client.get("/api/v1/examples")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["examples"]) == 4
    ids = {ex["id"] for ex in data["examples"]}
    assert ids == {"enterprise_saas", "aws_infra", "k8s_workloads", "korean_nl"}
    assert "title:" in data["sigma_rules_yaml"]

    # When examples/ directory does not exist (wheel install), embedded fallbacks still work
    monkeypatch.setattr(app_mod, "EXAMPLES_DIR", tmp_path / "missing_examples")
    resp_fb = client.get("/api/v1/examples")
    assert resp_fb.status_code == 200
    fb_data = resp_fb.json()
    assert len(fb_data["examples"]) == 4
    assert all(ex["content"].strip() for ex in fb_data["examples"])
    assert "title:" in fb_data["sigma_rules_yaml"]

    # Docker /app/examples layout resolution check via cwd
    docker_ex = tmp_path / "examples"
    docker_ex.mkdir()
    (docker_ex / "enterprise_saas.yaml").write_text("name: DockerMounted\ncomponents:\n  - id: waf\n    type: waf\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("ARCHSIM_EXAMPLES_DIR", raising=False)
    assert app_mod._find_default_examples_dir() == docker_ex


def test_dashboard_e2e_api_workflow_across_formats():
    client = TestClient(app_mod.app)
    examples = client.get("/api/v1/examples").json()
    ent = next(ex for ex in examples["examples"] if ex["id"] == "enterprise_saas")

    # 1. Backward compatibility: include_architecture defaults False
    r_default = client.post(
        "/api/v1/simulate",
        json={
            "content": ent["content"],
            "format": ent["format"],
            "scale": {"total_actors": 12, "threat_ratio": 0.15, "events_per_actor": 2, "seed": 42},
            "use_llm": False,
        },
    )
    assert r_default.status_code == 200
    assert "architecture" not in r_default.json()

    # 1b. Every example from /api/v1/examples must parse & simulate cleanly with its declared format
    for ex in examples["examples"]:
        r_ex = client.post(
            "/api/v1/simulate",
            json={
                "content": ex["content"],
                "format": ex["format"],
                "scale": {"total_actors": 10, "threat_ratio": 0.1, "events_per_actor": 2, "seed": 42},
                "include_architecture": True,
                "use_llm": False,
            },
        )
        assert r_ex.status_code == 200, f"Example {ex['id']} failed: {r_ex.text}"
        assert len(r_ex.json()["architecture"]["components"]) > 0

    # 2. Dashboard mode: include_architecture=True populates topology + events across JSON/OCSF/Syslog
    for fmt in ("json", "ocsf", "syslog"):
        r_dash = client.post(
            "/api/v1/simulate",
            json={
                "content": ent["content"],
                "format": ent["format"],
                "scale": {"total_actors": 15, "threat_ratio": 0.2, "events_per_actor": 2, "seed": 42},
                "export_format": fmt,
                "include_architecture": True,
                "use_llm": False,
            },
        )
        assert r_dash.status_code == 200, r_dash.text
        payload = r_dash.json()
        assert "architecture" in payload
        assert len(payload["architecture"]["components"]) > 0
        assert len(payload["architecture"]["edges"]) > 0
        assert len(payload["cohorts"]) > 0
        if fmt == "syslog":
            assert "raw_output" in payload and payload["raw_output"].strip()
        else:
            assert len(payload["events"]) > 0

    # 3. Benchmark tab flow with loaded example Sigma rules
    r_bm = client.post(
        "/api/v1/benchmark",
        json={
            "content": ent["content"],
            "format": ent["format"],
            "scale": {"total_actors": 30, "threat_ratio": 0.25, "events_per_actor": 3, "seed": 42},
            "sigma_rules_yaml": examples["sigma_rules_yaml"],
            "use_llm": False,
        },
    )
    assert r_bm.status_code == 200, r_bm.text
    bm = r_bm.json()
    assert bm["rules_evaluated"] == 7 and bm["total_events"] > 0


def test_topology_generate_endpoint_returns_valid_yaml_and_architecture():
    client = TestClient(app_mod.app)
    resp = client.post(
        "/api/v1/topology/generate",
        json={
            "prompt": "AWS fintech service with WAF, ALB, EKS cluster, PostgreSQL RDS, S3 bucket, Okta SSO, and CrowdStrike EDR.",
            "use_llm": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "components:" in data["yaml"]
    assert data["component_count"] >= 5
    assert data["used_llm"] is False
    assert len(data["architecture"]["components"]) == data["component_count"]


def test_runtime_llm_config_switch_without_restart_and_no_key_leak():
    client = TestClient(app_mod.app)

    r_init = client.get("/api/v1/llm/status")
    assert r_init.status_code == 200
    assert r_init.json()["mode"] == "rule"

    r_ollama = client.post("/api/v1/llm/config", json={"mode": "ollama", "model": "llama3.1:latest"})
    assert r_ollama.status_code == 200
    assert r_ollama.json()["llm_enabled"] is True
    assert r_ollama.json()["llm_model"] == "llama3.1:latest"
    assert client.get("/health").json()["llm_enabled"] is True

    r_gem = client.post(
        "/api/v1/llm/config",
        json={"mode": "gemini", "api_key": "AIza-secret-test-key", "model": "gemini-2.5-flash"},
    )
    assert r_gem.status_code == 200
    assert "AIza-secret-test-key" not in r_gem.text
    assert client.get("/health").json()["llm_model"] == "gemini-2.5-flash"

    r_rule = client.post("/api/v1/llm/config", json={"mode": "rule"})
    assert r_rule.status_code == 200
    assert r_rule.json()["llm_enabled"] is False
    assert client.get("/health").json()["llm_enabled"] is False


def test_fleet_sizing_scales_with_preset_and_campaigns_storyboard():
    client = TestClient(app_mod.app)
    examples = client.get("/api/v1/examples").json()
    ent = next(ex for ex in examples["examples"] if ex["id"] == "enterprise_saas")

    r_tiny = client.post(
        "/api/v1/simulate",
        json={
            "content": ent["content"],
            "format": ent["format"],
            "scale": {"preset": "tiny", "threat_ratio": 0.1, "events_per_actor": 2, "seed": 42},
            "include_architecture": True,
            "use_llm": False,
        },
    )
    assert r_tiny.status_code == 200
    d_tiny = r_tiny.json()

    r_startup = client.post(
        "/api/v1/simulate",
        json={
            "content": ent["content"],
            "format": ent["format"],
            "scale": {"preset": "startup", "threat_ratio": 0.1, "events_per_actor": 2, "seed": 42},
            "include_architecture": True,
            "use_llm": False,
        },
    )
    assert r_startup.status_code == 200
    d_startup = r_startup.json()

    assert d_tiny["fleet"]["total_instances"] < d_startup["fleet"]["total_instances"]
    assert d_startup["fleet"]["by_role"]["network"] >= d_tiny["fleet"]["by_role"]["network"]
    assert d_startup["fleet"]["by_role"]["workload"] > d_tiny["fleet"]["by_role"]["workload"]
    assert len(d_tiny["campaigns"]) >= 1
    first_camp = d_tiny["campaigns"][0]
    assert first_camp["step_count"] == len(first_camp["steps"]) >= 1
    assert first_camp["steps"][0]["dst_component"]

    r_stripped = client.post(
        "/api/v1/simulate",
        json={
            "content": ent["content"],
            "format": ent["format"],
            "scale": {"preset": "tiny", "threat_ratio": 0.1, "events_per_actor": 2, "seed": 42},
            "strip_labels": True,
            "use_llm": False,
        },
    )
    assert r_stripped.status_code == 200
    assert r_stripped.json()["campaigns"] == []
    assert r_stripped.json()["campaigns_stripped"] is True
