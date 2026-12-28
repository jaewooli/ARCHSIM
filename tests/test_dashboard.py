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

    for css_path in ("/static/styles.css", "/static/css/topology.css", "/static/css/modals.css", "/static/css/views.css"):
        r_css = client.get(css_path)
        assert r_css.status_code == 200
        assert "text/css" in r_css.headers["content-type"]

    r_js = client.get("/static/app.js")
    assert r_js.status_code == 200
    assert "javascript" in r_js.headers["content-type"]
    js_chunks = [r_js.text]
    for mod_path in (
        "/static/js/i18n.js",
        "/static/js/tour.js",
        "/static/js/events.js",
        "/static/js/mitre.js",
        "/static/js/topology.js",
        "/static/js/simulation.js",
        "/static/js/llm_modal.js",
        "/static/js/replay_modal.js",
        "/static/js/live_lab.js",
        "/static/js/audit_view.js",
        "/static/js/workspace.js",
    ):
        r_mod = client.get(mod_path)
        assert r_mod.status_code == 200
        assert "javascript" in r_mod.headers["content-type"]
        js_chunks.append(r_mod.text)
    js = "\n".join(js_chunks)

    # No external CDN references (100% offline/air-gapped ready)
    assert "https://" not in html and "http://" not in html
    assert "escapeHtml" in js

    # Every DOM ID queried via $('...') in app.js MUST exist in index.html
    html_ids = set(re.findall(r'id="([^"]+)"', html))
    js_ids = set(re.findall(r"\$\(\s*'([^']+)'\s*\)", js))
    missing_ids = js_ids - html_ids
    assert missing_ids == set(), f"app.js references missing HTML IDs: {missing_ids}"

    # Every API route called by app.js MUST be registered in FastAPI app
    registered_paths = set(app_mod.app.openapi()["paths"].keys()) | {
        getattr(r, "path", "") for r in app_mod.app.routes
    }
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
    for view_name in ("dashboard", "live", "graph", "events", "mitre", "audit", "scope"):
        assert f'data-view="{view_name}"' in html and f'id="view-{view_name}"' in html

    # i18n completeness guard: every key referenced in HTML or JS must exist in en, ko, and ja
    i18n_src = (STATIC_DIR / "js" / "i18n.js").read_text(encoding="utf-8")
    en_sec = i18n_src.split("ko: {")[0]
    ko_sec = i18n_src.split("ko: {")[1].split("ja: {")[0]
    ja_sec = i18n_src.split("ja: {")[1].split("};")[0]
    used_i18n_keys = set(re.findall(r'data-i18n(?:-(?:placeholder|title|tip))?="([^"]+)"', html)) | set(
        re.findall(r"\bt\(\s*'([^']+)'", js)
    )
    for locale_name, sec in (("en", en_sec), ("ko", ko_sec), ("ja", ja_sec)):
        locale_keys = set(re.findall(r"'([^']+)':", sec))
        missing_keys = used_i18n_keys - locale_keys
        assert missing_keys == set(), f"Missing i18n keys in '{locale_name}': {sorted(missing_keys)}"


def test_examples_endpoint_and_fallback_when_directory_absent(tmp_path: Path, monkeypatch):
    client = TestClient(app_mod.app)
    resp = client.get("/api/v1/examples")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["examples"]) == 4
    ids = {ex["id"] for ex in data["examples"]}
    assert ids == {"enterprise_saas", "aws_infra", "k8s_workloads", "korean_nl"}

    # When examples/ directory does not exist (wheel install), embedded fallbacks still work
    monkeypatch.setattr(app_mod, "EXAMPLES_DIR", tmp_path / "missing_examples")
    resp_fb = client.get("/api/v1/examples")
    assert resp_fb.status_code == 200
    fb_data = resp_fb.json()
    assert len(fb_data["examples"]) == 4
    assert all(ex["content"].strip() for ex in fb_data["examples"])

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


def test_best_of_n_scenario_and_simulation_scoring():
    client = TestClient(app_mod.app)
    examples = client.get("/api/v1/examples").json()
    ent = next(ex for ex in examples["examples"] if ex["id"] == "enterprise_saas")

    # 1. Best-of-3 scenario generation & ranking
    r_sc = client.post(
        "/api/v1/scenarios/compile",
        json={
            "prompt": "External attacker exploits web API and exfiltrates S3 data",
            "content": ent["content"],
            "format": ent["format"],
            "num_candidates": 3,
            "use_llm": False,
        },
    )
    assert r_sc.status_code == 200, r_sc.text
    d_sc = r_sc.json()
    assert len(d_sc["candidates"]) == 3
    assert d_sc["candidates"][0]["selected"] is True
    assert d_sc["candidates"][0]["score"]["total"] >= d_sc["candidates"][1]["score"]["total"]
    assert 0.0 <= d_sc["best_score"]["total"] <= 100.0

    # 2. Best-of-3 simulation scoring & selection
    r_sim = client.post(
        "/api/v1/simulate",
        json={
            "content": ent["content"],
            "format": ent["format"],
            "scale": {"preset": "tiny", "threat_ratio": 0.1, "events_per_actor": 2, "seed": 42},
            "candidates": 3,
            "use_llm": False,
        },
    )
    assert r_sim.status_code == 200, r_sim.text
    d_sim = r_sim.json()
    assert len(d_sim["candidate_ranking"]) == 3
    assert d_sim["candidate_ranking"][0]["selected"] is True
    assert d_sim["selected_seed"] == d_sim["candidate_ranking"][0]["seed"]
    assert d_sim["selected_strategy"] == d_sim["candidate_ranking"][0]["strategy_id"]
    assert len({c["strategy_id"] for c in d_sim["candidate_ranking"]}) == 3
    assert d_sim["score"]["total"] == d_sim["candidate_ranking"][0]["score"]["total"]
    assert d_sim["candidate_ranking"][0]["score"]["total"] >= d_sim["candidate_ranking"][1]["score"]["total"]
    assert d_sim["score"]["gate_passed"] is True
    assert d_sim["score"]["disqualified"] is False
    assert len(d_sim["score"]["metrics"]) == 4
    assert all(0.0 <= m["raw_ratio"] <= 1.0 and m["explanation"] for m in d_sim["score"]["metrics"])

    # 3. Hard Gate disqualification & Stage 3 LLM-as-a-Judge hybrid blending
    from archsim.parsers import parse_architecture_text
    from archsim.scoring import apply_llm_judge_to_scores, score_scenario_candidate
    from archsim.simulator.dsl import build_fallback_custom_scenario
    from archsim.verifier import VerificationIssue, VerificationReport

    spec = parse_architecture_text(ent["content"], fmt=ent["format"], use_llm=False)
    sc = build_fallback_custom_scenario("web api exploit", spec)
    bad_rep = VerificationReport(
        passed=False,
        checks_passed=4,
        checks_total=5,
        errors=[VerificationIssue(code="S-INV-4", severity="error", target="s#1", message="exfil before access")],
    )
    disq = score_scenario_candidate(sc, spec, bad_rep)
    assert disq.gate_passed is False and disq.disqualified is True and disq.total == 0.0

    ok_rep = VerificationReport(passed=True, checks_passed=5, checks_total=5)
    s1 = score_scenario_candidate(sc, spec, ok_rep)
    s2 = score_scenario_candidate(sc, spec, ok_rep)
    scores_map = {"c1": s1, "c2": s2}

    class _FakeJudge:
        def complete_json(self, system_prompt: str, user_prompt: str):
            return {
                "judgments": [
                    {"candidate_id": "c1", "realism_1_to_5": 5, "ttp_coherence_1_to_5": 5, "soc_value_1_to_5": 5, "rationale": "Highly realistic chain."},
                    {"candidate_id": "c2", "realism_1_to_5": 2, "ttp_coherence_1_to_5": 2, "soc_value_1_to_5": 2, "rationale": "Noisy chain."},
                ]
            }

    apply_llm_judge_to_scores(
        [{"candidate_id": "c1"}, {"candidate_id": "c2"}],
        scores_map,
        spec,
        llm_client=_FakeJudge(),
        use_llm=True,
    )
    assert scores_map["c1"].mode == "hybrid_rubric_llm"
    assert scores_map["c1"].llm_judge_score == 100.0
    assert scores_map["c1"].total > scores_map["c2"].total
    assert "realistic" in scores_map["c1"].llm_rationale.lower()


def test_api_replay_syslog_udp_and_validation():
    import socket

    client = TestClient(app_mod.app)
    ent = next(ex for ex in client.get("/api/v1/examples").json()["examples"] if ex["id"] == "enterprise_saas")

    # 1) Validation errors when required sink fields are missing
    r_bad_syslog = client.post(
        "/api/v1/replay",
        json={"content": ent["content"], "format": ent["format"], "sink_type": "syslog-udp", "host": ""},
    )
    assert r_bad_syslog.status_code == 422

    r_bad_splunk = client.post(
        "/api/v1/replay",
        json={
            "content": ent["content"],
            "format": ent["format"],
            "sink_type": "splunk-hec",
            "url": "https://splunk.local:8088",
            "token": "",
        },
    )
    assert r_bad_splunk.status_code == 422

    # 2) Live loopback UDP Syslog delivery
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(2.0)
    _, port = sock.getsockname()
    try:
        r_ok = client.post(
            "/api/v1/replay",
            json={
                "content": ent["content"],
                "format": ent["format"],
                "scale": {"preset": "tiny", "events_per_actor": 2.0, "seed": 11},
                "sink_type": "syslog-udp",
                "host": "127.0.0.1",
                "port": port,
                "line_format": "syslog",
                "max_events": 20,
                "batch_size": 10,
                "use_llm": False,
            },
        )
        assert r_ok.status_code == 200, r_ok.text
        data = r_ok.json()
        assert data["ok"] is True
        rep = data["report"]
        assert rep["sink_type"] == "syslog-udp"
        assert rep["target"] == f"127.0.0.1:{port}"
        assert rep["events_sent"] == 20
        assert rep["failed_events"] == 0
        assert rep["bytes_sent"] > 0

        # Verify at least one real RFC 5424 syslog datagram arrived
        pkt, _ = sock.recvfrom(65535)
        assert pkt.startswith(b"<") and b"archsim" in pkt.lower()
    finally:
        sock.close()


def test_workspace_persistence_crud(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ARCHSIM_WORKSPACE_DIR", str(tmp_path))
    client = TestClient(app_mod.app)

    # Empty initially
    r0 = client.get("/api/v1/workspace")
    assert r0.status_code == 200
    assert r0.json()["topologies"] == []
    assert r0.json()["scenarios"] == []

    # Save topology
    r_save_t = client.post(
        "/api/v1/workspace/topologies",
        json={"name": "My Fintech", "format": "topology", "content": "name: MyFintech\ncomponents:\n  - id: waf\n    type: waf\n"},
    )
    assert r_save_t.status_code == 200
    topo_id = r_save_t.json()["item"]["id"]

    # Save custom scenario with topology_name
    r_save_s = client.post(
        "/api/v1/workspace/scenarios",
        json={
            "name": "Custom SSRF",
            "scenario_id": "custom_ssrf",
            "yaml": "scenarios: []\n",
            "step_count": 3,
            "topology_name": "My Fintech",
        },
    )
    assert r_save_s.status_code == 200
    sc_id = r_save_s.json()["item"]["id"]

    # Rename both via PATCH
    assert client.patch(f"/api/v1/workspace/topologies/{topo_id}", json={"name": "Renamed Fintech"}).status_code == 200
    assert client.patch(f"/api/v1/workspace/scenarios/{sc_id}", json={"name": "Renamed SSRF"}).status_code == 200

    # Reload workspace and verify both persisted to disk with new names
    r1 = client.get("/api/v1/workspace")
    assert len(r1.json()["topologies"]) == 1
    assert r1.json()["topologies"][0]["name"] == "Renamed Fintech"
    assert len(r1.json()["scenarios"]) == 1
    assert r1.json()["scenarios"][0]["name"] == "Renamed SSRF"
    assert r1.json()["scenarios"][0]["topology_name"] == "My Fintech"

    # Delete both
    assert client.delete(f"/api/v1/workspace/topologies/{topo_id}").status_code == 200
    assert client.delete(f"/api/v1/workspace/scenarios/{sc_id}").status_code == 200
    r2 = client.get("/api/v1/workspace")
    assert r2.json()["topologies"] == [] and r2.json()["scenarios"] == []


def test_auto_workstation_inference_vlans_and_fleet_classifications():
    from archsim.api.simulation_helpers import compute_fleet_sizing
    from archsim.models import ActorCategory, ArchitectureSpec, AssetType, InfraComponent, NetworkZone, ScaleConfig
    from archsim.parsers import parse_architecture_text
    from archsim.parsers.base import enrich_architecture
    from archsim.predictor import predict_actors

    # 1. VPN/SSO topology without explicit EDR or workstation auto-infers corporate_workstations
    vpn_spec = ArchitectureSpec(
        name="VPN Only Office",
        components=[
            InfraComponent(id="office_vpn", name="Office VPN", type=AssetType.VPN, zone=NetworkZone.DMZ),
            InfraComponent(id="app_srv", name="Internal App", type=AssetType.WEB_APP, zone=NetworkZone.PRIVATE_APP),
        ],
    )
    enriched = enrich_architecture(vpn_spec)
    assert any(c.type == AssetType.WORKSTATION for c in enriched.components)
    assert any(e.source == "corporate_workstations" and e.target == "office_vpn" for e in enriched.edges)

    # 2. infer_workstation=False skips auto-insertion when explicitly excluded
    minimal_spec = ArchitectureSpec(
        name="No PC Office",
        components=[
            InfraComponent(id="office_vpn", name="Office VPN", type=AssetType.VPN, zone=NetworkZone.DMZ),
        ],
    )
    enriched_no_ws = enrich_architecture(minimal_spec, infer_workstation=False)
    assert not any(c.type == AssetType.WORKSTATION for c in enriched_no_ws.components)

    # 3. enterprise_saas.yaml at 320 actors produces dept-aligned VLANs & enriched fleet classifications
    ent_path = Path(__file__).resolve().parent.parent / "examples" / "enterprise_saas.yaml"
    ent_spec = parse_architecture_text(ent_path.read_text(encoding="utf-8"), fmt="topology")
    pred = predict_actors(ent_spec, ScaleConfig(total_actors=320, seed=42), use_llm=False)

    # Privileged admin & developer PCs sit on deterministic /24 VLANs (.10 and .20)
    admin_eps = [a.endpoint for a in pred.actors if a.category == ActorCategory.PRIVILEGED_ADMIN and a.endpoint]
    dev_eps = [a.endpoint for a in pred.actors if a.category == ActorCategory.INTERNAL_DEVELOPER and a.endpoint]
    assert admin_eps and all(ep.local_ip.startswith("10.50.10.") for ep in admin_eps)
    assert dev_eps and all(ep.local_ip.startswith("10.20.20.") for ep in dev_eps)

    fleet = compute_fleet_sizing(ent_spec, pred)
    ws = fleet["by_component"]["corporate_workstations"]
    assert ws["count"] == sum(1 for a in pred.actors if a.endpoint is not None)
    assert ws["internal_network"]["subnet_count"] >= 3
    assert any(inst["instance_id"].startswith(("MBP-", "WKSTN-", "LNX-")) for inst in ws["instances"])
    assert len(ws["classifications"]) >= 3
    assert all(cls["subnet"] and cls["os_mix"] for cls in ws["classifications"])
    assert len(ws["role_breakdown"]) >= 2
    assert sum(ws["os_breakdown"].values()) == ws["count"]

    eks = fleet["by_component"]["prod_eks"]
    assert eks["count"] >= 4
    assert eks["internal_network"]["zone_cidr"] == "10.30.0.0/16"
    assert eks["wazuh_collection_role"] == "wazuh_agent"
    assert sum(c["count"] for c in eks["classifications"]) == eks["count"]
    assert len(eks["classifications"]) >= 2
    assert all(inst.get("sub_role") and inst.get("subnet_cidr") for inst in eks["instances"])

    # 4. Engineering/SRE insider/compromised PCs stay on dept VLANs (.20 / .10), no stray hashed octet
    from archsim.predictor.factory import _department_vlan_octet
    assert _department_vlan_octet("PlatformEng", ActorCategory.INSIDER_THREAT) == 20
    assert _department_vlan_octet("BackendEng", ActorCategory.COMPROMISED_ENDPOINT) == 20
    assert _department_vlan_octet("CloudSRE", ActorCategory.INSIDER_THREAT) == 10
    assert _department_vlan_octet("Finance", ActorCategory.INTERNAL_EMPLOYEE) == 30

    # 5. Enterprise scale: non-workstation classification sums stay exact even when count > IP pool cap (64)
    ent_pred = predict_actors(ent_spec, ScaleConfig(total_actors=4000, seed=42), use_llm=False)
    ent_fleet = compute_fleet_sizing(ent_spec, ent_pred)
    ent_eks = ent_fleet["by_component"]["prod_eks"]
    assert sum(c["count"] for c in ent_eks["classifications"]) == ent_eks["count"]
    assert ent_fleet["by_component"]["edge_waf"]["wazuh_collection_role"] == "agentless_collector"
    assert ent_fleet["by_component"]["secops_siem"]["wazuh_collection_role"] == "siem_manager"

    # 6. LLM topology parser honors explicit workstation exclusion
    from archsim.parsers.natural_language import parse_natural_language_with_llm

    class _FakeLLM:
        def complete_json(self, _sys: str, _usr: str) -> dict:
            return {
                "name": "No PC Lab",
                "components": [
                    {"id": "vpn_gw", "name": "VPN", "type": "vpn", "zone": "dmz", "exposure": "public"},
                    {"id": "app_01", "name": "App", "type": "web_app", "zone": "private_app", "exposure": "internal"},
                ],
                "edges": [{"source": "vpn_gw", "target": "app_01", "protocol": "https"}],
            }

    no_pc_spec = parse_natural_language_with_llm("VPN and web app, no workstations", _FakeLLM())  # type: ignore[arg-type]
    assert not any(c.type == AssetType.WORKSTATION for c in no_pc_spec.components)
