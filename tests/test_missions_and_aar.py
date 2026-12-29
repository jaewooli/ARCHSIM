from __future__ import annotations

import json
import time

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.cli import app as cli_app
from archsim.missions import compute_after_action_report, get_mission, list_missions
from archsim.parsers import parse_architecture_text


def test_all_mission_packs_parse_and_have_crown_jewels() -> None:
    items = list_missions(lang="ko")
    assert len(items) == 5
    for item in items:
        m = get_mission(item["mission_id"])
        spec = parse_architecture_text(m.topology_yaml, fmt="topology", use_llm=False)
        assert len(spec.components) >= 6
        assert any(c.criticality == "tier0_crown_jewel" for c in spec.components)
        assert len(m.stages) >= 2
        assert item["title"] and item["briefing"] and item["ticket_symptoms"] and item["objectives"]


def test_compute_after_action_report_scoring_and_false_positives() -> None:
    m = get_mission("aws_imds_ssrf_breach")
    inj = [
        {
            "injection_id": "inj-1",
            "scenario_id": "cloud_imds_ssrf",
            "injected_at": "2026-12-29T05:00:00Z",
            "contained_at": "2026-12-29T05:00:45Z",
            "status": "contained_by_soar",
            "total_steps": 5,
            "blocked_steps": 4,
            "blocked_by_action": "block_ip",
            "attacker_ips": ["198.51.100.77"],
            "compromised_users": [],
            "target_components": ["web_portal", "prod_iam"],
        }
    ]
    actions = [
        {
            "action_type": "block_ip",
            "target": "198.51.100.77",
            "applied_at": "2026-12-29T05:00:40Z",
            "reason": "Wazuh Suricata rule",
            "matched_injection_ids": ["inj-1"],
        }
    ]
    aar = compute_after_action_report(
        architecture_name="CloudSaaS",
        mission=m,
        started_at="2026-12-29T04:59:50Z",
        injections=inj,
        action_history=actions,
        crown_jewel_ids=["prod_iam", "prod_secrets", "customer_s3"],
        lang="en",
    )
    assert aar["grade"] in ("S", "A")
    assert aar["mttr_seconds"] == 45.0
    assert aar["false_positive_actions"] == []
    assert len(aar["crown_jewels_protected"]) == 3
    assert "# ArchSim After-Action Report (AAR)" in aar["markdown"]

    aar_fp = compute_after_action_report(
        architecture_name="CloudSaaS",
        mission=m,
        started_at="2026-12-29T04:59:50Z",
        injections=[{**inj[0], "status": "completed", "contained_at": None, "blocked_steps": 0}],
        action_history=[
            {
                "action_type": "block_ip",
                "target": "203.0.113.200",
                "applied_at": "2026-12-29T05:01:00Z",
                "reason": "wrong guess",
                "matched_injection_ids": [],
            }
        ],
        crown_jewel_ids=["prod_iam"],
        lang="en",
    )
    assert len(aar_fp["false_positive_actions"]) == 1
    assert aar_fp["crown_jewels_compromised"] == ["prod_iam"]
    assert aar_fp["score"] < aar["score"]


def test_mission_api_lifecycle_and_cli() -> None:
    runner = CliRunner()
    res = runner.invoke(cli_app, ["missions", "--lang", "ko"])
    assert res.exit_code == 0
    assert "aws_imds_ssrf_breach" in res.stdout

    client = TestClient(app)
    r_list = client.get("/api/v1/live/missions?lang=en")
    assert r_list.status_code == 200
    assert len(r_list.json()["missions"]) == 5

    r_start = client.post(
        "/api/v1/live/missions/start",
        json={
            "mission_id": "aws_imds_ssrf_breach",
            "sink_type": "preview-only",
            "use_llm": False,
            "tick_seconds": 0.5,
            "lang": "en",
        },
    )
    assert r_start.status_code == 200
    assert r_start.json()["mission"]["mission_id"] == "aws_imds_ssrf_breach"
    try:
        time.sleep(2.4)
        r_act = client.post(
            "/api/v1/live/actions",
            json={"action_type": "isolate_host", "target": "web_portal", "reason": "mission test"},
        )
        assert r_act.status_code == 200
        r_aar = client.get("/api/v1/live/aar?lang=en")
        assert r_aar.status_code == 200
        aar = r_aar.json()
        assert aar["mission_id"] == "aws_imds_ssrf_breach"
        assert aar["grade"] in ("S", "A", "B", "C", "D", "F")
        assert json.loads(json.dumps(aar))["markdown"].startswith("# ArchSim After-Action Report")
    finally:
        client.post("/api/v1/live/stop")


def test_all_mission_stages_and_rules_gen_cover_catalog() -> None:
    from archsim.catalog import ATTACK_SCENARIOS
    from archsim.missions import MISSIONS
    from archsim.rules_gen import _BUILTIN_SIGNATURES

    for mid, mission in MISSIONS.items():
        for st in mission.stages:
            assert st.scenario_id in ATTACK_SCENARIOS, f"Mission '{mid}' references unknown scenario '{st.scenario_id}'"

    for sc_id in (
        "compromised_workload_k8s_secrets",
        "ransomware_encryption_chain",
        "cicd_supply_chain_compromise",
    ):
        assert sc_id in _BUILTIN_SIGNATURES, f"rules_gen missing builtin signature for '{sc_id}'"


def test_aar_early_containment_reaches_grade_a_or_s_and_hostname_match() -> None:
    from archsim.missions import compute_after_action_report

    injections = [
        {
            "injection_id": "inj-early-1",
            "scenario_id": "web_exploit_and_bruteforce",
            "injected_at": "2026-12-29T05:00:00Z",
            "contained_at": "2026-12-29T05:00:10Z",
            "status": "contained_by_soar",
            "total_steps": 6,
            "delivered_steps": 1,
            "blocked_steps": 5,
            "attacker_ips": ["198.51.100.42"],
            "compromised_users": ["j.kim"],
            "target_components": ["web_portal"],
            "target_hosts": ["web_portal", "web_portal-01"],
            "delivered_targets": ["web_portal"],
        }
    ]
    actions = [
        {
            "action_type": "isolate_host",
            "target": "web_portal-01",
            "applied_at": "2026-12-29T05:00:10Z",
            "reason": "Isolate Wazuh agent name",
            "matched_injection_ids": [],
        }
    ]
    aar = compute_after_action_report(
        architecture_name="TestArch",
        mission=None,
        started_at="2026-12-29T04:59:50Z",
        injections=injections,
        action_history=actions,
        crown_jewel_ids=["prod_db"],
    )
    assert aar["grade"] in ("S", "A"), aar
    assert len(aar["false_positive_actions"]) == 0


def test_aar_i18n_and_history_crud_and_mission_architecture(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ARCHSIM_WORKSPACE_DIR", str(tmp_path))
    m = get_mission("cicd_supply_chain_takeover")
    inj = [
        {
            "injection_id": "inj-i18n-1",
            "scenario_id": "cicd_supply_chain_compromise",
            "injected_at": "2026-12-29T05:00:00Z",
            "contained_at": "2026-12-29T05:00:20Z",
            "status": "contained_by_soar",
            "total_steps": 4,
            "blocked_steps": 3,
            "blocked_by_action": "isolate_host",
            "attacker_ips": [],
            "compromised_users": [],
            "target_components": ["github_actions"],
            "target_hosts": ["github_actions-01"],
        }
    ]
    actions = [
        {
            "action_type": "isolate_host",
            "target": "github_actions-01",
            "applied_at": "2026-12-29T05:00:20Z",
            "reason": "test",
            "matched_injection_ids": ["inj-i18n-1"],
        }
    ]
    aar_en = compute_after_action_report(
        architecture_name="CICD",
        mission=m,
        started_at="2026-12-29T04:59:00Z",
        injections=inj,
        action_history=actions,
        crown_jewel_ids=["prod_eks"],
        lang="en",
    )
    aar_ko = compute_after_action_report(
        architecture_name="CICD",
        mission=m,
        started_at="2026-12-29T04:59:00Z",
        injections=inj,
        action_history=actions,
        crown_jewel_ids=["prod_eks"],
        lang="ko",
    )
    aar_ja = compute_after_action_report(
        architecture_name="CICD",
        mission=m,
        started_at="2026-12-29T04:59:00Z",
        injections=inj,
        action_history=actions,
        crown_jewel_ids=["prod_eks"],
        lang="ja",
    )
    assert "ArchSim After-Action Report (AAR)" in aar_en["markdown"]
    assert "사후 분석 리포트 (AAR)" in aar_ko["markdown"] and "등급 / 점수" in aar_ko["markdown"]
    assert "事後分析レポート (AAR)" in aar_ja["markdown"] and "評価 / スコア" in aar_ja["markdown"]

    client = TestClient(app)
    r_empty = client.get("/api/v1/workspace/aar-history")
    assert r_empty.status_code == 200 and r_empty.json()["items"] == []

    r_s1 = client.post(
        "/api/v1/workspace/aar-history",
        json={
            "mission_id": "cicd_supply_chain_takeover",
            "mission_title": aar_ko["mission_title"],
            "architecture_name": "CICD",
            "grade": "B",
            "score": 78.0,
            "mttr_seconds": 90.0,
            "contained_injections": 1,
            "total_injections": 2,
            "early_interception_pct": 50.0,
            "false_positives": 0,
            "markdown": "# Run 1",
        },
    )
    assert r_s1.status_code == 200
    id1 = r_s1.json()["item"]["id"]

    r_s2 = client.post(
        "/api/v1/workspace/aar-history",
        json={
            "mission_id": "cicd_supply_chain_takeover",
            "mission_title": aar_ko["mission_title"],
            "architecture_name": "CICD",
            "grade": "S",
            "score": 98.5,
            "mttr_seconds": 20.0,
            "contained_injections": 2,
            "total_injections": 2,
            "early_interception_pct": 90.0,
            "false_positives": 0,
            "markdown": "# Run 2",
        },
    )
    assert r_s2.status_code == 200
    best = r_s2.json()["best_by_mission"]["cicd_supply_chain_takeover"]
    assert best["grade"] == "S" and best["score"] == 98.5 and best["runs"] == 2

    assert client.delete("/api/v1/workspace/aar-history/bad!id").status_code == 400
    assert client.delete("/api/v1/workspace/aar-history/missing_id").status_code == 404
    assert client.delete(f"/api/v1/workspace/aar-history/{id1}").status_code == 200

    r_start = client.post(
        "/api/v1/live/missions/start",
        json={"mission_id": "cicd_supply_chain_takeover", "sink_type": "preview-only", "use_llm": False, "lang": "ko"},
    )
    assert r_start.status_code == 200
    try:
        body = r_start.json()
        assert body.get("architecture") and len(body["architecture"]["components"]) >= 5
        assert isinstance(body.get("crown_jewels"), list) and len(body["crown_jewels"]) >= 1
    finally:
        client.post("/api/v1/live/stop")
