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
