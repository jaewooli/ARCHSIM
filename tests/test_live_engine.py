from __future__ import annotations

import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api import app as app_mod
from archsim.cli import app as cli_app
from archsim.models import (
    ActorCategory,
    ActorNature,
    LogSourceType,
    ScaleConfig,
    ScalePreset,
    SecurityEvent,
    Severity,
    VolumeProfile,
)
from archsim.parsers import parse_architecture_path
from archsim.siem.sinks import SyslogSink
from archsim.simulator.live_engine import (
    LIVE_MANAGER,
    ActiveResponseState,
    LiveSessionManager,
    MemoryRingSink,
    build_wazuh_setup_snippet,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_active_response_state_block_isolate_lock_and_revoke() -> None:
    ar = ActiveResponseState()
    base_ev = SecurityEvent(
        event_id="ar-ev-1",
        timestamp=datetime.now(timezone.utc),
        log_source=LogSourceType.HTTP_ACCESS,
        vendor="nginx",
        event_type="http_request",
        action="POST",
        outcome="success",
        severity=Severity.HIGH,
        actor_id="act-1",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="j.kim",
        src_ip="198.51.100.77",
        dst_component="web_app",
        hostname="web-01.prod",
        details={"uri_path": "/admin"},
    )

    mit, ev0 = ar.evaluate_event(base_ev)
    assert not mit and ev0.outcome == "success"

    ar.apply_action("block_ip", "198.51.100.77", "Wazuh Firewall Drop")
    mit, ev1 = ar.evaluate_event(base_ev)
    assert mit and ev1.outcome == "blocked"
    assert ev1.details["active_response_action"] == "block_ip"
    assert ev1.details["status_code"] == 403
    assert ar.revoke_action("block_ip", "198.51.100.77") is True

    ar.apply_action("isolate_host", "web-01.prod", "EDR Quarantine")
    mit, ev2 = ar.evaluate_event(base_ev)
    assert mit and ev2.outcome == "blocked"
    assert ev2.details["active_response_action"] == "isolate_host"
    ar.revoke_action("isolate_host", "web-01.prod")

    ar.apply_action("lock_user", "j.kim", "IdP Suspend")
    mit, ev3 = ar.evaluate_event(base_ev)
    assert mit and ev3.outcome == "failure"
    assert ev3.details["failure_reason"] == "account_locked_by_soar"
    assert ev3.details["active_response_action"] == "lock_user"
    snap = ar.snapshot()
    assert len(snap["locked_users"]) == 1
    ar.clear()
    assert ar.snapshot() == {"blocked_ips": [], "isolated_hosts": [], "locked_users": []}


def test_live_manager_now_anchored_multihost_udp_injection_and_soar_containment() -> None:
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    port = udp_srv.getsockname()[1]
    received: list[str] = []
    stop_recv = threading.Event()

    def _recv_loop() -> None:
        udp_srv.settimeout(0.25)
        while not stop_recv.is_set():
            try:
                data, _ = udp_srv.recvfrom(65535)
                received.append(data.decode("utf-8", errors="replace"))
            except TimeoutError:
                continue
            except OSError:
                break

    t = threading.Thread(target=_recv_loop, daemon=True)
    t.start()
    mgr = LiveSessionManager()
    try:
        st = mgr.start(
            spec,
            ScaleConfig(preset=ScalePreset.TINY, volume_profile=VolumeProfile.REALISTIC, threat_ratio=0.0, seed=42),
            SyslogSink("127.0.0.1", port=port, protocol="udp", line_format="wazuh_raw", strip_labels=True),
            speed=4.0,
            tick_seconds=0.25,
            strip_labels=True,
        )
        assert st["running"] is True
        assert st["virtual_host_count"] >= 5

        inj = mgr.inject_attack("web_exploit_and_bruteforce", seed=12345, time_scale=10.0)
        assert inj["scenario_id"] == "web_exploit_and_bruteforce"
        assert inj["seed"] == 12345
        assert inj["total_steps"] >= 2

        attacker_ip = inj["attacker_ips"][0]
        mgr.apply_action("block_ip", attacker_ip, "Test SOAR Block")

        time.sleep(1.2)
        cur = mgr.status()
        assert cur["events_sent"] >= 4
        assert cur["failed_events"] == 0
        assert len(cur["recent_events"]) >= 4

        hosts_seen = {ev["hostname"] for ev in cur["recent_events"]}
        assert len(hosts_seen) >= 2
        now = datetime.now(timezone.utc)
        sample_ts = datetime.fromisoformat(cur["recent_events"][0]["timestamp"].replace("Z", "+00:00"))
        assert abs((now - sample_ts).total_seconds()) < 15.0

        inj_after = next(i for i in cur["injections"] if i["injection_id"] == inj["injection_id"])
        assert inj_after["status"] == "contained_by_soar"
        assert inj_after["blocked_by_action"] == "block_ip"

        reinj = mgr.reinject_attack(inj["injection_id"], time_scale=10.0)
        assert reinj["scenario_id"] == inj["scenario_id"]
        assert reinj["seed"] == inj["seed"]
        assert reinj["reinjected_from"] == inj["injection_id"]

        assert len(received) >= 4
        joined = "\n".join(received)
        assert "is_malicious" not in joined
        assert "T1190" not in joined

        ak = mgr.answer_key()
        assert ak["injection_count"] == 2
        assert attacker_ip in ak["ioc_summary"]["attacker_ips"]
    finally:
        mgr.stop()
        stop_recv.set()
        t.join(timeout=2.0)
        udp_srv.close()

    assert ActorNature.THREAT.value == "threat"
    snip = build_wazuh_setup_snippet(port=5514, api_port=8767)
    assert "<port>5514</port>" in snip["ossec_remote_xml"]
    assert "/api/v1/live/actions" in snip["active_response_curl"]


def test_live_api_lifecycle_and_cli_preview() -> None:
    client = TestClient(app_mod)
    arch_yaml = (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8")

    try:
        r_409 = client.post("/api/v1/live/inject", json={"scenario_id": "web_exploit_and_bruteforce"})
        assert r_409.status_code == 409

        r_start = client.post(
            "/api/v1/live/start",
            json={
                "content": arch_yaml,
                "format": "topology",
                "sink_type": "preview-only",
                "speed": 2.0,
                "tick_seconds": 0.25,
                "strip_labels": True,
                "scale": {"preset": "tiny", "volume_profile": "compact", "seed": 7},
            },
        )
        assert r_start.status_code == 200
        assert r_start.json()["running"] is True

        r_inj = client.post(
            "/api/v1/live/inject",
            json={"scenario_id": "cloud_imds_ssrf", "seed": 777, "time_scale": 10.0},
        )
        assert r_inj.status_code == 200
        inj = r_inj.json()["injection"]
        assert inj["seed"] == 777

        time.sleep(0.7)
        r_st = client.get("/api/v1/live/status")
        assert r_st.status_code == 200
        assert r_st.json()["events_sent"] >= 2

        r_ar = client.post(
            "/api/v1/live/actions",
            json={"action_type": "block_ip", "target": "203.0.113.55", "reason": "API Test"},
        )
        assert r_ar.status_code == 200
        assert len(r_ar.json()["active_responses"]["blocked_ips"]) == 1

        r_rev = client.post(
            "/api/v1/live/actions/revoke",
            json={"action_type": "block_ip", "target": "203.0.113.55"},
        )
        assert r_rev.status_code == 200 and r_rev.json()["removed"] is True

        r_reinj = client.post(
            "/api/v1/live/reinject",
            json={"injection_id": inj["injection_id"], "time_scale": 10.0},
        )
        assert r_reinj.status_code == 200
        assert r_reinj.json()["injection"]["seed"] == 777

        r_ak = client.get("/api/v1/live/answer-key")
        assert r_ak.status_code == 200
        assert r_ak.json()["injection_count"] == 2
    finally:
        r_stop = client.post("/api/v1/live/stop")
        assert r_stop.status_code == 200
        assert r_stop.json()["running"] is False
        LIVE_MANAGER.stop()

    mem = MemoryRingSink(maxlen=5)
    assert mem.send_batch([]) == (0, 0, [])

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        [
            "live",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--sink",
            "preview-only",
            "--duration-seconds",
            "1.5",
            "--tick-seconds",
            "0.3",
            "--inject-scenario",
            "web_exploit_and_bruteforce",
            "--inject-delay",
            "0.1",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Live session stopped!" in res.output
    assert "Injected attack:" in res.output


def test_audit_regressions_guardrail_idempotency_stripped_lock_and_error_clear() -> None:
    from datetime import datetime, timezone

    from archsim.llm.guardrails import sanitize_actor_identity, sanitize_event_details
    from archsim.models import ActorCategory, LogSourceType, SecurityEvent, Severity

    once = sanitize_event_details({"pivot_from_actor_id": "external_attacker_0001"}, True)
    twice = sanitize_event_details(once, True)
    assert once["pivot_from_actor_id"].startswith("actor_")
    assert twice["pivot_from_actor_id"] == once["pivot_from_actor_id"]

    raw_actor_id = "insider_threat_0001"
    raw_username = "insider_threat_01"
    _, stripped_user = sanitize_actor_identity(raw_actor_id, raw_username, True)
    assert stripped_user.startswith("user_")
    ev = SecurityEvent(
        event_id="ev-lock-test",
        timestamp=datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
        log_source=LogSourceType.IDP_AUTH,
        vendor="okta",
        event_type="sso_login",
        action="login",
        outcome="success",
        severity=Severity.MEDIUM,
        actor_id=raw_actor_id,
        actor_category=ActorCategory.INSIDER_THREAT,
        username=raw_username,
        src_ip="10.20.1.5",
        dst_component="okta_sso",
    )
    ar = ActiveResponseState()
    ar.apply_action("lock_user", stripped_user, "SOAR stripped-user lock")
    mitigated, updated = ar.evaluate_event(ev)
    assert mitigated is True
    assert updated.outcome == "failure"
    assert updated.details["active_response_action"] == "lock_user"

    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    mgr = LiveSessionManager()
    sink = MemoryRingSink(maxlen=50)
    try:
        mgr.start(
            spec,
            ScaleConfig(preset=ScalePreset.TINY, volume_profile="compact", seed=11),
            sink,
            speed=1.0,
            tick_seconds=5.0,
            strip_labels=True,
        )
        mgr._last_error = "transient network error"
        mgr._tick_once()
        assert mgr.status()["last_error"] is None
    finally:
        mgr.stop()


def test_purple_team_blind_drill_masking_tick_and_scorecard() -> None:
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    mgr = LiveSessionManager()
    sink = MemoryRingSink(maxlen=200)
    try:
        mgr.start(
            spec,
            ScaleConfig(preset=ScalePreset.TINY, volume_profile="compact", seed=42),
            sink,
            speed=4.0,
            tick_seconds=10.0,
            strip_labels=True,
        )
        drill = mgr.start_drill(
            scenario_ids=["web_exploit_and_bruteforce", "phishing_edr_c2"],
            count=2,
            interval_seconds=2.0,
            jitter_seconds=0.0,
            time_scale=4.0,
            blind=True,
            seed=7,
        )
        assert drill["active"] is True
        assert drill["total_steps"] == 2
        assert all("hidden" in s["scenario_id"] for s in drill["steps"])

        mgr._tick_once()
        st = mgr.status()
        assert st["drill"]["injected_count"] == 1
        assert st["drill"]["remaining_count"] == 1
        assert all("hidden" in inj["scenario_id"] for inj in st["injections"] if inj["from_drill"])

        ak_mid = mgr.answer_key()
        assert ak_mid["injection_count"] == 1
        attacker_ip = ak_mid["ioc_summary"]["attacker_ips"][0]
        assert ak_mid["scorecard"]["containment_rate_pct"] == 0.0
        mgr.apply_action("block_ip", attacker_ip, "Blind drill containment")
        ak_after = mgr.answer_key()
        assert attacker_ip in ak_after["scorecard"]["mitigated_attacker_ips"]

        stopped = mgr.stop_drill()
        assert stopped["active"] is False
        assert any(s["status"] == "cancelled" for s in stopped["steps"])
        assert all("hidden" not in s["scenario_id"] for s in stopped["steps"])
    finally:
        mgr.stop()


def test_api_live_drill_start_stop_and_conflict() -> None:
    client = TestClient(app_mod)
    client.post("/api/v1/live/stop")

    conflict = client.post("/api/v1/live/drill/start", json={"count": 2})
    assert conflict.status_code == 409

    content = (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8")
    try:
        r_start = client.post(
            "/api/v1/live/start",
            json={
                "content": content,
                "format": "topology",
                "sink_type": "preview-only",
                "tick_seconds": 1.0,
                "scale": {"preset": "tiny", "volume_profile": "compact", "seed": 42},
            },
        )
        assert r_start.status_code == 200
        r_drill = client.post(
            "/api/v1/live/drill/start",
            json={"count": 2, "interval_seconds": 10.0, "blind": True},
        )
        assert r_drill.status_code == 200
        d = r_drill.json()["drill"]
        assert d["active"] is True and d["total_steps"] == 2
        assert all("hidden" in s["scenario_id"] for s in d["steps"])

        r_stop = client.post("/api/v1/live/drill/stop")
        assert r_stop.status_code == 200
        assert r_stop.json()["drill"]["active"] is False
    finally:
        client.post("/api/v1/live/stop")


def test_live_aar_scoring_history_and_adaptive_evasion(tmp_path: Path, monkeypatch) -> None:
    """Verify POST /api/v1/live/aar + AAR history persistence + adaptive_evasion IP rotation."""
    monkeypatch.setenv("ARCHSIM_WORKSPACE_DIR", str(tmp_path / "ws"))
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    mgr = LiveSessionManager()
    try:
        mgr.start(
            spec,
            ScaleConfig(preset="tiny", volume_profile="compact", seed=11),
            MemoryRingSink(maxlen=200),
            tick_seconds=10.0,
            adaptive_evasion=True,
        )
        inj = mgr.inject_attack("web_exploit_and_bruteforce", seed=99, time_scale=50.0)
        assert inj["total_steps"] >= 2
        orig_ip = inj["attacker_ips"][0]
        mgr.apply_action("block_ip", orig_ip, "Block initial attacker IP")
        # Force queued step delivery immediately to trigger adaptive evasion
        with mgr._lock:
            mgr._attack_queue = [(0.0, seq, iid, ev) for _, seq, iid, ev in mgr._attack_queue]
        mgr._tick_once()
        st = mgr.status()
        inj_after = st["injections"][0]
        assert inj_after["evasion_attempted"] is True
        assert inj_after["evasion_count"] == 1
        assert len(inj_after["attacker_ips"]) >= 2

        aar = mgr.generate_aar(lang="ko")
        assert aar["grade"] in {"S", "A", "B", "C", "D", "F"}
        assert "블라인드 드릴 AAR" in aar["markdown"]
    finally:
        mgr.stop()

    client = TestClient(app_mod)
    r_save = client.post(
        "/api/v1/workspace/aar-history",
        json={
            "mission_id": aar["mission_id"],
            "mission_title": aar["mission_title"],
            "architecture_name": aar["architecture_name"],
            "grade": aar["grade"],
            "score": aar["score"],
            "mttr_seconds": aar["mttr_seconds"],
            "contained_injections": aar["contained_injections"],
            "total_injections": aar["total_injections"],
            "early_interception_pct": aar["early_interception_pct"],
            "false_positives": aar["false_positives"],
            "markdown": aar["markdown"],
        },
    )
    assert r_save.status_code == 200
    saved_id = r_save.json()["item"]["id"]
    r_list = client.get("/api/v1/workspace/aar-history")
    assert r_list.status_code == 200
    assert any(it["id"] == saved_id for it in r_list.json()["items"])
    assert client.delete(f"/api/v1/workspace/aar-history/{saved_id}").status_code == 200


def test_live_session_auto_stop_timer() -> None:
    import time as _time

    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    mgr = LiveSessionManager()
    try:
        st = mgr.start(
            spec,
            ScaleConfig(preset="tiny", volume_profile="compact", seed=7),
            MemoryRingSink(maxlen=50),
            tick_seconds=0.1,
            max_duration_minutes=0.01,
            use_llm=False,
        )
        assert st["running"] is True
        assert st["max_duration_minutes"] == 0.01
        assert st["remaining_seconds"] is not None and 0.0 < st["remaining_seconds"] <= 1.0
        deadline = _time.monotonic() + 3.0
        while _time.monotonic() < deadline:
            cur = mgr.status()
            if not cur["running"]:
                break
            _time.sleep(0.1)
        final = mgr.status()
        assert final["running"] is False
        assert final["auto_stopped"] is True
        assert final["remaining_seconds"] is None
    finally:
        mgr.stop()


def test_live_volume_profiles_scale_and_emit_endpoint_bg_noise() -> None:
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    now = datetime(2026, 12, 29, 10, 0, tzinfo=timezone.utc)
    counts: dict[str, int] = {}
    for prof in ("compact", "realistic", "high_noise"):
        mgr = LiveSessionManager()
        try:
            sink = MemoryRingSink(maxlen=500)
            mgr.start(
                spec,
                ScaleConfig(preset="small", volume_profile=prof, seed=42),
                sink,
                tick_seconds=1.0,
                speed=1.0,
                use_llm=False,
            )
            base_c, bg_c = mgr._compute_tick_counts(now)
            counts[prof] = base_c + bg_c
            if prof == "realistic":
                mgr._tick_once()
                mgr.stop()
                captured = list(sink.captured)
                ep_hosts = {ev.hostname for ev in captured if ev.dst_component == "endpoint" and ev.hostname}
                srv_hosts = {ev.hostname for ev in captured if ev.dst_component != "endpoint" and ev.hostname}
                assert len(ep_hosts) >= 3
                assert len(srv_hosts) >= 2
        finally:
            mgr.stop()
    assert counts["compact"] <= 120
    assert counts["realistic"] > counts["compact"]
    assert counts["high_noise"] > counts["realistic"]
    assert counts["high_noise"] > 140

    mgr2 = LiveSessionManager()
    try:
        mgr2.start(
            spec,
            ScaleConfig(preset="small", volume_profile="compact", seed=42),
            MemoryRingSink(maxlen=100),
            tick_seconds=1.0,
            speed=1.0,
            events_per_agent_per_min=300.0,
            max_events_per_tick=1500,
            use_llm=False,
        )
        b2, bg2 = mgr2._compute_tick_counts(now)
        assert b2 + bg2 >= 200
        st2 = mgr2.status()
        assert st2["events_per_agent_per_min"] == 300.0
        assert st2["max_events_per_tick"] == 1500
    finally:
        mgr2.stop()


def test_live_reuses_telemetry_plan_and_runs_episodes_and_gray_area() -> None:
    from archsim.llm.content import build_fallback_telemetry_plan

    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    custom_plan = build_fallback_telemetry_plan(spec)
    custom_plan.source = "llm"
    custom_plan.domain.industry = "tax-erp-custom"
    custom_plan.domain.benign_win_processes = [
        ("explorer.exe", "TaxReceiptPOS.exe", r"C:\Program Files\TaxPOS\TaxReceiptPOS.exe --issue"),
    ]
    custom_plan.domain.benign_unix_processes = [
        ("systemd", "tax-batch-worker", "/opt/taxpos/tax-batch-worker --daily"),
    ]
    custom_plan.domain.cloud_operations = [
        ("kms:Sign", "arn:aws:kms:ap-northeast-2:123456789012:key/tax-receipt"),
    ]

    client = TestClient(app_mod)
    client.post("/api/v1/live/stop")
    try:
        r = client.post(
            "/api/v1/live/start",
            json={
                "architecture": spec.model_dump(mode="json"),
                "sink_type": "preview-only",
                "scale": {"preset": "tiny", "volume_profile": "realistic", "seed": 11},
                "tick_seconds": 1.0,
                "telemetry_plan": custom_plan.model_dump(mode="json"),
                "use_llm": False,
            },
        )
        assert r.status_code == 200
        st = r.json()
        assert st["telemetry_plan_source"] == "llm"
        assert st["telemetry_plan_summary"]["industry"] == "tax-erp-custom"
        assert st["telemetry_plan_summary"]["process_count"] == 2
        assert st["telemetry_plan_summary"]["cloud_op_count"] == 1

        gp = client.get("/api/v1/live/telemetry-plan")
        assert gp.status_code == 200
        assert gp.json()["source"] == "llm"
        assert gp.json()["telemetry_plan"]["domain"]["industry"] == "tax-erp-custom"

        mgr = LiveSessionManager()
        sink = MemoryRingSink(maxlen=500)
        try:
            mgr.start(
                spec,
                ScaleConfig(preset="small", volume_profile="realistic", seed=11),
                sink,
                telemetry_plan=custom_plan,
                tick_seconds=1.0,
                strip_labels=False,
                use_llm=False,
            )
            for _ in range(3):
                mgr._tick_once()
            st_after = mgr.status()
            assert st_after["queued_episode_steps"] > 0
            assert len(sink.captured) >= 15
        finally:
            mgr.stop()
    finally:
        client.post("/api/v1/live/stop")


def test_live_siem_deployment_plan_and_auto_provision() -> None:
    client = TestClient(app_mod)
    no_siem_yaml = (
        "name: SimpleWeb\n"
        "components:\n"
        "  - id: edge-waf\n    type: waf\n    zone: dmz\n    exposure: public\n"
        "  - id: web-app\n    type: web_app\n    zone: private_app\n    exposure: internal\n"
        "  - id: prod-db\n    type: database\n    zone: data\n    exposure: restricted\n"
    )
    r_plan = client.post("/api/v1/live/siem-plan", json={"content": no_siem_yaml, "format": "topology", "lang": "ko"})
    assert r_plan.status_code == 200, r_plan.text
    p = r_plan.json()
    assert p["has_siem_in_topology"] is False
    assert p["siem_server"]["zone"] == "management"
    assert p["siem_server"]["exposure"] == "restricted"
    assert any(pol["method"] == "wazuh_agent" and 1514 in pol["ports"] for pol in p["network_policies"])
    assert any(pol["method"] == "agentless_collector" and 514 in pol["ports"] for pol in p["network_policies"])
    assert any(pol["method"] == "deny_policy" and pol["source_zone"] == "internet" for pol in p["network_policies"])

    r_prov = client.post("/api/v1/live/siem-provision", json={"content": no_siem_yaml, "format": "topology", "lang": "ko"})
    assert r_prov.status_code == 200, r_prov.text
    prov = r_prov.json()
    assert prov["added"] is True
    assert prov["plan"]["has_siem_in_topology"] is True
    siem_nodes = [c for c in prov["architecture"]["components"] if c["type"] == "siem"]
    assert len(siem_nodes) == 1 and siem_nodes[0]["zone"] == "management" and siem_nodes[0]["exposure"] == "restricted"
    assert any(e["target"] == siem_nodes[0]["id"] for e in prov["architecture"]["edges"])


def test_live_sla_disruption_503_and_lock_user_stolen_token_evasion() -> None:
    """Verify false-positive host isolation disrupts benign HTTP traffic (503 + SLA penalty) and lock_user triggers token evasion."""
    import heapq
    import time

    from archsim.models import ActorCategory, LogSourceType, SecurityEvent, Severity

    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    mgr = LiveSessionManager()
    sink = MemoryRingSink(maxlen=500)
    try:
        mgr.start(
            spec,
            ScaleConfig(preset="small", volume_profile="realistic", seed=7),
            sink,
            tick_seconds=1.0,
            strip_labels=False,
            adaptive_evasion=True,
            use_llm=False,
        )
        # 1. Isolate a primary web/ingress component and verify HTTP 503 + SLA degradation
        web_comp = next(c.id for c in spec.components if c.type.value in ("load_balancer", "web_app", "waf", "api_gateway"))
        mgr.apply_action("isolate_host", web_comp, "False positive isolation drill")
        for _ in range(5):
            mgr._tick_once()
        st = mgr.status()
        sla = st["sla_impact"]
        assert sla["benign_total_events"] > 0
        assert sla["benign_disrupted_events"] > 0
        assert sla["sla_availability_pct"] < 100.0
        assert sla["disrupted_by_action"]["isolate_host"] > 0
        assert any(
            ev.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF)
            and ev.details.get("status_code") == 503
            and ev.details.get("failure_reason") == "host_isolated_service_unavailable"
            for ev in sink.captured
        )

        # 2. Inject cloud/IAM attack, lock initial compromised user -> adaptive stolen-token persistence evasion
        mgr.revoke_action("isolate_host", web_comp)
        inj = mgr.inject_attack("compromised_workload_k8s_secrets", seed=99, time_scale=20.0)
        inj_id = inj["injection_id"]
        with mgr._lock:
            rec = mgr._injections[inj_id]
            now_mono = time.monotonic()
            # Ensure initial step uses a lockable username and second step is a cloud/IAM step due now
            from datetime import datetime, timezone

            ts_now = datetime.now(timezone.utc)
            ev1 = SecurityEvent(
                event_id="ev-lock-1", timestamp=ts_now, log_source=LogSourceType.IDP_AUTH, vendor="okta",
                event_type="sso_login", action="login", outcome="alert", severity=Severity.HIGH,
                actor_id="att_lock", actor_category=ActorCategory.EXTERNAL_ATTACKER,
                username="emp_target", src_ip="198.51.100.77", dst_ip="10.10.0.5",
                dst_component="corp_okta", hostname="corp_okta-01", details={},
            )
            ev2 = SecurityEvent(
                event_id="ev-lock-2", timestamp=ts_now, log_source=LogSourceType.CLOUD_AUDIT, vendor="aws_iam",
                event_type="iam_policy_tamper", action="PutRolePolicy", outcome="alert", severity=Severity.CRITICAL,
                actor_id="att_lock", actor_category=ActorCategory.EXTERNAL_ATTACKER,
                username="emp_target", src_ip="10.10.2.9", dst_ip="10.10.0.1",
                dst_component="aws_iam", hostname="aws_iam-01", details={},
            )
            mgr._attack_queue.clear()
            heapq.heappush(mgr._attack_queue, (now_mono - 1.0, 1, inj_id, ev1))
            heapq.heappush(mgr._attack_queue, (now_mono - 0.5, 2, inj_id, ev2))
            rec.total_steps = 2
            rec.delivered_steps = 0
            rec.evasion_attempted = False
            if "emp_target" not in rec.compromised_users:
                rec.compromised_users.append("emp_target")
            if "emp_target" not in rec.sanitized_users:
                rec.sanitized_users.append("emp_target")
            mgr._contained_injections.discard(inj_id)

        mgr.apply_action("lock_user", "emp_target", "Lock suspected user")
        with mgr._lock:
            assert mgr._injections[inj_id].status == "running"
            assert inj_id not in mgr._contained_injections

        mgr._tick_once()
        with mgr._lock:
            rec_after = mgr._injections[inj_id]
            assert rec_after.evasion_attempted is True
            assert rec_after.evasion_count >= 1
            alt_users = [u for u in rec_after.compromised_users if u.startswith("svc-token-")]
            assert alt_users
            assert alt_users[0] in rec_after.sanitized_users
            assert rec_after.status == "running"

        # Locking the rotated stolen-token service account now contains the attack
        mgr.apply_action("lock_user", alt_users[0], "Lock rotated token")
        with mgr._lock:
            assert mgr._injections[inj_id].status == "contained_by_soar"

        # 3. AAR includes SLA fields and penalty when disrupted
        aar = mgr.generate_aar(lang="en")
        assert "sla_availability_pct" in aar
        assert "benign_disrupted_events" in aar
        assert aar["benign_disrupted_events"] > 0
        assert "SLA Availability" in aar["markdown"]
    finally:
        mgr.stop()
