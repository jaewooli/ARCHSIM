"""Tests for V2 Roadmap #9: Live Continuous SIEM Lab Engine, API, and CLI."""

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
from archsim.simulator.live_engine import (
    LIVE_MANAGER,
    ActiveResponseState,
    LiveSessionManager,
    MemoryRingSink,
    build_wazuh_setup_snippet,
)
from archsim.sinks import SyslogSink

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

        # Apply Active Response block_ip for the injected attacker IP immediately
        attacker_ip = inj["attacker_ips"][0]
        mgr.apply_action("block_ip", attacker_ip, "Test SOAR Block")

        time.sleep(1.2)
        cur = mgr.status()
        assert cur["events_sent"] >= 4
        assert cur["failed_events"] == 0
        assert len(cur["recent_events"]) >= 4

        # Verify distinct virtual hosts emitted logs near current wall-clock time
        hosts_seen = {ev["hostname"] for ev in cur["recent_events"]}
        assert len(hosts_seen) >= 2
        now = datetime.now(timezone.utc)
        sample_ts = datetime.fromisoformat(cur["recent_events"][0]["timestamp"].replace("Z", "+00:00"))
        assert abs((now - sample_ts).total_seconds()) < 15.0

        # Verify closed-loop SOAR containment stopped the injected attack
        inj_after = next(i for i in cur["injections"] if i["injection_id"] == inj["injection_id"])
        assert inj_after["status"] == "contained_by_soar"
        assert inj_after["blocked_by_action"] == "block_ip"

        # Time-shift re-injection keeps exact same scenario_id and seed
        reinj = mgr.reinject_attack(inj["injection_id"], time_scale=10.0)
        assert reinj["scenario_id"] == inj["scenario_id"]
        assert reinj["seed"] == inj["seed"]
        assert reinj["reinjected_from"] == inj["injection_id"]

        # Verify Wazuh raw UDP packets arrived stripped of ground-truth markers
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
        # Inject before start returns 409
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

    # MemoryRingSink smoke check
    mem = MemoryRingSink(maxlen=5)
    assert mem.send_batch([]) == (0, 0, [])

    # CLI `archsim live` smoke test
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
