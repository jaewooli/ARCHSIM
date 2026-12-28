"""Tests for V2 #4: Session fingerprints (session_id / TLS JA3) and causal World State ripples."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from archsim.exporters import export_events
from archsim.guardrails import has_leak_marker
from archsim.models import LogSourceType, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_path
from archsim.simulator import simulate_telemetry, stream_telemetry
from archsim.simulator.world_state import _BROWSER_JA3_POOL, _OFFENSIVE_JA3_POOL

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_session_id_and_ja3_fingerprints_consistent_and_preserved_on_strip() -> None:
    """Actors emit consistent session_id & realistic tls_ja3 across TLS/auth logs, preserved under strip_labels=True."""
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    cfg = ScaleConfig(
        preset=ScalePreset.TINY,
        duration_minutes=30,
        events_per_actor=4.0,
        threat_ratio=0.15,
        attack_scenarios=["web_exploit_and_bruteforce"],
        seed=42,
    )
    sim = simulate_telemetry(spec, cfg, use_llm=False)

    tls_events = [e for e in sim.events if e.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF, LogSourceType.IDP_AUTH)]
    assert len(tls_events) >= 20
    assert all(isinstance(e.details.get("tls_ja3"), str) and len(e.details["tls_ja3"]) == 32 for e in tls_events)
    assert all(isinstance(e.details.get("session_id"), str) and e.details["session_id"].startswith("sess-") for e in tls_events)

    # Benign browser users vs external attackers use distinct JA3 pools
    benign_ja3s = {e.details["tls_ja3"] for e in tls_events if not e.labels.get("is_malicious") and e.actor_category.value == "external_customer"}
    threat_ja3s = {e.details["tls_ja3"] for e in tls_events if e.labels.get("is_malicious") and e.actor_category.value == "external_attacker"}
    assert benign_ja3s and benign_ja3s.issubset(set(_BROWSER_JA3_POOL))
    assert threat_ja3s and threat_ja3s.issubset(set(_OFFENSIVE_JA3_POOL))

    # strip_labels=True preserves session_id & tls_ja3 in Wazuh JSON while stripping ground truth
    wazuh_out = export_events(tls_events[:30], fmt="wazuh", strip_labels=True)
    assert "tls_ja3" in wazuh_out and "session_id" in wazuh_out
    assert "is_malicious" not in wazuh_out and not has_leak_marker(wazuh_out)
    for ln in wazuh_out.splitlines():
        json.loads(ln)


def test_world_state_causal_ripples_for_ransomware_lockout_and_workload() -> None:
    """Ransomware -> HTTP 503 outage, impossible travel -> user lockout, container escape -> K8s CrashLoopBackOff."""
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)

    # 1. Ransomware -> service_outage_503 after encryption
    sim_rw = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.TINY,
            duration_minutes=30,
            threat_ratio=0.15,
            attack_scenarios=["ransomware_encryption_chain"],
            seed=42,
        ),
        use_llm=False,
    )
    rw_attacks = [e for e in sim_rw.events if e.labels.get("scenario_id") == "ransomware_encryption_chain" and e.outcome != "blocked"]
    rw_ripples = [e for e in sim_rw.events if e.labels.get("causal_trigger") == "ransomware_outage"]
    assert rw_attacks and len(rw_ripples) >= 1
    assert all(r.event_type == "service_outage_503" and r.details.get("status_code") == 503 for r in rw_ripples)
    assert all(r.labels.get("is_malicious") is False for r in rw_ripples)
    assert min(r.timestamp for r in rw_ripples) >= min(a.timestamp for a in rw_attacks)

    # 2. Impossible travel -> legit_user_login_locked after takeover
    sim_it = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.TINY,
            duration_minutes=30,
            threat_ratio=0.15,
            attack_scenarios=["impossible_travel_account_takeover"],
            seed=42,
        ),
        use_llm=False,
    )
    lock_ripples = [e for e in sim_it.events if e.labels.get("causal_trigger") == "account_lockout"]
    assert len(lock_ripples) >= 1
    assert all(r.event_type == "legit_user_login_locked" and r.details.get("failure_reason") == "account_locked_out" for r in lock_ripples)

    # 3. Container escape -> pod_crashloop_restart after compromise + exact stream parity
    cfg_ce = ScaleConfig(
        preset=ScalePreset.TINY,
        duration_minutes=30,
        threat_ratio=0.15,
        attack_scenarios=["container_escape_host_takeover"],
        start_time=datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
        seed=42,
    )
    sim_ce = simulate_telemetry(spec, cfg_ce, use_llm=False)
    ce_ripples = [e for e in sim_ce.events if e.labels.get("causal_trigger") == "workload_instability"]
    assert len(ce_ripples) >= 1
    assert all(r.event_type == "pod_crashloop_restart" and r.details.get("k8s_reason") == "CrashLoopBackOff" for r in ce_ripples)

    streamed = list(stream_telemetry(spec, cfg_ce, use_llm=False, sort_events=True, chunk_size=100))
    assert [e.event_id for e in streamed] == [e.event_id for e in sim_ce.events]
