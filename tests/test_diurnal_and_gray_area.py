from __future__ import annotations

import json
import random
from datetime import datetime, timezone
from pathlib import Path

from archsim.exporters import export_events
from archsim.llm.guardrails import has_leak_marker
from archsim.models import ScaleConfig, ScalePreset, VolumeProfile
from archsim.parsers import parse_architecture_path
from archsim.simulator import simulate_telemetry
from archsim.simulator.gray_area import diurnal_hour_weight, sample_diurnal_timestamp

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_diurnal_curve_peaks_in_business_hours_and_top_of_hour_spikes() -> None:
    assert diurnal_hour_weight(10) > diurnal_hour_weight(3) * 5.0

    rng = random.Random(42)
    start_dt = datetime(2026, 12, 26, 0, 0, 0, tzinfo=timezone.utc)
    window_sec = 24 * 3600

    samples = [sample_diurnal_timestamp(rng, start_dt, window_sec, batch_spike_prob=0.20) for _ in range(3000)]
    biz_count = sum(1 for ts in samples if 9 <= ts.hour <= 17)
    night_count = sum(1 for ts in samples if 0 <= ts.hour <= 5)
    top_of_hour = sum(1 for ts in samples if ts.minute <= 3)

    assert (biz_count / 9.0) > (night_count / 6.0) * 3.0
    assert top_of_hour / len(samples) > 0.15


def test_gray_area_benign_episodes_and_zero_leak_on_enterprise_saas() -> None:
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    cfg = ScaleConfig(
        preset=ScalePreset.TINY,
        duration_minutes=60,
        events_per_actor=3.0,
        threat_ratio=0.1,
        volume_profile=VolumeProfile.REALISTIC,
        seed=42,
    )
    sim = simulate_telemetry(spec, cfg, use_llm=False)
    actor_ids = {a.actor_id for a in sim.prediction.actors}
    comp_ids = {c.id for c in spec.components}

    gray_events = [e for e in sim.events if e.labels.get("is_gray_area") is True]
    assert len(gray_events) >= 5, f"Expected >=5 gray-area events, got {len(gray_events)}"

    gray_types = {e.labels.get("gray_area_type") for e in gray_events}
    assert "authorized_vuln_scan" in gray_types
    assert "scheduled_bulk_backup" in gray_types
    assert len(gray_types) >= 4

    for ev in gray_events:
        assert ev.labels.get("is_malicious") is False
        assert ev.actor_id in actor_ids
        assert ev.dst_component in comp_ids

    wazuh_out = export_events(gray_events, fmt="wazuh", strip_labels=True)
    assert "is_gray_area" not in wazuh_out
    assert "is_malicious" not in wazuh_out
    assert not has_leak_marker(wazuh_out)
    for ln in wazuh_out.splitlines():
        json.loads(ln)
