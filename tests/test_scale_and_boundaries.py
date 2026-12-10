"""Tests for WBS 5.1: 5,000-actor scale benchmark, extreme boundaries, and full regression."""

from __future__ import annotations

import json
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from archsim.evaluator import evaluate_sigma_rules, load_sigma_rules_path
from archsim.exporters import export_events, write_events_stream
from archsim.models import ActorCategory, ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_path, parse_architecture_text
from archsim.predictor import predict_actors
from archsim.simulator import simulate_telemetry, stream_telemetry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_FIXED_TIME = datetime(2026, 12, 10, 12, 0, tzinfo=timezone.utc)

_INTERNAL_CATEGORIES = frozenset(
    {
        ActorCategory.INTERNAL_EMPLOYEE,
        ActorCategory.INTERNAL_DEVELOPER,
        ActorCategory.PRIVILEGED_ADMIN,
        ActorCategory.SERVICE_ACCOUNT,
        ActorCategory.CICD_AUTOMATION,
        ActorCategory.SECURITY_AGENT,
        ActorCategory.COMPROMISED_ENDPOINT,
        ActorCategory.INSIDER_THREAT,
        ActorCategory.COMPROMISED_SERVICE,
    }
)


def test_5000_actor_enterprise_benchmark_uniqueness_memory_and_determinism(tmp_path: Path):
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    cfg = ScaleConfig(
        preset=ScalePreset.ENTERPRISE,
        total_actors=5000,
        threat_ratio=0.05,
        duration_minutes=60,
        events_per_actor=6.0,
        start_time=_FIXED_TIME,
        seed=42,
    )

    pred = predict_actors(spec, cfg, use_llm=False)
    assert pred.total_actors == 5000
    assert len(pred.actors) == 5000

    # Global uniqueness guarantees at 5,000-actor scale
    actor_ids = [a.actor_id for a in pred.actors]
    assert len(set(actor_ids)) == 5000

    endpoints = [a.endpoint for a in pred.actors if a.endpoint is not None]
    assert len(endpoints) > 1000
    assert len({ep.hostname for ep in endpoints}) == len(endpoints)
    assert len({ep.local_ip for ep in endpoints}) == len(endpoints)
    assert len({ep.mac_address for ep in endpoints}) == len(endpoints)
    assert len({ep.edr_agent_id for ep in endpoints}) == len(endpoints)

    internal_ips = [a.source_ip for a in pred.actors if a.category in _INTERNAL_CATEGORIES]
    assert len(set(internal_ips)) == len(internal_ips)

    # Sorted external-merge streaming benchmark + tracemalloc budget
    out_ndjson = tmp_path / "events_5k.ndjson"
    tracemalloc.start()
    t0 = time.perf_counter()
    try:
        stream = stream_telemetry(
            spec,
            cfg,
            prediction=pred,
            use_llm=False,
            sort_events=True,
            chunk_size=2500,
        )
        count = write_events_stream(stream, out_ndjson, fmt="ndjson")
        elapsed = time.perf_counter() - t0
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert count >= 25_000
    assert peak_bytes < 64 * 1024 * 1024, f"5k peak RAM too high: {peak_bytes / (1024 * 1024):.1f} MiB"
    # Coverage instrumentation (pytest-cov) adds heavy per-line tracing overhead on 35k+ events
    is_cov = "coverage" in sys.modules or sys.gettrace() is not None
    time_budget = 180.0 if is_cov else 45.0
    assert elapsed < time_budget, f"5k sorted stream took too long: {elapsed:.2f}s (limit {time_budget}s)"

    prev_ts = ""
    seen_event_ids: set[str] = set()
    with out_ndjson.open("r", encoding="utf-8") as fh:
        for line in fh:
            obj = json.loads(line)
            ts = obj["timestamp"]
            assert ts >= prev_ts
            prev_ts = ts
            seen_event_ids.add(obj["event_id"])
    assert len(seen_event_ids) == count

    # Unsorted O(1) stream + 7-rule Sigma benchmark matches event total cleanly
    rules = load_sigma_rules_path(EXAMPLES / "sigma_rules.yaml")
    stream_unsorted = stream_telemetry(spec, cfg, prediction=pred, use_llm=False, sort_events=False)
    rep = evaluate_sigma_rules(stream_unsorted, rules)
    assert rep.total_events == count
    assert rep.true_positives + rep.false_negatives == rep.malicious_events
    assert rep.false_positives + rep.true_negatives == rep.benign_events
    assert rep.precision >= 0.9
    assert rep.mttd_seconds is not None and rep.mttd_seconds >= 0.0


def test_extreme_scale_boundaries_and_seed_determinism():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)

    # Minimum bounds: 1 actor, 0% threat, 1-minute window, 1 event/actor
    min_cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=1,
        threat_ratio=0.0,
        duration_minutes=1,
        events_per_actor=1.0,
        start_time=_FIXED_TIME,
        seed=7,
    )
    sim_min = simulate_telemetry(spec, min_cfg, use_llm=False)
    assert sim_min.summary.total_actors == 1
    assert sim_min.summary.malicious_events == 0
    assert len(sim_min.events) >= 1
    end_1m = datetime(2026, 12, 10, 12, 1, tzinfo=timezone.utc)
    assert all(_FIXED_TIME <= ev.timestamp <= end_1m for ev in sim_min.events)

    # Maximum threat ratio (50%) & maximum 7-day window (10,080 min)
    max_cfg = ScaleConfig(
        preset=ScalePreset.CUSTOM,
        total_actors=20,
        threat_ratio=0.5,
        duration_minutes=10080,
        events_per_actor=2.0,
        start_time=_FIXED_TIME,
        seed=99,
    )
    sim_max = simulate_telemetry(spec, max_cfg, use_llm=False)
    assert sim_max.prediction.threat_actors == 10
    end_7d = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)
    assert all(_FIXED_TIME <= ev.timestamp <= end_7d for ev in sim_max.events)

    # Byte-identical reproducibility for identical seed & start_time
    det_cfg = ScaleConfig(
        preset=ScalePreset.TINY,
        threat_ratio=0.2,
        events_per_actor=3.0,
        start_time=_FIXED_TIME,
        seed=1234,
    )
    run_a = simulate_telemetry(spec, det_cfg, use_llm=False)
    run_b = simulate_telemetry(spec, det_cfg, use_llm=False)
    assert run_a.summary.model_dump() == run_b.summary.model_dump()
    for fmt in ("json", "ocsf", "native", "syslog", "cef"):
        assert export_events(run_a.events, fmt=fmt) == export_events(run_b.events, fmt=fmt)

    rules = load_sigma_rules_path(EXAMPLES / "sigma_rules.yaml")
    assert evaluate_sigma_rules(run_a.events, rules).model_dump() == evaluate_sigma_rules(run_b.events, rules).model_dump()


def test_all_parsers_all_nine_formats_and_boundary_rejections():
    compose_yaml = """
services:
  web:
    image: nginx:alpine
    ports:
      - "443:443"
    depends_on:
      - db
  db:
    image: postgres:16
"""
    specs = [
        parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False),
        parse_architecture_path(EXAMPLES / "aws_infra.tf", use_llm=False),
        parse_architecture_path(EXAMPLES / "k8s_workloads.yaml", use_llm=False),
        parse_architecture_text(compose_yaml, fmt="docker_compose", use_llm=False),
        parse_architecture_path(EXAMPLES / "korean_nl.txt", use_llm=False),
        parse_architecture_text("Public WAF and EKS microservices with PostgreSQL and Okta SSO", fmt="natural_language", use_llm=False),
    ]

    all_formats = ("json", "ndjson", "ocsf", "syslog", "cef", "cloudtrail", "okta", "crowdstrike", "native")
    for idx, spec in enumerate(specs):
        assert len(spec.components) > 0
        evs = list(
            stream_telemetry(
                spec,
                ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.15, events_per_actor=2.0, start_time=_FIXED_TIME, seed=10 + idx),
                use_llm=False,
            )
        )
        assert len(evs) > 0
        for fmt in all_formats:
            rendered = export_events(evs, fmt=fmt, strip_labels=True)
            assert rendered.strip()
            assert "is_malicious" not in rendered
            assert "archsim_ground_truth" not in rendered
            if fmt != "json":
                assert all("\r" not in ln for ln in rendered.splitlines())

    # Invalid boundary rejections
    with pytest.raises(ValidationError):
        ScaleConfig(total_actors=0)
    with pytest.raises(ValidationError):
        ScaleConfig(threat_ratio=0.8)
    with pytest.raises(ValidationError):
        ScaleConfig(duration_minutes=0)
    with pytest.raises(ValueError, match="chunk_size"):
        stream_telemetry(specs[0], chunk_size=0)
    with pytest.raises(ValueError):
        parse_architecture_text("   \n  ", use_llm=False)
