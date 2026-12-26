"""Tests for V2 #1: Cross-hop request correlation (WAF -> ALB -> Web App -> DB)."""

from __future__ import annotations

import json
import random
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from archsim.exporters import event_to_record, export_events
from archsim.llm_content import generate_telemetry_plan
from archsim.models import (
    ActorCategory,
    ActorNature,
    ArchitectureSpec,
    AssetType,
    BehaviorProfile,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    MockActor,
    NetworkZone,
    ScaleConfig,
    ScalePreset,
    SecurityEvent,
    Severity,
)
from archsim.simulator import simulate_telemetry
from archsim.simulator.context import TopologyContext
from archsim.simulator.cross_hop import (
    expand_downstream_hops,
    expand_threat_ingress_hops,
)


def _four_tier_spec() -> ArchitectureSpec:
    return ArchitectureSpec(
        name="four-tier-ecommerce",
        source_format="topology",
        components=[
            InfraComponent(
                id="edge_waf",
                name="Edge WAF",
                type=AssetType.WAF,
                zone=NetworkZone.DMZ,
                exposure="public",
                vendor="cloudflare",
                ip_address="198.51.100.10",
                log_sources=[LogSourceType.WAF],
            ),
            InfraComponent(
                id="public_alb",
                name="Public ALB",
                type=AssetType.LOAD_BALANCER,
                zone=NetworkZone.DMZ,
                exposure="public",
                vendor="aws_alb",
                ip_address="10.10.0.10",
                log_sources=[LogSourceType.HTTP_ACCESS],
            ),
            InfraComponent(
                id="web_app",
                name="Storefront Web App",
                type=AssetType.WEB_APP,
                zone=NetworkZone.PRIVATE_APP,
                exposure="internal",
                vendor="nginx",
                ip_address="10.20.0.20",
                log_sources=[LogSourceType.HTTP_ACCESS],
            ),
            InfraComponent(
                id="orders_db",
                name="Orders PostgreSQL",
                type=AssetType.DATABASE,
                zone=NetworkZone.DATA,
                exposure="internal",
                vendor="postgresql",
                ip_address="10.30.0.30",
                log_sources=[LogSourceType.DB_AUDIT],
            ),
        ],
        edges=[
            InfraEdge(source="edge_waf", target="public_alb", protocol="https"),
            InfraEdge(source="public_alb", target="web_app", protocol="http"),
            InfraEdge(source="web_app", target="orders_db", protocol="tcp"),
        ],
        detected_log_sources=[
            LogSourceType.WAF,
            LogSourceType.HTTP_ACCESS,
            LogSourceType.DB_AUDIT,
        ],
    )


def test_downstream_four_hop_subsecond_correlation_and_block_stop() -> None:
    """Allowed WAF request traverses WAF -> ALB -> Web App -> DB within <1s; blocked stops at WAF."""
    spec = _four_tier_spec()
    ctx = TopologyContext(spec, total_actors=20)
    plan = generate_telemetry_plan(spec, use_llm=False)
    rng = random.Random(42)
    base_ts = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
    end_dt = base_ts + timedelta(minutes=10)

    actor = MockActor(
        actor_id="cust-001",
        username="j.kim",
        display_name="J. Kim",
        role="Customer",
        geo_country="KR",
        nature=ActorNature.HUMAN,
        category=ActorCategory.EXTERNAL_CUSTOMER,
        source_ip="203.0.113.55",
        log_sources=[LogSourceType.WAF, LogSourceType.HTTP_ACCESS, LogSourceType.DB_AUDIT],
        behavior=BehaviorProfile(target_components=["edge_waf", "public_alb", "web_app"]),
    )

    root_ev = SecurityEvent(
        event_id="ev-root-1",
        timestamp=base_ts,
        log_source=LogSourceType.WAF,
        vendor="cloudflare",
        event_type="waf_allow",
        action="POST",
        outcome="success",
        severity=Severity.INFO,
        actor_id=actor.actor_id,
        actor_category=actor.category,
        username=actor.username,
        src_ip=actor.source_ip,
        dst_ip="198.51.100.10",
        dst_component="edge_waf",
        details={"http_method": "POST", "uri_path": "/api/v1/orders", "user_agent": "Mozilla/5.0"},
    )

    hops = expand_downstream_hops(
        root_ev,
        rng=rng,
        spec=spec,
        actor=actor,
        ctx=ctx,
        plan=plan,
        end_dt=end_dt,
        seq_base=100,
        actor_source_set=set(actor.log_sources),
        max_hops=3,
    )
    chain = [root_ev, *hops]
    assert [e.dst_component for e in chain] == ["edge_waf", "public_alb", "web_app", "orders_db"]

    # Sub-second total duration across all 4 hops
    elapsed_sec = (chain[-1].timestamp - chain[0].timestamp).total_seconds()
    assert 0.0 < elapsed_sec < 1.0

    # Shared trace_id & x_request_id, chained span_id -> parent_span_id, growing X-Forwarded-For
    trace_ids = {e.details["trace_id"] for e in chain}
    req_ids = {e.details["x_request_id"] for e in chain}
    assert len(trace_ids) == 1 and len(req_ids) == 1
    assert [e.details["hop_index"] for e in chain] == [1, 2, 3, 4]
    assert all(e.details["hop_total"] == 4 for e in chain)
    for prev_ev, cur_ev in zip(chain, chain[1:], strict=False):
        assert cur_ev.details["parent_span_id"] == prev_ev.details["span_id"]
        assert cur_ev.details["upstream_component"] == prev_ev.dst_component
        assert cur_ev.timestamp >= prev_ev.timestamp
    assert chain[0].details["x_forwarded_for"] == "203.0.113.55"
    assert "203.0.113.55" in chain[-1].details["x_forwarded_for"]
    assert "198.51.100.10" in chain[-1].details["x_forwarded_for"]
    assert "10.10.0.10" in chain[-1].details["x_forwarded_for"]

    # Blocked WAF request must NOT produce downstream hop logs
    blocked_ev = root_ev.model_copy(update={"event_id": "ev-blocked-1", "outcome": "blocked", "details": {}})
    assert expand_downstream_hops(
        blocked_ev,
        rng=rng,
        spec=spec,
        actor=actor,
        ctx=ctx,
        plan=plan,
        end_dt=end_dt,
        seq_base=200,
    ) == []


def test_threat_upstream_ingress_passthrough_and_strip_labels_preservation() -> None:
    """External exploit hitting web_app emits prior WAF + ALB pass-through logs with preserved trace_id."""
    spec = _four_tier_spec()
    ctx = TopologyContext(spec, total_actors=20)
    rng = random.Random(7)
    start_dt = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
    exploit_ts = start_dt + timedelta(seconds=30)

    exploit_ev = SecurityEvent(
        event_id="ev-exploit-1",
        timestamp=exploit_ts,
        log_source=LogSourceType.HTTP_ACCESS,
        vendor="nginx",
        event_type="sql_injection_attempt",
        action="POST",
        outcome="success",
        severity=Severity.HIGH,
        actor_id="threat_ext_1",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="anonymous",
        src_ip="198.51.100.99",
        dst_ip="10.20.0.20",
        dst_component="web_app",
        correlation_id="corr-sqli-1",
        details={"http_method": "POST", "uri_path": "/api/v1/login", "status_code": 200, "user_agent": "sqlmap/1.7"},
        labels={"is_malicious": True, "mitre_technique": "T1190"},
    )

    enriched = expand_threat_ingress_hops([exploit_ev], rng=rng, ctx=ctx, start_dt=start_dt)
    assert [e.dst_component for e in enriched] == ["edge_waf", "public_alb", "web_app"]
    assert (enriched[-1].timestamp - enriched[0].timestamp).total_seconds() < 1.0
    assert len({e.details["trace_id"] for e in enriched}) == 1
    assert len({e.details["x_request_id"] for e in enriched}) == 1
    assert "198.51.100.99" in enriched[-1].details["x_forwarded_for"]

    # strip_labels=True must preserve trace_id / x_request_id / x_forwarded_for while stripping labels
    wazuh_rec = event_to_record(enriched[-1], fmt="wazuh", strip_labels=True)
    dumped = json.dumps(wazuh_rec)
    assert enriched[-1].details["trace_id"] in dumped
    assert enriched[-1].details["x_request_id"] in dumped
    assert "T1190" not in dumped and "is_malicious" not in dumped

    nginx_line = export_events([enriched[-1]], fmt="nginx", strip_labels=True)
    assert f'req_id="{enriched[-1].details["x_request_id"]}"' in nginx_line
    assert f'trace_id="{enriched[-1].details["trace_id"]}"' in nginx_line
    assert 'xff="198.51.100.99' in nginx_line


def test_end_to_end_simulation_emits_correlated_multi_hop_traces() -> None:
    """Full simulate_telemetry on 4-tier spec emits sub-second multi-hop correlated traces."""
    spec = _four_tier_spec()
    cfg = ScaleConfig(preset=ScalePreset.TINY, duration_minutes=15, events_per_actor=4.0, seed=42)
    result = simulate_telemetry(spec, cfg, use_llm=False)

    by_trace: dict[str, list[SecurityEvent]] = defaultdict(list)
    for ev in result.events:
        tid = ev.details.get("trace_id")
        if tid:
            by_trace[str(tid)].append(ev)

    multi_hop = [evs for evs in by_trace.values() if len(evs) >= 3]
    assert len(multi_hop) >= 1, "Expected at least one 3+ hop correlated trace in simulation"
    for trace_evs in multi_hop[:5]:
        trace_evs.sort(key=lambda e: e.timestamp)
        assert (trace_evs[-1].timestamp - trace_evs[0].timestamp).total_seconds() < 1.0
        assert len({e.details["x_request_id"] for e in trace_evs}) == 1
