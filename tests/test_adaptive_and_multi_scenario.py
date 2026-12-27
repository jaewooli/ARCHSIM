"""Tests for V2 Roadmap #7: Multi-custom scenarios, adaptive attacker evasion, and cross-actor pivots."""

from __future__ import annotations

import importlib
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from archsim.exporters import export_events
from archsim.guardrails import has_leak_marker
from archsim.models import (
    ActorCategory,
    ActorNature,
    BehaviorProfile,
    LogSourceType,
    MockActor,
    ScaleConfig,
    ScalePreset,
    SecurityEvent,
    Severity,
)
from archsim.parsers import parse_architecture_path, parse_architecture_text
from archsim.simulator import simulate_telemetry, stream_telemetry
from archsim.simulator.adaptive import apply_adaptive_evasion
from archsim.simulator.context import TopologyContext
from archsim.simulator.dsl import load_custom_scenarios_yaml

app_mod = importlib.import_module("archsim.api.app")
EXAMPLES = Path(__file__).resolve().parent.parent / "examples"

_CUSTOM_SC_A = """
id: custom_alpha_probe
name: Custom Alpha Web Probe
description: Alpha custom web probe sequence
actor_category: external_attacker
steps:
  - log_source: http_access
    mitre_tactic: Initial Access
    mitre_technique: T1190
    event_type: custom_alpha_exploit
    action: POST
    outcome: success
    severity: high
    delay_seconds: 10
    details:
      http_method: POST
      uri_path: /alpha/exploit
      status_code: 200
  - log_source: db_audit
    mitre_tactic: Collection
    mitre_technique: T1005
    event_type: custom_alpha_db_dump
    action: SELECT
    outcome: success
    severity: critical
    delay_seconds: 20
    details:
      database: "{db_name}"
      sql_statement: "SELECT * FROM alpha_secrets"
"""

_CUSTOM_SC_B = """
id: custom_beta_iam
name: Custom Beta IAM Escalation
description: Beta custom IAM escalation sequence
actor_category: insider_threat
steps:
  - log_source: iam_audit
    mitre_tactic: Privilege Escalation
    mitre_technique: T1098
    event_type: custom_beta_role_attach
    action: AttachRolePolicy
    outcome: success
    severity: high
    delay_seconds: 12
    details:
      api_operation: AttachRolePolicy
      target_resource: arn:aws:iam::123456789012:role/Admin
  - log_source: storage_access
    mitre_tactic: Exfiltration
    mitre_technique: T1530
    event_type: custom_beta_s3_exfil
    action: GetObject
    outcome: success
    severity: critical
    delay_seconds: 18
    details:
      bucket: "{bucket}"
      object_key: exports/beta.tar.gz
"""


def test_multi_document_custom_scenarios_and_api_list_execution() -> None:
    """Multi-doc --- YAML and API custom_scenarios_yaml_list both run 2 custom scenarios simultaneously."""
    combined_yaml = f"{_CUSTOM_SC_A.strip()}\n---\n{_CUSTOM_SC_B.strip()}\n"
    loaded = load_custom_scenarios_yaml(combined_yaml)
    assert set(loaded.keys()) == {"custom_alpha_probe", "custom_beta_iam"}

    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    cfg = ScaleConfig(
        preset=ScalePreset.TINY,
        duration_minutes=30,
        threat_ratio=0.1,
        attack_scenarios=["custom_alpha_probe", "custom_beta_iam"],
        seed=42,
    )
    sim = simulate_telemetry(spec, cfg, use_llm=False, custom_scenarios=loaded)
    seen_custom_types = {e.event_type for e in sim.events if e.labels.get("is_custom_scenario")}
    assert "custom_alpha_exploit" in seen_custom_types
    assert "custom_beta_role_attach" in seen_custom_types

    # API custom_scenarios_yaml_list simultaneous execution
    client = TestClient(app_mod.app)
    arch_yaml = (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8")
    resp = client.post(
        "/api/v1/simulate",
        json={
            "content": arch_yaml,
            "format": "topology",
            "use_llm": False,
            "custom_scenarios_yaml_list": [_CUSTOM_SC_A, _CUSTOM_SC_B],
            "max_events_returned": 500,
            "scale": {
                "preset": "tiny",
                "duration_minutes": 30,
                "threat_ratio": 0.1,
                "attack_scenarios": ["custom_alpha_probe", "custom_beta_iam"],
                "seed": 42,
            },
        },
    )
    assert resp.status_code == 200, resp.text
    ev_types = {e["event_type"] for e in resp.json()["events"]}
    assert "custom_alpha_exploit" in ev_types
    assert "custom_beta_role_attach" in ev_types


def test_adaptive_attacker_evasion_resumes_after_probabilistic_block_only() -> None:
    """Adaptive evasion rotates IP/technique after a semantic WAF block; explicit IMDSv2 hardening stays blocked."""
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    ctx = TopologyContext(spec, total_actors=20)
    actor = MockActor(
        actor_id="threat_ext_0001",
        category=ActorCategory.EXTERNAL_ATTACKER,
        nature=ActorNature.THREAT,
        display_name="Adaptive Ext",
        username="anonymous",
        role="attacker",
        source_ip="198.51.100.10",
        geo_country="NL",
        log_sources=[LogSourceType.WAF, LogSourceType.HTTP_ACCESS, LogSourceType.DB_AUDIT],
        behavior=BehaviorProfile(target_components=["edge_waf", "api_gw"]),
        is_threat=True,
    )
    base_ts = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
    ev1 = SecurityEvent(
        event_id="ad-1",
        timestamp=base_ts,
        log_source=LogSourceType.WAF,
        vendor="cloudflare",
        event_type="waf_sqli_probe",
        action="POST",
        outcome="blocked",
        severity=Severity.MEDIUM,
        actor_id=actor.actor_id,
        actor_category=actor.category,
        username="anonymous",
        src_ip="198.51.100.10",
        dst_component="edge_waf",
        correlation_id="atk-ad-1",
        details={"defense_control": "WAF", "status_code": 403},
        labels={"is_malicious": True, "kill_chain_step": 1, "campaign_outcome": "blocked"},
    )
    ev2 = ev1.model_copy(
        update={
            "event_id": "ad-2",
            "timestamp": base_ts + timedelta(seconds=20),
            "log_source": LogSourceType.HTTP_ACCESS,
            "event_type": "api_exploit_exec",
            "outcome": "success",
            "severity": Severity.HIGH,
            "dst_component": "api_gw",
            "labels": {"is_malicious": True, "kill_chain_step": 2},
        }
    )
    ev3 = ev2.model_copy(
        update={
            "event_id": "ad-3",
            "timestamp": base_ts + timedelta(seconds=40),
            "event_type": "data_collection",
            "severity": Severity.CRITICAL,
            "labels": {"is_malicious": True, "kill_chain_step": 3},
        }
    )

    adapted = apply_adaptive_evasion(
        [ev1],
        [ev1, ev2, ev3],
        spec,
        actor,
        ctx,
        random.Random(42),
        blocked_idx=0,
        control="WAF",
        evasion_prob=1.0,
    )
    assert len(adapted) == 4
    assert adapted[0].outcome == "blocked"
    assert adapted[1].event_type == "adaptive_evasion_retry"
    assert adapted[1].details["evasion_technique"] == "ip_and_user_agent_rotation"
    assert adapted[1].src_ip != "198.51.100.10"
    assert adapted[1].labels["mitre_technique"] == "T1036"
    assert [e.labels["kill_chain_step"] for e in adapted] == [1, 2, 3, 4]
    assert all(e.labels["campaign_outcome"] == "evaded_and_breached" for e in adapted)

    # Deterministic IMDSv2 hardening must NEVER be bypassed by adaptive evasion
    hardened_yaml = """
name: Hardened IMDS
components:
  - id: web_app
    type: web_app
    exposure: public
    metadata:
      imds_v2_required: true
  - id: cloud_iam
    type: iam
  - id: prod_s3
    type: object_storage
"""
    sim_hard = simulate_telemetry(
        parse_architecture_text(hardened_yaml, fmt="topology", use_llm=False),
        ScaleConfig(
            preset=ScalePreset.TINY,
            duration_minutes=20,
            threat_ratio=0.15,
            attack_scenarios=["cloud_imds_ssrf"],
            seed=42,
        ),
        use_llm=False,
    )
    ssrf_evs = [e for e in sim_hard.events if e.labels.get("scenario_id") == "cloud_imds_ssrf"]
    assert ssrf_evs and not any(e.event_type == "adaptive_evasion_retry" for e in ssrf_evs)
    assert all(e.labels.get("campaign_outcome") in ("blocked", "contained") for e in ssrf_evs)


def test_cross_actor_pivot_chain_parity_and_zero_leak() -> None:
    """Confirmed Stage-1 credential compromise spawns Stage-2 cross-actor pivot with stream parity and zero leak."""
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    cfg = ScaleConfig(
        preset=ScalePreset.TINY,
        duration_minutes=30,
        threat_ratio=0.2,
        attack_scenarios=["ransomware_encryption_chain"],
        start_time=datetime(2026, 1, 15, 12, 0, 0, tzinfo=timezone.utc),
        seed=42,
    )
    sim = simulate_telemetry(spec, cfg, use_llm=False)
    pivots = [e for e in sim.events if e.labels.get("is_cross_actor_pivot")]
    assert len(pivots) >= 2
    for pv in pivots:
        assert pv.details["pivot_stage"] == 2
        assert pv.details["pivot_from_actor_id"] != pv.actor_id
        assert pv.details["pivot_from_correlation_id"] == pv.correlation_id
        assert pv.labels["kill_chain_step"] >= 2

    # Exact parity with stream_telemetry
    streamed = list(stream_telemetry(spec, cfg, use_llm=False, sort_events=True, chunk_size=100))
    assert [e.event_id for e in streamed] == [e.event_id for e in sim.events]

    # strip_labels=True scrubs pivot_from_actor_id & pivot_from_correlation_id cleanly
    exported = export_events(pivots, fmt="wazuh", strip_labels=True)
    assert "is_malicious" not in exported
    assert not has_leak_marker(exported)
