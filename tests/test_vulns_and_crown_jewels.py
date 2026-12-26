"""Tests for V2 #6: Asset misconfiguration/vulnerability causality and Tier-0 Crown Jewel impact."""

from __future__ import annotations

from archsim.models import ScaleConfig, ScalePreset, Severity
from archsim.parsers import parse_architecture_text
from archsim.simulator import simulate_telemetry


def test_criticality_auto_classification_and_imds_hardening_vs_vuln() -> None:
    """IMDSv2 hardening deterministically blocks SSRF; imds_v1 vulnerability lets SSRF breach Crown Jewel S3."""
    hardened_yaml = """
name: Hardened Cloud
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
edges:
  - source: web_app
    target: prod_s3
"""
    vuln_yaml = """
name: Vulnerable Cloud
components:
  - id: web_app
    type: web_app
    exposure: public
    vulnerabilities: [imds_v1, CVE-2024-3094]
  - id: cloud_iam
    type: iam
  - id: prod_s3
    type: object_storage
edges:
  - source: web_app
    target: prod_s3
"""
    h_spec = parse_architecture_text(hardened_yaml, fmt="topology", use_llm=False)
    by_id = {c.id: c for c in h_spec.components}
    assert by_id["prod_s3"].criticality == "tier0_crown_jewel"
    assert by_id["cloud_iam"].criticality == "tier0_crown_jewel"
    assert by_id["web_app"].criticality == "tier1_critical"

    cfg = ScaleConfig(
        preset=ScalePreset.TINY,
        duration_minutes=20,
        events_per_actor=2.0,
        threat_ratio=0.15,
        attack_scenarios=["cloud_imds_ssrf"],
        seed=42,
    )
    sim_hard = simulate_telemetry(h_spec, cfg, use_llm=False)
    hard_mal = [e for e in sim_hard.events if e.labels.get("scenario_id") == "cloud_imds_ssrf"]
    assert hard_mal and any(e.details.get("defense_rule") == "AWS-IMDSv2-Token-Required" for e in hard_mal)
    assert all(e.labels.get("campaign_outcome") in ("blocked", "contained") for e in hard_mal)

    v_spec = parse_architecture_text(vuln_yaml, fmt="topology", use_llm=False)
    sim_vuln = simulate_telemetry(v_spec, cfg, use_llm=False)
    vuln_mal = [e for e in sim_vuln.events if e.labels.get("scenario_id") == "cloud_imds_ssrf"]
    assert any(e.details.get("exploited_vulnerability") == "imds_v1" for e in vuln_mal)
    cj_hits = [e for e in vuln_mal if e.details.get("crown_jewel_impact") is True]
    assert cj_hits and all(e.severity == Severity.CRITICAL for e in cj_hits)


def test_mfa_enforced_vs_mfa_disabled_causality() -> None:
    """Enforced MFA deterministically blocks impossible travel; mfa_disabled lets it succeed."""
    enforced_yaml = """
name: MFA Enforced Org
components:
  - id: corp_idp
    type: idp_sso
    metadata:
      mfa_enforced: true
  - id: corp_s3
    type: object_storage
"""
    disabled_yaml = """
name: MFA Disabled Org
components:
  - id: corp_idp
    type: idp_sso
    vulnerabilities: [mfa_disabled]
  - id: corp_s3
    type: object_storage
"""
    cfg = ScaleConfig(
        preset=ScalePreset.TINY,
        duration_minutes=20,
        events_per_actor=2.0,
        threat_ratio=0.15,
        attack_scenarios=["impossible_travel_account_takeover"],
        seed=42,
    )
    sim_enforced = simulate_telemetry(parse_architecture_text(enforced_yaml, fmt="topology"), cfg, use_llm=False)
    enf_mal = [e for e in sim_enforced.events if e.labels.get("scenario_id") == "impossible_travel_account_takeover"]
    assert enf_mal and any(e.details.get("defense_rule") == "IDP-MFA-Mandatory-Deny" for e in enf_mal)

    sim_disabled = simulate_telemetry(parse_architecture_text(disabled_yaml, fmt="topology"), cfg, use_llm=False)
    dis_mal = [e for e in sim_disabled.events if e.labels.get("scenario_id") == "impossible_travel_account_takeover"]
    assert any(e.details.get("exploited_vulnerability") == "mfa_disabled" for e in dis_mal)
