"""Tests for external standard ruleset compatibility benchmark & AWS CloudTrail Wazuh wire format."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.cli import app as cli_app
from archsim.models import ActorCategory, LogSourceType, ScalePreset, SecurityEvent, Severity
from archsim.parsers import parse_architecture_path
from archsim.security.benchmark import format_benchmark_markdown, run_external_rules_benchmark
from archsim.siem.wazuh_agent import format_event_for_wazuh_agent

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_external_rules_benchmark_on_enterprise_saas() -> None:
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    report = run_external_rules_benchmark(spec, seed=42, scale_preset=ScalePreset.SMALL, strip_labels=True)

    assert report["total_events"] > 100
    assert report["malicious_events"] > 0
    assert report["benign_events"] > 0
    assert report["throughput_eps"] > 0
    assert report["rules_evaluated"] == 12
    assert report["rules_triggered"] >= 8
    assert report["malicious_detection_rate_pct"] > 0
    assert report["benign_fpr_pct"] <= 15.0

    md = format_benchmark_markdown(report)
    assert "External Ruleset Compatibility Benchmark" in md
    assert "HIT" in md


def test_benchmark_cli_and_api_endpoints() -> None:
    runner = CliRunner()
    arch_file = str(EXAMPLES / "enterprise_saas.yaml")

    r_json = runner.invoke(cli_app, ["benchmark", arch_file, "--scale", "tiny", "--format", "json"])
    assert r_json.exit_code == 0, r_json.output
    data = json.loads(r_json.stdout)
    assert data["rules_evaluated"] == 12
    assert data["rules_triggered"] >= 6

    r_md = runner.invoke(cli_app, ["benchmark", arch_file, "--scale", "tiny", "--format", "markdown"])
    assert r_md.exit_code == 0, r_md.output
    assert "## External Ruleset Compatibility Benchmark" in r_md.stdout

    client = TestClient(app)
    resp = client.post(
        "/api/v1/benchmark/rules-compat",
        json={"content": (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8"), "scale_preset": "tiny"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["rules_evaluated"] == 12
    assert "markdown" in body


def test_wazuh_agent_wire_includes_native_aws_cloudtrail_object() -> None:
    ev = SecurityEvent(
        event_id="ev-aws-ct-1",
        timestamp=datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc),
        log_source=LogSourceType.IAM_AUDIT,
        vendor="aws_iam",
        event_type="iam_policy_tamper",
        action="PutRolePolicy",
        outcome="alert",
        severity=Severity.HIGH,
        actor_id="attacker_1",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        username="svc-deploy",
        src_ip="10.10.2.5",
        dst_ip="10.10.0.1",
        dst_component="aws_iam",
        hostname="aws_iam-01",
        details={"role_name": "AdminRole"},
    )
    raw = format_event_for_wazuh_agent(ev, strip_labels=True).decode("utf-8")
    assert raw.startswith("1:/var/log/archsim.json:")
    payload = json.loads(raw[len("1:/var/log/archsim.json:") :])
    assert payload["integration"] == "aws"
    assert isinstance(payload["aws"], dict)
    assert payload["aws"]["eventName"] == "PutRolePolicy"
    assert "eventSource" in payload["aws"]


def test_k8s_audit_exporter_strips_internal_labels_and_severity() -> None:
    from archsim.exporters.native import to_k8s_audit_record, to_native_record

    ev = SecurityEvent(
        event_id="ev-k8s-audit-1",
        timestamp=datetime(2027, 1, 1, 12, 5, tzinfo=timezone.utc),
        log_source=LogSourceType.K8S_AUDIT,
        vendor="aws_eks",
        event_type="k8s_secrets_enumeration",
        action="list:secrets",
        outcome="alert",
        severity=Severity.CRITICAL,
        actor_id="att_k8s",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        username="system:serviceaccount:prod:api",
        src_ip="10.40.1.9",
        dst_ip="10.40.0.1",
        dst_component="eks_prod",
        hostname="eks_prod-01",
        details={"verb": "list", "resource": "secrets", "namespace": "*", "response_code": 200},
        labels={"is_malicious": True, "mitre_technique": "T1552.007"},
    )
    rec = to_k8s_audit_record(ev, strip_labels=True)
    assert rec["kind"] == "Event"
    assert rec["apiVersion"] == "audit.k8s.io/v1"
    assert rec["verb"] == "list"
    assert rec["objectRef"]["resource"] == "secrets"
    assert rec["responseStatus"]["code"] == 200
    assert "severity" not in rec
    assert "archsim_ground_truth" not in rec
    assert "labels" not in rec
    assert to_native_record(ev, strip_labels=True)["apiVersion"] == "audit.k8s.io/v1"
