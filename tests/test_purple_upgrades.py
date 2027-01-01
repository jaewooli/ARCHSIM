"""Tests for Wazuh Indexer alert verification, real Sigma YAML evaluator, Mordor field richness, and Atomic Red Team import."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.cli import app as cli_app
from archsim.exporters.native import to_cloudtrail_record
from archsim.exporters.siem_native import to_windows_event_record
from archsim.models import ActorCategory, LogSourceType, ScaleConfig, ScalePreset, SecurityEvent, Severity
from archsim.parsers import parse_architecture_path
from archsim.security.benchmark import run_external_rules_benchmark
from archsim.security.rules_gen import generate_detection_rules
from archsim.security.sigma_eval import (
    evaluate_sigma_rules_against_events,
    event_to_sigma_flat_record,
    load_sigma_rules_from_yaml,
    match_sigma_rule,
    run_wazuh_logtest_docker,
)
from archsim.siem.wazuh_admin import (
    deploy_wazuh_custom_rule_file,
    fetch_wazuh_custom_rule_file,
    run_wazuh_api_logtest,
)
from archsim.siem.wazuh_collector import (
    compare_detection_runs,
    score_injections_against_wazuh_alerts,
)
from archsim.simulator.live_engine import LIVE_MANAGER, MemoryRingSink

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_wazuh_alert_collector_scoring_and_regression_diff() -> None:
    injections = [
        {
            "injection_id": "inj-1",
            "scenario_id": "web_exploit_and_bruteforce",
            "injected_at": "2027-01-01T12:00:00Z",
            "total_steps": 2,
            "attacker_ips": ["198.51.100.77"],
            "target_components": ["edge_waf"],
            "target_hosts": ["edge_waf-01"],
            "mitre_techniques": ["T1190", "T1110.004"],
            "timeline": [
                {"timestamp": "2027-01-01T12:00:05Z", "dst_component": "edge_waf", "mitre_technique": "T1190"},
                {"timestamp": "2027-01-01T12:00:15Z", "dst_component": "corp_okta", "mitre_technique": "T1110.004"},
            ],
        },
        {
            "injection_id": "inj-2",
            "scenario_id": "insider_data_exfiltration",
            "injected_at": "2027-01-01T12:05:00Z",
            "total_steps": 2,
            "attacker_ips": ["10.20.1.99"],
            "target_components": ["prod_s3"],
            "target_hosts": ["prod_s3-01"],
            "mitre_techniques": ["T1530"],
            "timeline": [
                {"timestamp": "2027-01-01T12:05:05Z", "dst_component": "prod_s3", "mitre_technique": "T1530"},
            ],
        },
    ]
    alerts_before = [
        {
            "timestamp": "2027-01-01T12:00:12Z",
            "rule": {"id": "31103", "level": 10, "description": "Web SQLi", "mitre": {"id": ["T1190"]}},
            "agent": {"name": "edge_waf-01"},
            "data": {"srcip": "198.51.100.77"},
        }
    ]
    alerts_after = [
        *alerts_before,
        {
            "timestamp": "2027-01-01T12:05:20Z",
            "rule": {"id": "100506", "level": 11, "description": "S3 exfil", "mitre": {"id": ["T1530"]}},
            "agent": {"name": "prod_s3-01"},
            "data": {"srcip": "10.20.1.99", "dst_component": "prod_s3"},
        },
    ]

    rep_before = score_injections_against_wazuh_alerts(injections, alerts_before)
    assert rep_before["detected_injections"] == 1
    assert rep_before["missed_injections"] == 1
    assert rep_before["detection_rate_pct"] == 50.0
    assert rep_before["mean_detection_latency_seconds"] == 12.0
    assert "DETECTED" in rep_before["markdown"] and "MISSED" in rep_before["markdown"]

    # Unrelated high-level alert on the same host (no IP, user, MITRE, or scenario match) MUST NOT false-match
    unrelated_alert = {
        "timestamp": "2027-01-01T12:05:15Z",
        "rule": {"id": "99999", "level": 10, "description": "Disk full alarm on prod_s3"},
        "agent": {"name": "prod_s3-01"},
        "data": {"srcip": "127.0.0.1"},
    }
    rep_with_noise = score_injections_against_wazuh_alerts(injections, [*alerts_before, unrelated_alert])
    assert rep_with_noise["detected_injections"] == 1
    assert rep_with_noise["missed_injections"] == 1

    rep_after = score_injections_against_wazuh_alerts(injections, alerts_after)
    assert rep_after["detected_injections"] == 2
    assert rep_after["detection_rate_pct"] == 100.0

    diff = compare_detection_runs(rep_before, rep_after)
    assert diff["detection_rate_delta_pct"] == 50.0
    assert diff["newly_detected_scenarios"] == ["insider_data_exfiltration"]
    assert diff["regressed_scenarios"] == []
    assert "100506" in diff["newly_triggered_rules"]


def test_wazuh_verify_cli_and_api(tmp_path: Path) -> None:
    inj_file = tmp_path / "injections.json"
    al_file = tmp_path / "alerts.jsonl"
    base_file = tmp_path / "base.json"

    injections = [
        {
            "injection_id": "inj-cli-1",
            "scenario_id": "phishing_edr_c2",
            "injected_at": "2027-01-01T12:00:00Z",
            "total_steps": 1,
            "attacker_ips": ["203.0.113.9"],
            "target_components": ["corp_edr"],
            "target_hosts": ["corp_edr-01"],
            "mitre_techniques": ["T1059.001"],
            "timeline": [],
        }
    ]
    alerts = [
        {
            "timestamp": "2027-01-01T12:00:08Z",
            "rule": {"id": "92032", "level": 10, "description": "Sysmon PS", "mitre": {"id": ["T1059.001"]}},
            "agent": {"name": "corp_edr-01"},
            "data": {"srcip": "203.0.113.9"},
        }
    ]
    inj_file.write_text(json.dumps({"injections": injections}), encoding="utf-8")
    al_file.write_text("\n".join(json.dumps(a) for a in alerts), encoding="utf-8")
    base_file.write_text(
        json.dumps({"detection_rate_pct": 0.0, "per_injection": [{"scenario_id": "phishing_edr_c2", "detected": False}]}),
        encoding="utf-8",
    )

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        [
            "verify-wazuh",
            "--injections-file",
            str(inj_file),
            "--alerts-file",
            str(al_file),
            "--baseline-file",
            str(base_file),
            "--format",
            "json",
        ],
    )
    assert res.exit_code == 0, res.output
    body = json.loads(res.stdout)
    assert body["detected_injections"] == 1
    assert body["diff"]["detection_rate_delta_pct"] == 100.0

    # REST API test with mocked Indexer call
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    sink = MemoryRingSink(maxlen=100)
    try:
        LIVE_MANAGER.start(spec, ScaleConfig(preset=ScalePreset.TINY), sink, use_llm=False)
        LIVE_MANAGER.inject_attack("web_exploit_and_bruteforce", seed=55, time_scale=10.0)
        with patch("archsim.siem.wazuh_collector.fetch_wazuh_indexer_alerts", return_value=alerts):
            client = TestClient(app)
            resp = client.post(
                "/api/v1/live/wazuh/verify-detections",
                json={
                    "host": "127.0.0.1",
                    "indexer_password": "secret",
                    "baseline_report": {"detection_rate_pct": 0.0},
                },
            )
            assert resp.status_code == 200, resp.text
            data = resp.json()
            assert data["ok"] is True
            assert "diff" in data
    finally:
        LIVE_MANAGER.stop()


def test_mordor_grade_windows_kerberos_and_cloudtrail_fields() -> None:
    ts = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
    ps_ev = SecurityEvent(
        event_id="ev-sysmon-1",
        timestamp=ts,
        log_source=LogSourceType.EDR_PROCESS,
        vendor="crowdstrike",
        event_type="powershell_exec",
        action="process_start",
        outcome="alert",
        severity=Severity.HIGH,
        actor_id="att_win",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        username="admin_j",
        src_ip="10.20.1.5",
        dst_ip="10.20.1.5",
        dst_component="corp_edr",
        hostname="WS-WIN-01",
        details={"os_type": "windows", "process_name": "powershell.exe", "command_line": "powershell.exe -enc AAA="},
    )
    win_ps = to_windows_event_record(ps_ev, strip_labels=True)
    ed = win_ps["win"]["eventdata"]
    assert ed["ProcessGuid"].startswith("{") and ed["ProcessGuid"].endswith("}")
    assert ed["ParentProcessGuid"].startswith("{")
    assert ed["LogonGuid"].startswith("{")
    assert ed["OriginalFileName"] == "PowerShell.EXE"
    assert ed["IntegrityLevel"] == "High"

    krb_ev = SecurityEvent(
        event_id="ev-krb-1",
        timestamp=ts,
        log_source=LogSourceType.IAM_AUDIT,
        vendor="microsoft_ad",
        event_type="kerberoasting_tgs",
        action="kerberoast_tgs_req",
        outcome="alert",
        severity=Severity.HIGH,
        actor_id="att_krb",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        username="emp_alice",
        src_ip="10.20.2.8",
        dst_ip="10.20.0.10",
        dst_component="ad_dc",
        hostname="DC-01",
        details={},
    )
    win_krb = to_windows_event_record(krb_ev, strip_labels=True)
    assert win_krb["win"]["system"]["eventID"] == "4769"
    assert win_krb["win"]["eventdata"]["TicketEncryptionType"] == "0x17"
    assert win_krb["win"]["eventdata"]["ServiceName"].startswith("MSSQLSvc/")

    ct_ev = SecurityEvent(
        event_id="ev-ct-1",
        timestamp=ts,
        log_source=LogSourceType.CLOUD_AUDIT,
        vendor="aws_sts",
        event_type="assume_role",
        action="AssumeRole",
        outcome="success",
        severity=Severity.MEDIUM,
        actor_id="svc_deploy",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        username="ci-deployer",
        src_ip="10.40.1.9",
        dst_ip="10.40.0.1",
        dst_component="aws_iam",
        hostname="aws_iam-01",
        details={"role_arn": "arn:aws:iam::123456789012:role/Admin", "mfa_used": True},
    )
    ct = to_cloudtrail_record(ct_ev, strip_labels=True)
    assert ct["userIdentity"]["sessionContext"]["attributes"]["mfaAuthenticated"] == "true"
    assert ct["userIdentity"]["sessionContext"]["sessionIssuer"]["type"] == "Role"
    assert ct["responseElements"]["credentials"]["accessKeyId"].startswith("ASIA")


def test_real_sigma_yaml_evaluator_cli_and_api(tmp_path: Path) -> None:
    sigma_yaml = """
title: Suspicious Encoded PowerShell (SigmaHQ-style)
id: sig-test-ps-1
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\\powershell.exe'
    - OriginalFileName: 'PowerShell.EXE'
  selection_cmd:
    CommandLine|contains|all:
      - '-enc'
      - 'aaa'
  filter_benign:
    User|contains: 'legit_scanner'
  condition: 1 of selection_img* and selection_cmd and not filter_benign
---
title: Kerberoasting RC4 Service Ticket Request
id: sig-test-krb-1
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: '4769'
    TicketEncryptionType: '0x17'
  condition: selection
"""
    rules = load_sigma_rules_from_yaml(sigma_yaml)
    assert len(rules) == 2

    ts = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
    ps_ev = SecurityEvent(
        event_id="ev-s-1",
        timestamp=ts,
        log_source=LogSourceType.EDR_PROCESS,
        vendor="crowdstrike",
        event_type="ps_exec",
        action="process_start",
        outcome="alert",
        severity=Severity.HIGH,
        actor_id="att_1",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        username="emp_bob",
        src_ip="10.20.1.5",
        dst_ip="10.20.1.5",
        dst_component="corp_edr",
        hostname="WS-01",
        details={"os_type": "windows", "process_name": "powershell.exe", "command_line": "powershell.exe -enc AAA="},
        labels={"is_malicious": True},
    )
    krb_ev = SecurityEvent(
        event_id="ev-s-2",
        timestamp=ts,
        log_source=LogSourceType.IAM_AUDIT,
        vendor="microsoft_ad",
        event_type="kerberoast",
        action="kerberoast_tgs_req",
        outcome="alert",
        severity=Severity.HIGH,
        actor_id="att_2",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        username="emp_bob",
        src_ip="10.20.1.5",
        dst_ip="10.20.0.10",
        dst_component="ad_dc",
        hostname="DC-01",
        details={},
        labels={"is_malicious": True},
    )
    flat_ps, raw_ps = event_to_sigma_flat_record(ps_ev, strip_labels=True)
    assert match_sigma_rule(rules[0], flat_ps, raw_ps) is True

    res = evaluate_sigma_rules_against_events(rules, [ps_ev, krb_ev], strip_labels=True)
    assert res["mode"] == "sigma_yaml"
    assert res["rules_evaluated"] == 2
    assert res["rules_triggered"] == 2
    assert res["malicious_detection_rate_pct"] == 100.0

    # ArchSim-generated Sigma YAML rules also load and evaluate cleanly
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    gen = generate_detection_rules(spec)
    gen_rules = load_sigma_rules_from_yaml(gen.sigma_yaml)
    assert len(gen_rules) >= 1
    bench_rep = run_external_rules_benchmark(spec, seed=42, scale_preset=ScalePreset.TINY, sigma_rules=gen_rules)
    assert bench_rep["mode"] == "sigma_yaml"
    assert bench_rep["rules_evaluated"] == len(gen_rules)

    # CLI --sigma-rules and API sigma_yaml
    sf = tmp_path / "rules.yml"
    sf.write_text(sigma_yaml, encoding="utf-8")
    runner = CliRunner()
    r_cli = runner.invoke(
        cli_app,
        ["benchmark", str(EXAMPLES / "enterprise_saas.yaml"), "--scale", "tiny", "--sigma-rules", str(sf), "--format", "json"],
    )
    assert r_cli.exit_code == 0, r_cli.output
    assert json.loads(r_cli.stdout)["mode"] == "sigma_yaml"

    client = TestClient(app)
    r_api = client.post(
        "/api/v1/benchmark/rules-compat",
        json={
            "content": (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8"),
            "scale_preset": "tiny",
            "sigma_yaml": sigma_yaml,
        },
    )
    assert r_api.status_code == 200, r_api.text
    assert r_api.json()["mode"] == "sigma_yaml"

    # Graceful fallback when docker binary is missing
    with patch("archsim.security.sigma_eval.shutil.which", return_value=None):
        lt = run_wazuh_logtest_docker(["sample line"])
        assert lt["available"] is False and lt["ok"] is False


def test_sigma_hq_modifiers_and_generated_rules_self_consistency() -> None:
    import base64

    from archsim.exporters.native import to_k8s_audit_record

    # 1. Verify |cidr, |windash, |base64, |base64offset modifiers
    mod_rules = load_sigma_rules_from_yaml(
        """
title: CIDR match
detection:
  selection:
    src_ip|cidr: '10.20.0.0/16'
  condition: selection
---
title: Windash match
detection:
  selection:
    CommandLine|windash|contains: '-encodedcommand'
  condition: selection
---
title: Base64 match
detection:
  selection:
    CommandLine|base64: 'IEX'
  condition: selection
---
title: Base64Offset match
detection:
  selection:
    CommandLine|base64offset: 'DownloadString'
  condition: selection
"""
    )
    b64_iex = base64.b64encode(b"IEX").decode("ascii")
    b64_dl = base64.b64encode(b"xDownloadString").decode("ascii")
    assert match_sigma_rule(mod_rules[0], {"src_ip": "10.20.5.9"}, "") is True
    assert match_sigma_rule(mod_rules[0], {"src_ip": "192.168.1.1"}, "") is False
    assert match_sigma_rule(mod_rules[1], {"CommandLine": "powershell /encodedcommand AAA"}, "") is True
    assert match_sigma_rule(mod_rules[2], {"CommandLine": f"powershell -enc {b64_iex}"}, "") is True
    assert match_sigma_rule(mod_rules[3], {"CommandLine": f"powershell -enc {b64_dl}"}, "") is True

    # 2. Verify K8s pods/exec exporter splits resource/subresource and avoids /exec/exec
    k8s_ev = SecurityEvent(
        event_id="ev-k8s-exec-1",
        timestamp=datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc),
        log_source=LogSourceType.K8S_AUDIT,
        vendor="aws_eks",
        event_type="k8s_pod_exec_shell",
        action="create:pods/exec",
        outcome="alert",
        severity=Severity.CRITICAL,
        actor_id="att_1",
        actor_category=ActorCategory.COMPROMISED_SERVICE,
        username="svc-api",
        src_ip="10.40.1.5",
        dst_ip="10.40.0.1",
        dst_component="prod_eks",
        hostname="prod_eks-01",
        details={"verb": "create", "resource": "pods/exec", "namespace": "production", "pod": "core-api-1"},
    )
    k8s_rec = to_k8s_audit_record(k8s_ev, strip_labels=True)
    assert k8s_rec["objectRef"]["resource"] == "pods"
    assert k8s_rec["objectRef"]["subresource"] == "exec"
    assert k8s_rec["objectRef"]["name"] == "core-api-1"
    assert k8s_rec["requestURI"] == "/api/v1/namespaces/production/pods/core-api-1/exec"

    # 3. Real SigmaHQ 4-rule suite hits 4/4 (100%) on enterprise_saas.yaml
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml", use_llm=False)
    hq_rules = load_sigma_rules_from_yaml(
        """
title: SigmaHQ - Suspicious PowerShell Encoded Command
logsource: {category: process_creation, product: windows}
detection:
  selection_img:
    - Image|endswith: ['\\powershell.exe', '\\pwsh.exe']
    - OriginalFileName: ['PowerShell.EXE', 'pwsh.dll']
  selection_cli:
    CommandLine|contains: [' -enc ', '-EncodedCommand', 'FromBase64String', 'vssadmin']
  condition: selection_img and selection_cli
---
title: SigmaHQ - AWS CloudTrail Non-MFA IAM Modification
logsource: {product: aws, service: cloudtrail}
detection:
  selection:
    eventSource: 'iam.amazonaws.com'
    eventName: ['PutRolePolicy', 'AttachRolePolicy', 'CreateAccessKey']
    userIdentity.sessionContext.attributes.mfaAuthenticated: 'false'
  condition: selection
---
title: SigmaHQ - Kubernetes Exec Into Pod
logsource: {product: kubernetes, service: audit}
detection:
  selection:
    objectRef.resource: 'pods'
    objectRef.subresource: 'exec'
  condition: selection
---
title: SigmaHQ - Kubernetes Secrets Enumeration
logsource: {product: kubernetes, service: audit}
detection:
  selection:
    objectRef.resource: 'secrets'
    verb: ['get', 'list']
  condition: selection
"""
    )
    hq_rep = run_external_rules_benchmark(spec, seed=42, scale_preset=ScalePreset.SMALL, strip_labels=True, sigma_rules=hq_rules)
    assert hq_rep["rules_triggered"] == 4, hq_rep["per_rule"]

    # 4. ArchSim's OWN generated Sigma YAML rules achieve high self-consistency & low FPR
    gen = generate_detection_rules(spec)
    gen_rules = load_sigma_rules_from_yaml(gen.sigma_yaml)
    gen_rep = run_external_rules_benchmark(spec, seed=42, scale_preset=ScalePreset.SMALL, strip_labels=True, sigma_rules=gen_rules)
    assert gen_rep["rules_triggered"] >= 18, gen_rep["per_rule"]
    assert gen_rep["benign_fpr_pct"] < 3.5, gen_rep


def test_wazuh_rule_lab_fetch_deploy_logtest_and_cli(tmp_path: Path) -> None:
    import pytest

    # Filename traversal and malformed XML MUST be rejected before network calls
    with pytest.raises(ValueError):
        fetch_wazuh_custom_rule_file("127.0.0.1", "../etc/passwd.xml", api_password="pw")
    with pytest.raises(ValueError):
        deploy_wazuh_custom_rule_file("127.0.0.1", "bad.xml", "<group><rule id='1'></group>", api_password="pw")

    class _FakeResp:
        def __init__(self, status_code: int, text: str = "", json_data: dict | None = None) -> None:
            self.status_code = status_code
            self.text = text
            self.content = (text or json.dumps(json_data or {})).encode("utf-8")
            self._json = json_data or {}

        def json(self) -> dict:
            return self._json

    calls: list[tuple[str, str]] = []

    class _FakeClient:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def post(self, url: str, **kwargs: object) -> _FakeResp:
            calls.append(("POST", url))
            return _FakeResp(200, text="fake-jwt-token")

        def get(self, url: str, **kwargs: object) -> _FakeResp:
            calls.append(("GET", url))
            if "missing.xml" in url:
                return _FakeResp(404, text="Not Found")
            return _FakeResp(200, text='<group name="lab,"></group>')

        def put(self, url: str, **kwargs: object) -> _FakeResp:
            calls.append(("PUT", url))
            if url.endswith("/logtest"):
                return _FakeResp(
                    200,
                    json_data={
                        "data": {
                            "token": "lt-tok-1",
                            "alert": True,
                            "messages": ["ok"],
                            "output": {
                                "decoder": {"name": "json"},
                                "rule": {
                                    "id": "100513",
                                    "level": 10,
                                    "description": "ArchSim alert",
                                    "groups": ["archsim"],
                                    "mitre": {"id": ["T1190"]},
                                },
                            },
                        }
                    },
                )
            return _FakeResp(200, json_data={"error": 0})

        def delete(self, url: str, **kwargs: object) -> _FakeResp:
            calls.append(("DELETE", url))
            return _FakeResp(200, json_data={"error": 0})

    sample_xml = '<group name="archsim,lab,"><rule id="100701" level="10"><description>Test</description></rule></group>'
    with patch("archsim.siem.wazuh_admin.httpx.Client", _FakeClient):
        fetched_ok = fetch_wazuh_custom_rule_file("127.0.0.1", "z_archsim_lab_rules.xml", api_password="pw")
        assert fetched_ok["exists"] is True and "<group" in fetched_ok["xml_content"]

        fetched_404 = fetch_wazuh_custom_rule_file("127.0.0.1", "missing.xml", api_password="pw")
        assert fetched_404["exists"] is False and fetched_404["xml_content"] == ""

        deployed = deploy_wazuh_custom_rule_file(
            "127.0.0.1",
            "z_archsim_lab_rules.xml",
            sample_xml,
            api_password="pw",
            restart_manager=True,
            wait_ready_seconds=0.0,
        )
        assert deployed["ok"] is True and deployed["restarted_manager"] is True

        lt = run_wazuh_api_logtest("127.0.0.1", ['{"event":"a"}', '{"event":"b"}'], api_password="pw")
        assert lt["matched_lines"] == 2 and lt["alert_lines"] == 2
        assert lt["results"][0]["rule_id"] == "100513"
        assert lt["results"][0]["mitre_ids"] == ["T1190"]
        assert any(m == "DELETE" and "lt-tok-1" in u for m, u in calls)

        client = TestClient(app)
        assert (
            client.post(
                "/api/v1/live/wazuh/rules/fetch",
                json={"host": "127.0.0.1", "filename": "z_archsim_lab_rules.xml", "api_password": "pw"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/live/wazuh/rules/deploy",
                json={
                    "host": "127.0.0.1",
                    "filename": "z_archsim_lab_rules.xml",
                    "xml_content": sample_xml,
                    "api_password": "pw",
                    "restart_manager": False,
                },
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/live/wazuh/logtest",
                json={"host": "127.0.0.1", "api_password": "pw", "log_lines": ['{"event":"test"}']},
            ).status_code
            == 200
        )

        # CLI smoke checks
        rf = tmp_path / "z_archsim_lab_rules.xml"
        rf.write_text(sample_xml, encoding="utf-8")
        runner = CliRunner()
        r_dep = runner.invoke(
            cli_app,
            ["wazuh-deploy-rule", str(rf), "--host", "127.0.0.1", "--api-password", "pw", "--no-restart"],
        )
        assert r_dep.exit_code == 0, r_dep.output
        r_lt = runner.invoke(
            cli_app,
            ["wazuh-logtest", "--host", "127.0.0.1", "--api-password", "pw", "--line", '{"event":"x"}', "--format", "json"],
        )
        assert r_lt.exit_code == 0, r_lt.output
        assert json.loads(r_lt.stdout)["matched_lines"] == 1


def test_archsim_rules_aws_coexistence_and_active_response_actions() -> None:
    import subprocess
    import xml.etree.ElementTree as ET

    root = ET.parse(Path("labs/wazuh/archsim_rules.xml")).getroot()
    rule_100513 = next(r for r in root.findall(".//rule") if r.attrib.get("id") == "100513")
    if_sid = (rule_100513.findtext("if_sid") or "").strip()
    loc = (rule_100513.findtext("location") or "").strip()
    assert "100500" in if_sid and "80200" in if_sid
    assert "/var/log/archsim" in loc and "/var/log/collector/" in loc

    # Verify bash syntax of updated multi-action active-response script
    res = subprocess.run(["bash", "-n", "labs/wazuh/archsim-active-response.sh"], capture_output=True, text=True, check=False)
    assert res.returncode == 0, res.stderr

    # Verify Python payload extractor supports block_ip, isolate_host, and lock_user
    sample_alert = {
        "command": "add",
        "parameters": {
            "alert": {
                "agent": {"name": "prod_eks-01"},
                "data": {"srcip": "198.51.100.42", "dst_component": "prod_eks", "srcuser": "emp_alice"},
            }
        },
    }
    script_text = Path("labs/wazuh/archsim-active-response.sh").read_text(encoding="utf-8")
    py_block = script_text.split("python3 -c '", 1)[1].split("\n')\"", 1)[0]
    for action, expected_target in (
        ("block_ip", "198.51.100.42"),
        ("isolate_host", "prod_eks"),
        ("lock_user", "emp_alice"),
    ):
        p = subprocess.run(
            ["python3", "-c", py_block],
            input=json.dumps(sample_alert),
            env={"ARCHSIM_AR_ACTION": action},
            capture_output=True,
            text=True,
            check=False,
        )
        assert p.returncode == 0, p.stderr
        lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
        assert lines[0] == "/api/v1/live/actions"
        body = json.loads(lines[1])
        assert body["action_type"] == action and body["target"] == expected_target
