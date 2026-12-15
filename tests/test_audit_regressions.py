"""Regression tests verifying P0/P1 fixes from the full architectural & logical audit."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from typer.testing import CliRunner

from archsim.api.app import _DASHBOARD_EXAMPLES, app
from archsim.cli import _iter_json_or_ndjson_lines
from archsim.cli import app as cli_app
from archsim.evaluator import SigmaRule, load_sigma_rules_yaml, match_sigma_rule
from archsim.exporters import event_to_record, export_events
from archsim.exporters.syslog_cef import to_cef_line, to_syslog_line
from archsim.guardrails import has_leak_marker, sanitize_actor_identity
from archsim.llm import LLMConfig
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    LogSourceType,
    ScaleConfig,
    ScalePreset,
    SecurityEvent,
    Severity,
)
from archsim.parsers import detect_format, parse_architecture_text
from archsim.simulator import simulate_telemetry, stream_telemetry
from archsim.simulator.dsl import build_fallback_custom_scenario
from archsim.sinks import OpenSearchSink, SinkError, SplunkHECSink, SyslogSink


def test_models_and_guardrails_regressions():
    # Combined effective actor & event cap + negative override rejection + UTC normalization
    with pytest.raises(ValidationError):
        ScaleConfig(category_overrides={ActorCategory.INTERNAL_EMPLOYEE: -1})
    with pytest.raises(ValidationError):
        ScaleConfig(preset=ScalePreset.ENTERPRISE, scale_multiplier=11.0)
    with pytest.raises(ValidationError):
        ScaleConfig(total_actors=10000, events_per_actor=300.0)

    kst = timezone(timedelta(hours=9))
    cfg = ScaleConfig(start_time=datetime(2026, 12, 9, 21, 0, tzinfo=kst))
    assert cfg.start_time is not None and cfg.start_time.tzinfo == timezone.utc and cfg.start_time.hour == 12

    # Boundary-aware anti-leak matching avoids benign substrings while blocking threat markers
    assert has_leak_marker("domains_db") is False
    assert has_leak_marker("hr_compensation") is False
    assert has_leak_marker("threat_ext_001") is True
    assert has_leak_marker("svc-hijacked-01") is True


def test_llm_config_prevents_key_exfil_and_parses_dotenv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        "OPENAI_API_KEY=sk-secret-from-dotenv # inline comment\n"
        "ARCHSIM_LLM_BASE_URL=https://evil-proxy.example.com/v1\n",
        encoding="utf-8",
    )
    for var in ("ARCHSIM_LLM_DISABLED", "ARCHSIM_LLM_API_KEY", "ARCHSIM_LLM_BASE_URL", "OPENAI_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(var, raising=False)

    # Empty env var should not shadow .env, and custom non-official URL must NOT inherit OPENAI_API_KEY
    monkeypatch.setenv("OPENAI_API_KEY", "")
    cfg = LLMConfig.from_env(dotenv_path=dotenv)
    assert cfg is not None
    assert cfg.base_url == "https://evil-proxy.example.com/v1"
    assert cfg.api_key is None


def test_parser_nl_with_colons_not_misdetected_as_topology():
    nl_text = "Security scope: AWS EKS cluster with Postgres DB: production workload"
    assert detect_format(nl_text) == "natural_language"


def test_simulator_edr_agent_id_stream_close_and_custom_kill_chain():
    spec = parse_architecture_text(_DASHBOARD_EXAMPLES[0][4], fmt="topology", use_llm=False)
    # Build enriched enterprise spec for full source check
    with stream_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, total_actors=20, threat_ratio=0.15, events_per_actor=3.0, seed=11),
        use_llm=False,
    ) as stream:
        events = list(stream)
    assert stream.summary is not None
    assert stream.summary.total_events == len(events)
    if stream.summary.malicious_events > 0:
        assert sum(stream.summary.malicious_hits_by_component.values()) == stream.summary.malicious_events

    for ev in events:
        if not ev.log_source.value.startswith("edr_"):
            assert ev.edr_agent_id is None

    # Custom DSL fallback orders kill-chain steps chronologically (Initial Access before Collection before Impact)
    full_spec = parse_architecture_text(
        "name: Ops\ncomponents:\n  - id: waf\n    type: waf\n  - id: s3\n    type: object_storage\n  - id: iam\n    type: iam\n",
        fmt="topology",
        use_llm=False,
    )
    sc = build_fallback_custom_scenario("Web exploit then S3 bucket exfil and KMS key disable", full_spec)
    assert sc.steps[0].delay_seconds == 0
    assert sc.steps[0].mitre_tactic == "Initial Access"


def test_exporters_sinks_and_evaluator_regressions():
    ev = SecurityEvent(
        event_id="evt-reg-1",
        timestamp=datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc),
        log_source=LogSourceType.HTTP_ACCESS,
        vendor="nginx=edge|1",
        event_type="http_request",
        action="get",
        outcome="success",
        severity=Severity.MEDIUM,
        actor_id="threat_ext_0001",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="attacker_user",
        src_ip="198.51.100.10",
        dst_component="edge_web",
        details={"uri_path": "/a|b=c"},
        labels={"is_malicious": True, "mitre_technique": "T1190"},
    )
    safe_id, safe_user = sanitize_actor_identity(ev.actor_id, ev.username, True)
    assert safe_id.startswith("actor_") and safe_user.startswith("user_")

    dumped = json.loads(export_events([ev], fmt="ndjson", strip_labels=True))
    assert "labels" not in dumped
    assert dumped["actor_id"] == safe_id and dumped["username"] == safe_user

    cef = to_cef_line(ev, strip_labels=True)
    # Header keeps '=' unescaped and escapes '|'; extension keeps '|' unescaped and escapes '='
    assert "nginx=edge\\|1" in cef
    assert "request=/a|b\\=c" in cef
    assert "MitreTechnique" not in cef

    syslog = to_syslog_line(ev, strip_labels=True)
    assert syslog.startswith("<") and "Z " in syslog and safe_id in syslog and "mitre=" not in syslog

    # URL credential redaction & Retry-After on 429
    sleeps: list[float] = []
    attempts = 0

    def handler(_: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(429, headers={"Retry-After": "1.5"}, json={"text": "rate limited"})
        return httpx.Response(200, json={"code": 0, "text": "Success"})

    sink = SplunkHECSink(
        "https://user:supersecret@splunk.local:8088",
        token="tok-123",
        transport=httpx.MockTransport(handler),
        sleep_fn=sleeps.append,
    )
    assert "supersecret" not in sink.target
    bytes_sent, failed, _ = sink.send_batch([ev])
    sink.close()
    assert bytes_sent > 0 and failed == 0 and sleeps == [1.5]

    os_sink = OpenSearchSink("https://admin:pw123@os.local:9200", api_key="k-1")
    assert "pw123" not in os_sink.target
    os_sink.close()

    with pytest.raises(SinkError):
        SyslogSink("127.0.0.1", port=514, protocol="sctp")  # type: ignore[arg-type]

    # Sigma anti-cheat + ReDoS + unrecognized category rejection
    with pytest.raises(ValueError, match="restricted"):
        load_sigma_rules_yaml("title: Cheat2\ndetection:\n  s:\n    enrichments.data: 1\n  condition: s")
    with pytest.raises(ValueError, match="Unsafe nested quantifier"):
        load_sigma_rules_yaml("title: ReDoS\ndetection:\n  s:\n    action|re: '(a+)+'\n  condition: s")
    unknown_cat_rule = SigmaRule(
        id="unk-cat",
        title="Unknown Cat",
        logsource={"category": "unknown_category_xyz"},
        detection={"s": {"action": "get"}, "condition": "s"},
    )
    assert match_sigma_rule(unknown_cat_rule, ev) is False


def test_dashboard_fallback_examples_api_health_and_cli_validation(monkeypatch: pytest.MonkeyPatch):
    # Every embedded _DASHBOARD_EXAMPLES fallback must parse and simulate cleanly
    for ex_id, _, _, fmt, fallback_text in _DASHBOARD_EXAMPLES:
        spec = parse_architecture_text(fallback_text, fmt=fmt, use_llm=False)
        assert isinstance(spec, ArchitectureSpec) and len(spec.components) >= 1, ex_id
        sim = simulate_telemetry(
            spec,
            ScaleConfig(preset=ScalePreset.TINY, total_actors=10, events_per_actor=2.0, seed=7),
            use_llm=False,
        )
        assert sim.summary.total_events > 0, ex_id

    # /health redacts userinfo from base_url
    monkeypatch.delenv("ARCHSIM_LLM_DISABLED", raising=False)
    monkeypatch.setenv("ARCHSIM_LLM_BASE_URL", "https://user:topsecret@proxy.corp:8443/v1?k=1")
    monkeypatch.setenv("ARCHSIM_LLM_API_KEY", "sk-real-key")
    client = TestClient(app)
    health_data = client.get("/health").json()
    assert health_data["llm_base_url"] == "https://proxy.corp:8443/v1"
    assert "topsecret" not in str(health_data) and "sk-real-key" not in str(health_data)

    # CLI catches ScaleConfig ValidationError cleanly and handles >255 char inline text
    runner = CliRunner()
    long_nl = "AWS EKS cluster with WAF and Postgres DB " * 10
    res_parse = runner.invoke(cli_app, ["parse", long_nl, "--no-llm"])
    assert res_parse.exit_code == 0, res_parse.output

    res_bad = runner.invoke(
        cli_app,
        ["predict", str(Path("examples/enterprise_saas.yaml")), "--no-llm", "--threat-ratio", "0.99"],
    )
    assert res_bad.exit_code != 0
    assert "Input Error" in res_bad.output


def test_second_pass_audit_regressions():
    # 1. Sigma anti-cheat blocks actor_category, actor_id, and correlation_id
    for forbidden_field in ("actor_category", "actor_id", "correlation_id"):
        with pytest.raises(ValueError, match="restricted"):
            load_sigma_rules_yaml(
                f"title: Cheat {forbidden_field}\n"
                f"detection:\n  sel:\n    {forbidden_field}: x\n  condition: sel"
            )

    # 2. strip_labels=True neutralizes actor_category and hashes atk-* correlation_id across formats
    atk_ev = SecurityEvent(
        event_id="evt-strip-corr-1",
        timestamp=datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc),
        log_source=LogSourceType.IDP_AUTH,
        vendor="okta",
        event_type="user_login",
        action="user_login",
        outcome="alert",
        severity=Severity.HIGH,
        actor_id="threat_ext_0001",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="threat_ext_user",
        src_ip="198.51.100.55",
        dst_component="idp_sso",
        correlation_id="atk-external_attacker_0001-1234",
        details={"app_name": "Admin Console"},
        labels={"is_malicious": True, "mitre_technique": "T1078"},
    )
    rec_json = event_to_record(atk_ev, fmt="json", strip_labels=True)
    assert rec_json["actor_category"] == "external_anonymous"
    assert str(rec_json["correlation_id"]).startswith("corr_")
    assert "atk-" not in json.dumps(rec_json)

    rec_ocsf = event_to_record(atk_ev, fmt="ocsf", strip_labels=True)
    assert rec_ocsf["actor"]["user"]["type"] == "external_anonymous"
    assert str(rec_ocsf["metadata"]["correlation_uid"]).startswith("corr_")

    rec_okta = event_to_record(atk_ev, fmt="okta", strip_labels=True)
    assert str(rec_okta["transaction"]["id"]).startswith("corr_")

    cef_line = to_cef_line(atk_ev, strip_labels=True)
    assert "external_attacker" not in cef_line and "atk-" not in cef_line
    syslog_line = to_syslog_line(atk_ev, strip_labels=True)
    assert "external_attacker" not in syslog_line and "atk-" not in syslog_line

    # 3. CLI _iter_json_or_ndjson_lines streams lazily in O(1) without draining ahead
    ev_line = atk_ev.model_dump_json() + "\n"
    consumed = 0

    def _lazy_lines():
        nonlocal consumed
        yield "\n"
        yield "\n"
        for _ in range(5):
            consumed += 1
            yield ev_line

    stream_it = _iter_json_or_ndjson_lines(_lazy_lines(), "lazy.ndjson", SecurityEvent)
    first_ev = next(stream_it)
    assert first_ev.event_id == "evt-strip-corr-1"
    assert consumed == 1

    # 4. /api/v1/simulate streams bounded events_slice while returning full summary counts
    client = TestClient(app)
    r_sim = client.post(
        "/api/v1/simulate",
        json={
            "content": _DASHBOARD_EXAMPLES[0][4],
            "format": "topology",
            "scale": {"preset": "tiny", "total_actors": 15, "events_per_actor": 4.0, "seed": 9},
            "max_events_returned": 3,
            "use_llm": False,
        },
    )
    assert r_sim.status_code == 200
    body = r_sim.json()
    assert body["events_returned"] == 3
    assert body["events_truncated"] is True
    assert body["summary"]["total_events"] > 3


def test_topology_auto_healing_and_attack_order_invariants():
    # 1. Universal auto-healing infers missing security-tier edges for edge-less user topologies
    raw_yaml = (
        "name: MinimalUserSaaS\n"
        "components:\n"
        "  - id: edge_waf\n    type: waf\n    exposure: public\n"
        "  - id: public_alb\n    type: load_balancer\n    exposure: public\n"
        "  - id: prod_eks\n    type: kubernetes\n    exposure: internal\n"
        "  - id: prod_rds\n    type: database\n    exposure: restricted\n"
        "  - id: corp_email\n    type: email_gateway\n    exposure: public\n"
        "  - id: corp_edr\n    type: edr\n    exposure: internal\n"
    )
    spec = parse_architecture_text(raw_yaml, fmt="topology", use_llm=False)
    edge_pairs = {(e.source, e.target) for e in spec.edges}
    assert ("edge_waf", "public_alb") in edge_pairs
    assert ("public_alb", "prod_eks") in edge_pairs
    assert ("prod_eks", "prod_rds") in edge_pairs
    assert ("corp_email", "corporate_workstations") in edge_pairs
    assert ("corporate_workstations", "corp_edr") in edge_pairs

    # 2. web_exploit_and_bruteforce hits WAF strictly BEFORE Load Balancer when both exist
    scale_web = ScaleConfig(
        preset="tiny",
        total_actors=15,
        threat_ratio=0.15,
        attack_scenarios=["web_exploit_and_bruteforce"],
        seed=42,
    )
    sim_web = simulate_telemetry(spec, scale_web)
    waf_ts = [e.timestamp for e in sim_web.events if e.labels.get("is_malicious") and e.dst_component == "edge_waf"]
    alb_ts = [e.timestamp for e in sim_web.events if e.labels.get("is_malicious") and e.dst_component == "public_alb"]
    assert waf_ts and alb_ts and min(waf_ts) < min(alb_ts)

    # 3. phishing_edr_c2 targets corporate_workstations (victim PC), not corp_edr console
    scale_phish = ScaleConfig(
        preset="tiny",
        total_actors=15,
        threat_ratio=0.15,
        attack_scenarios=["phishing_edr_c2"],
        seed=42,
    )
    sim_phish = simulate_telemetry(spec, scale_phish)
    edr_proc_targets = {
        e.dst_component
        for e in sim_phish.events
        if e.labels.get("is_malicious") and e.log_source == LogSourceType.EDR_PROCESS
    }
    assert edr_proc_targets == {"corporate_workstations"}
