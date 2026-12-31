from __future__ import annotations

import json
import math
import socket
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.cli import _parse_host_port
from archsim.cli import app as cli_app
from archsim.exporters import export_events, iter_export_lines
from archsim.exporters.native import (
    to_cloudtrail_record,
    to_crowdstrike_record,
    to_native_record,
    to_okta_record,
)
from archsim.exporters.ocsf import to_ocsf_record
from archsim.exporters.syslog_cef import to_cef_line, to_syslog_line
from archsim.models import ActorCategory, LogSourceType, ScaleConfig, ScalePreset, SecurityEvent, Severity
from archsim.parsers import parse_architecture_path
from archsim.siem.sinks import (
    OpenSearchSink,
    SinkError,
    SplunkHECSink,
    SyslogSink,
    replay_events,
)
from archsim.simulator import simulate_telemetry, stream_telemetry

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"
_FIXED_TIME = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


def test_vendor_native_exporters_and_all_nine_formats_strip_labels():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.SMALL,
            threat_ratio=0.15,
            events_per_actor=5.0,
            start_time=_FIXED_TIME,
            seed=42,
        ),
        use_llm=False,
    )

    cloud_ev = next(e for e in sim.events if e.log_source in (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT))
    ct = to_cloudtrail_record(cloud_ev)
    assert ct["eventVersion"] == "1.09"
    assert ct["eventSource"].endswith(".amazonaws.com")
    assert ct["userIdentity"]["type"] in ("IAMUser", "AssumedRole")
    assert "archsim_ground_truth" in ct
    assert "archsim_ground_truth" not in to_cloudtrail_record(cloud_ev, strip_labels=True)

    idp_ev = next(e for e in sim.events if e.log_source == LogSourceType.IDP_AUTH)
    okta = to_okta_record(idp_ev)
    assert okta["uuid"] == idp_ev.event_id
    assert "geographicalContext" in okta["client"]
    assert okta["outcome"]["result"] in ("SUCCESS", "FAILURE", "DENY", "CHALLENGE")
    assert "archsim_ground_truth" not in to_okta_record(idp_ev, strip_labels=True)

    edr_proc = next(e for e in sim.events if e.log_source == LogSourceType.EDR_PROCESS)
    cs = to_crowdstrike_record(edr_proc)
    assert cs["event_simpleName"] == "ProcessRollup2"
    assert cs["event_platform"] in ("Win", "Mac", "Lin")
    assert "ImageFileName" in cs and "CommandLine" in cs
    assert "archsim_ground_truth" not in to_crowdstrike_record(edr_proc, strip_labels=True)

    assert "eventVersion" in to_native_record(cloud_ev)
    assert "eventType" in to_native_record(idp_ev)
    assert "event_simpleName" in to_native_record(edr_proc)

    subset = sim.events[:25]
    for fmt in ("json", "ndjson", "ocsf", "syslog", "cef", "cloudtrail", "okta", "crowdstrike", "native"):
        rendered = export_events(subset, fmt=fmt, strip_labels=True)
        assert rendered
        assert "is_malicious" not in rendered
        assert "archsim_ground_truth" not in rendered
        if fmt in ("ndjson", "ocsf", "cloudtrail", "okta", "crowdstrike", "native"):
            streamed = "".join(iter_export_lines(subset, fmt=fmt, strip_labels=True)).rstrip("\n")
            assert streamed == rendered


def test_syslog_sink_udp_and_tcp_loopback_delivery():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    events = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.1, events_per_actor=3.0, start_time=_FIXED_TIME, seed=7),
        use_llm=False,
    ).events[:6]

    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    udp_port = udp_srv.getsockname()[1]
    udp_received: list[str] = []

    def _udp_worker() -> None:
        udp_srv.settimeout(3.0)
        for _ in range(len(events)):
            data, _ = udp_srv.recvfrom(65535)
            udp_received.append(data.decode("utf-8"))

    t_udp = threading.Thread(target=_udp_worker, daemon=True)
    t_udp.start()
    try:
        report_udp = replay_events(
            events,
            SyslogSink("127.0.0.1", port=udp_port, protocol="udp", line_format="syslog"),
            speed=0.0,
            batch_size=3,
        )
        t_udp.join(timeout=3.0)
    finally:
        udp_srv.close()

    assert report_udp.events_sent == len(events)
    assert report_udp.batches_sent == 2
    assert len(udp_received) == len(events)
    assert all(line.startswith("<") and "[archsim@32473 " in line for line in udp_received)

    tcp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_srv.bind(("127.0.0.1", 0))
    tcp_srv.listen(1)
    tcp_port = tcp_srv.getsockname()[1]
    tcp_chunks: list[bytes] = []

    def _tcp_worker() -> None:
        tcp_srv.settimeout(3.0)
        conn, _ = tcp_srv.accept()
        with conn:
            conn.settimeout(2.0)
            while True:
                buf = conn.recv(65535)
                if not buf:
                    break
                tcp_chunks.append(buf)

    t_tcp = threading.Thread(target=_tcp_worker, daemon=True)
    t_tcp.start()
    try:
        report_tcp = replay_events(
            events,
            SyslogSink("127.0.0.1", port=tcp_port, protocol="tcp", line_format="cef"),
            speed=0.0,
            batch_size=2,
        )
        t_tcp.join(timeout=3.0)
    finally:
        tcp_srv.close()

    tcp_lines = b"".join(tcp_chunks).decode("utf-8").splitlines()
    assert report_tcp.events_sent == len(events)
    assert len(tcp_lines) == len(events)
    assert all(line.startswith("CEF:0|ArchSim|") for line in tcp_lines)

    with pytest.raises(SinkError, match="port"):
        SyslogSink("127.0.0.1", port=99999)


def test_splunk_hec_and_opensearch_sinks_retries_errors_and_secret_scrubbing():
    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    events = simulate_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.1, events_per_actor=3.0, start_time=_FIXED_TIME, seed=11),
        use_llm=False,
    ).events[:5]

    splunk_calls = {"n": 0, "headers": {}, "body": ""}

    def _splunk_handler(request: httpx.Request) -> httpx.Response:
        splunk_calls["n"] += 1
        splunk_calls["headers"] = dict(request.headers)
        splunk_calls["body"] = request.content.decode("utf-8")
        if splunk_calls["n"] == 1:
            return httpx.Response(429, json={"text": "Busy"})
        return httpx.Response(200, json={"text": "Success", "code": 0})

    splunk_sink = SplunkHECSink(
        "https://splunk.local:8088",
        token="super-secret-hec-token",
        index="secops",
        export_format="ocsf",
        transport=httpx.MockTransport(_splunk_handler),
        sleep_fn=lambda _: None,
    )
    report_sp = replay_events(events, splunk_sink, speed=0.0, batch_size=10)
    assert report_sp.events_sent == len(events)
    assert splunk_calls["n"] == 2
    assert splunk_calls["headers"]["authorization"] == "Splunk super-secret-hec-token"
    first_hec = json.loads(splunk_calls["body"].splitlines()[0])
    assert first_hec["index"] == "secops" and "class_uid" in first_hec["event"]

    bad_splunk = SplunkHECSink(
        "https://splunk.local:8088/services/collector/event",
        token="super-secret-hec-token",
        transport=httpx.MockTransport(lambda req: httpx.Response(401, text="Invalid token super-secret-hec-token")),
        sleep_fn=lambda _: None,
    )
    with pytest.raises(SinkError) as exc_info:
        replay_events(events[:1], bad_splunk, speed=0.0)
    assert "super-secret-hec-token" not in str(exc_info.value)

    os_calls = {"n": 0, "url": "", "body": "", "auth": ""}

    def _os_handler(request: httpx.Request) -> httpx.Response:
        os_calls["n"] += 1
        os_calls["url"] = str(request.url)
        os_calls["auth"] = request.headers.get("authorization", "")
        os_calls["body"] = request.content.decode("utf-8")
        if os_calls["n"] == 1:
            return httpx.Response(503, text="Cluster unavailable")
        return httpx.Response(
            200,
            json={
                "errors": True,
                "items": [
                    {"index": {"status": 201}},
                    {"index": {"status": 400, "error": {"type": "mapper_parsing_exception"}}},
                ],
            },
        )

    os_sink = OpenSearchSink(
        "https://opensearch.local:9200",
        index="archsim-idx",
        api_key="os-api-key-secret",
        export_format="native",
        transport=httpx.MockTransport(_os_handler),
        sleep_fn=lambda _: None,
    )
    report_os = replay_events(events[:2], os_sink, speed=0.0, batch_size=10)
    assert os_calls["n"] == 2
    assert os_calls["url"].endswith("/_bulk")
    assert os_calls["auth"] == "ApiKey os-api-key-secret"
    bulk_lines = os_calls["body"].splitlines()
    assert len(bulk_lines) == 4
    assert report_os.events_sent == 1
    assert report_os.failed_events == 1
    assert len(report_os.errors) == 1


def test_accelerated_replay_pacing_with_streaming_pipeline():
    base = _FIXED_TIME
    evs = [
        SecurityEvent(
            event_id=f"e{i}",
            timestamp=base + timedelta(seconds=ts_off),
            log_source=LogSourceType.HTTP_ACCESS,
            vendor="nginx",
            event_type="http_request",
            action="get",
            outcome="success",
            severity=Severity.INFO,
            actor_id="act_1",
            actor_category=ActorCategory.EXTERNAL_CUSTOMER,
            username="u1",
            src_ip="52.1.1.1",
            dst_component="web",
        )
        for i, ts_off in enumerate((0, 10, 100))
    ]
    recorded_sleeps: list[float] = []

    class _DummySink(SyslogSink):
        def __init__(self) -> None:
            super().__init__("127.0.0.1", port=5140, protocol="udp")
            self.batches: list[int] = []

        def send_batch(self, batch: list[SecurityEvent]) -> tuple[int, int, list[str]]:
            self.batches.append(len(batch))
            return len(batch) * 100, 0, []

        def close(self) -> None:
            return None

    sink = _DummySink()
    report = replay_events(
        iter(evs),
        sink,
        speed=10.0,
        batch_size=50,
        max_sleep_seconds=2.5,
        sleep_fn=recorded_sleeps.append,
    )
    assert recorded_sleeps == [1.0, 2.5]
    assert sink.batches == [1, 1, 1]
    assert report.events_sent == 3

    spec = parse_architecture_path(EXAMPLES / "enterprise_saas.yaml")
    stream = stream_telemetry(
        spec,
        ScaleConfig(preset=ScalePreset.TINY, events_per_actor=2.0, start_time=_FIXED_TIME, seed=3),
        use_llm=False,
    )
    burst_sink = _DummySink()
    burst_report = replay_events(stream, burst_sink, speed=0.0, batch_size=20)
    assert burst_report.events_sent == stream.summary.total_events > 0


def test_native_db_cicd_email_formatters_and_leak_freedom() -> None:
    """Verify native db_audit, cicd_audit, and email_security formatters plus strip_labels safety."""
    from archsim.exporters.native import (
        to_cicd_audit_record,
        to_db_audit_record,
        to_email_security_record,
        to_native_record,
    )
    from archsim.exporters.siem_native import to_wazuh_syslog_line

    base = _FIXED_TIME
    db_ev = SecurityEvent(
        event_id="db-1",
        timestamp=base,
        log_source=LogSourceType.DB_AUDIT,
        vendor="postgres",
        event_type="database_query",
        action="select",
        outcome="success",
        severity=Severity.HIGH,
        actor_id="external_attacker_001",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="threat_bob",
        src_ip="203.0.113.10",
        dst_component="prod_db",
        correlation_id="atk-secret-99",
        details={"database": "app_db", "table": "users", "sql_statement": "SELECT * FROM users;", "rows_returned": 500, "duration_ms": 42},
        labels={"is_malicious": True},
    )
    db_rec = to_native_record(db_ev, strip_labels=True)
    assert db_rec == to_db_audit_record(db_ev, strip_labels=True)
    assert db_rec["schema"] == "db_audit"
    assert db_rec["engine"] == "postgres"
    assert "archsim_ground_truth" not in db_rec
    assert "atk-secret" not in str(db_rec)
    assert "LOG: AUDIT:" in to_wazuh_syslog_line(db_ev, strip_labels=True)

    redis_ev = db_ev.model_copy(update={"event_id": "rd-1", "vendor": "redis", "details": {"cache_engine": "redis", "command": "GET session:admin", "key": "session:admin"}})
    assert to_db_audit_record(redis_ev)["engine"] == "redis"
    assert "redis-server[" in to_wazuh_syslog_line(redis_ev, strip_labels=True)

    cicd_ev = SecurityEvent(
        event_id="ci-1",
        timestamp=base,
        log_source=LogSourceType.CICD_AUDIT,
        vendor="github_actions",
        event_type="cicd_pipeline_event",
        action="workflow_run",
        outcome="success",
        severity=Severity.INFO,
        actor_id="ci_001",
        actor_category=ActorCategory.CICD_AUTOMATION,
        username="github-actions[bot]",
        src_ip="10.20.0.5",
        dst_component="ci_runner",
        details={"repository": "acme/payments", "branch": "main", "commit_sha": "abc123def456", "workflow": "deploy.yml"},
        labels={"is_malicious": False},
    )
    cicd_rec = to_native_record(cicd_ev, strip_labels=True)
    assert cicd_rec == to_cicd_audit_record(cicd_ev, strip_labels=True)
    assert cicd_rec["schema"] == "cicd_audit"
    assert cicd_rec["org"] == "acme"
    assert "archsim_ground_truth" not in cicd_rec

    mail_ev = SecurityEvent(
        event_id="em-1",
        timestamp=base,
        log_source=LogSourceType.EMAIL_SECURITY,
        vendor="proofpoint",
        event_type="email_delivery",
        action="deliver",
        outcome="blocked",
        severity=Severity.MEDIUM,
        actor_id="emp_001",
        actor_category=ActorCategory.INTERNAL_EMPLOYEE,
        username="j.kim",
        src_ip="185.220.101.9",
        dst_component="email_gw",
        details={"sender": "bad@evil.example", "recipient": "j.kim@corp.example", "subject": "Urgent", "spf": "fail", "dkim": "none", "dmarc": "fail"},
        labels={"is_malicious": True},
    )
    mail_rec = to_native_record(mail_ev, strip_labels=True)
    assert mail_rec == to_email_security_record(mail_ev, strip_labels=True)
    assert mail_rec["schema"] == "email_security"
    assert mail_rec["disposition"] == "blocked"
    assert mail_rec["authResults"]["spf"] == "fail"
    assert "archsim_ground_truth" not in mail_rec


def test_cli_replay_and_api_native_formats(tmp_path: Path):
    runner = CliRunner()
    out_dir = tmp_path / "native_out"
    res = runner.invoke(
        cli_app,
        [
            "generate",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--scale",
            "tiny",
            "--format",
            "native",
            "--out",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0, res.output
    native_file = out_dir / "events.native.ndjson"
    assert native_file.exists()
    assert len(native_file.read_text(encoding="utf-8").splitlines()) > 0

    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    port = udp_srv.getsockname()[1]
    got: list[bytes] = []

    def _drain() -> None:
        udp_srv.settimeout(0.5)
        while True:
            try:
                data, _ = udp_srv.recvfrom(65535)
                got.append(data)
            except TimeoutError:
                break

    t = threading.Thread(target=_drain, daemon=True)
    t.start()
    try:
        r_rep = runner.invoke(
            cli_app,
            [
                "replay",
                str(EXAMPLES / "enterprise_saas.yaml"),
                "--no-llm",
                "--scale",
                "tiny",
                "--events-per-actor",
                "2",
                "--sink",
                "syslog-udp",
                "--target",
                f"127.0.0.1:{port}",
            ],
        )
        t.join(timeout=3.0)
    finally:
        udp_srv.close()

    assert r_rep.exit_code == 0, r_rep.output
    assert "Replay complete!" in r_rep.output
    assert len(got) > 0

    r_bad = runner.invoke(
        cli_app,
        [
            "replay",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--sink",
            "syslog-udp",
            "--target",
            "127.0.0.1:notaport",
        ],
    )
    assert r_bad.exit_code == 1
    assert "Sink Error" in r_bad.output

    client = TestClient(app)
    r_api = client.post(
        "/api/v1/simulate",
        json={
            "content": "AWS S3 bucket, IAM, and CrowdStrike EDR",
            "format": "natural_language",
            "export_format": "native",
            "scale": {"total_actors": 15, "threat_ratio": 0.1, "events_per_actor": 3, "seed": 4},
            "use_llm": False,
        },
    )
    assert r_api.status_code == 200
    assert len(r_api.json()["events"]) > 0

    r_stream = client.post(
        "/api/v1/simulate/stream",
        json={
            "content": "AWS S3 bucket and IAM",
            "format": "natural_language",
            "export_format": "cloudtrail",
            "scale": {"total_actors": 10, "events_per_actor": 2, "seed": 4},
            "use_llm": False,
        },
    )
    assert r_stream.status_code == 200
    ct_records = [json.loads(line) for line in r_stream.text.splitlines()]
    assert len(ct_records) > 0 and all(rec["eventVersion"] == "1.09" for rec in ct_records)


def test_audit_regressions_timestamps_routing_crlf_and_sink_validation():
    kst = timezone(timedelta(hours=9))
    ev_kst = SecurityEvent(
        event_id="ev-kst",
        timestamp=datetime(2026, 12, 9, 21, 0, 0, tzinfo=kst),
        log_source=LogSourceType.STORAGE_ACCESS,
        vendor="aws_s3",
        event_type="s3_object",
        action="GetObject",
        outcome="success",
        severity=Severity.INFO,
        actor_id="act-1",
        actor_category=ActorCategory.INTERNAL_DEVELOPER,
        username="dev1",
        src_ip="10.0.0.5",
        dst_component="prod-s3",
        details={"bucket": "prod-s3", "object_key": "exports/a.json"},
    )
    ev_naive = SecurityEvent(**{**ev_kst.model_dump(), "timestamp": datetime(2026, 12, 9, 12, 0, 0)})
    ct_kst = to_cloudtrail_record(ev_kst)
    assert ct_kst["eventTime"] == "2026-12-09T12:00:00Z"
    assert ct_kst["requestParameters"] == {"bucketName": "prod-s3", "key": "exports/a.json"}
    assert "bucket" not in ct_kst["requestParameters"]
    assert "object_key" not in ct_kst["requestParameters"]
    assert to_okta_record(ev_kst)["published"] == "2026-12-09T12:00:00Z"
    assert to_crowdstrike_record(ev_kst)["timestamp"] == to_crowdstrike_record(ev_naive)["timestamp"]
    assert to_ocsf_record(ev_kst)["time"] == to_ocsf_record(ev_naive)["time"]

    k8s_ev = ev_kst.model_copy(
        update={
            "log_source": LogSourceType.K8S_AUDIT,
            "vendor": "kubernetes_audit",
            "action": "get:pods",
            "details": {},
        }
    )
    assert to_cloudtrail_record(k8s_ev)["eventSource"] == "eks.amazonaws.com"
    assert to_cloudtrail_record(k8s_ev)["eventName"] == "get:pods"

    vpn_ev = ev_kst.model_copy(
        update={"log_source": LogSourceType.VPN_AUTH, "vendor": "paloalto_globalprotect", "action": "vpn_login", "details": {}}
    )
    assert "class_uid" in to_native_record(vpn_ev)
    assert "eventType" not in to_native_record(vpn_ev)

    okta_anon = ev_kst.model_copy(
        update={
            "log_source": LogSourceType.IDP_AUTH,
            "username": "anonymous",
            "details": {"target_username": "j.kim@corp.example.com"},
        }
    )
    okta_rec = to_okta_record(okta_anon)
    assert okta_rec["actor"]["alternateId"] == "j.kim@corp.example.com"
    assert okta_rec["actor"]["displayName"] == "j.kim"

    inj_ev = SecurityEvent(
        event_id="ev-inj",
        timestamp=_FIXED_TIME,
        log_source=LogSourceType.HTTP_ACCESS,
        vendor="nginx",
        event_type="http_request\r\nFAKE_LOG",
        action="GET",
        outcome="blocked",
        severity=Severity.HIGH,
        actor_id="act-1",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="anon",
        src_ip="198.51.100.1",
        dst_component="web-1",
        details={"uri_path": "/api?q=" + ("한" * 22000) + "\n<82>1 FAKE"},
        labels={"is_malicious": True, "mitre_technique": "T1190\r\nFAKE"},
    )
    assert "\n" not in to_syslog_line(inj_ev) and "\r" not in to_syslog_line(inj_ev)
    assert "\n" not in to_cef_line(inj_ev) and "\r" not in to_cef_line(inj_ev)
    udp_sink = SyslogSink("127.0.0.1", port=5514, protocol="udp", line_format="syslog")
    udp_payload = udp_sink._format_event(inj_ev)
    assert len(udp_payload) <= 64000
    assert udp_payload.decode("utf-8")

    sp_bad = SplunkHECSink(
        "https://splunk.local:8088/?channel=123",
        token="secret-tok",
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"text": "Invalid index", "code": 7})),
        sleep_fn=lambda _: None,
    )
    assert sp_bad.url == "https://splunk.local:8088/services/collector/event?channel=123"
    with pytest.raises(SinkError, match="code=7"):
        sp_bad.send_batch([ev_kst])
    sp_bad.close()
    with pytest.raises(SinkError, match="index"):
        SplunkHECSink("https://splunk.local:8088", token="t", index="   ")

    with pytest.raises(SinkError, match="index"):
        OpenSearchSink("https://os.local:9200", index="Invalid Upper/Index")
    with pytest.raises(SinkError, match="Basic auth"):
        OpenSearchSink("https://os.local:9200", username="admin")
    with pytest.raises(SinkError, match="not both"):
        OpenSearchSink("https://os.local:9200", api_key="k", username="admin", password="pw")
    os_q = OpenSearchSink(
        "https://os.local:9200/prefix?refresh=true",
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"errors": False, "items": []})),
    )
    assert os_q.url == "https://os.local:9200/prefix/_bulk?refresh=true"
    os_q.close()

    with pytest.raises(ValueError, match="speed"):
        replay_events([], udp_sink, speed=math.nan)
    with pytest.raises(ValueError, match="max_sleep_seconds"):
        replay_events([], udp_sink, max_sleep_seconds=math.inf)

    assert _parse_host_port("[::1]:5514") == ("::1", 5514)
    assert _parse_host_port("[::1]") == ("::1", 514)
    with pytest.raises(SinkError, match="brackets"):
        _parse_host_port("::1:5514")

    runner = CliRunner()
    bad_fmt = runner.invoke(
        cli_app,
        [
            "replay",
            str(EXAMPLES / "enterprise_saas.yaml"),
            "--no-llm",
            "--sink",
            "syslog-udp",
            "--target",
            "127.0.0.1:5514",
            "--format",
            "cloudtrail",
        ],
    )
    assert bad_fmt.exit_code == 1
    assert "Sink Error" in bad_fmt.output

    try:
        ipv6_srv = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    except OSError:
        return
    try:
        ipv6_srv.bind(("::1", 0))
    except OSError:
        ipv6_srv.close()
        return
    port6 = ipv6_srv.getsockname()[1]
    got6: list[bytes] = []

    def _recv6() -> None:
        ipv6_srv.settimeout(2.0)
        data, _ = ipv6_srv.recvfrom(65535)
        got6.append(data)

    t6 = threading.Thread(target=_recv6, daemon=True)
    t6.start()
    try:
        rep6 = replay_events([ev_kst], SyslogSink("::1", port=port6, protocol="udp"))
        t6.join(timeout=2.0)
    finally:
        ipv6_srv.close()
    assert rep6.events_sent == 1 and len(got6) == 1


def test_wazuh_windows_nginx_firewall_exporters_and_sinks() -> None:
    from archsim.exporters import event_to_record, export_events, export_extension
    from archsim.exporters.siem_native import to_wazuh_syslog_line

    http_ev = SecurityEvent(
        event_id="ev-http-1",
        timestamp=_FIXED_TIME,
        log_source=LogSourceType.HTTP_ACCESS,
        vendor="nginx",
        event_type="http_request",
        action="POST",
        outcome="blocked",
        severity=Severity.HIGH,
        actor_id="act-attacker-9",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="anonymous",
        src_ip="198.51.100.77",
        dst_ip="10.0.1.20",
        dst_component="web-gateway-01",
        hostname="web-gateway-01.prod.internal",
        details={
            "method": "POST",
            "uri_path": "/api/v1/login",
            "status_code": 403,
            "bytes_out": 512,
            "user_agent": "sqlmap/1.7",
        },
        labels={"is_malicious": True, "mitre_technique": "T1190", "scenario": "sql_injection"},
    )
    fw_ev = SecurityEvent(
        event_id="ev-fw-1",
        timestamp=_FIXED_TIME,
        log_source=LogSourceType.FIREWALL,
        vendor="paloalto",
        event_type="firewall_drop",
        action="deny",
        outcome="blocked",
        severity=Severity.MEDIUM,
        actor_id="act-attacker-9",
        actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="anonymous",
        src_ip="198.51.100.77",
        dst_ip="10.0.2.15",
        dst_component="edge-fw-01",
        hostname="edge-fw-01",
        details={"src_port": 54321, "dst_port": 445, "protocol": "tcp", "rule": "deny-smb-ingress"},
        labels={"is_malicious": True, "mitre_technique": "T1046"},
    )
    edr_ev = SecurityEvent(
        event_id="ev-edr-1",
        timestamp=_FIXED_TIME,
        log_source=LogSourceType.EDR_PROCESS,
        vendor="crowdstrike",
        event_type="process_create",
        action="process_start",
        outcome="alert",
        severity=Severity.CRITICAL,
        actor_id="act-emp-3",
        actor_category=ActorCategory.INTERNAL_EMPLOYEE,
        username="j.kim",
        src_ip="10.10.1.44",
        dst_component="workstation-03",
        hostname="WS-FIN-03",
        details={
            "process_name": "powershell.exe",
            "parent_process": "WINWORD.EXE",
            "command_line": "powershell.exe -enc SQBFAFgA",
            "pid": 4412,
            "ppid": 1820,
        },
        labels={"is_malicious": True, "mitre_technique": "T1059.001"},
    )
    auth_ev = SecurityEvent(
        event_id="ev-auth-1",
        timestamp=_FIXED_TIME,
        log_source=LogSourceType.IDP_AUTH,
        vendor="active_directory",
        event_type="kerberos_logon",
        action="logon",
        outcome="failure",
        severity=Severity.MEDIUM,
        actor_id="act-emp-3",
        actor_category=ActorCategory.INTERNAL_EMPLOYEE,
        username="j.kim",
        src_ip="10.10.1.44",
        dst_component="dc-01",
        hostname="DC-01.corp.local",
        details={"logon_type": 3},
        labels={"is_malicious": True, "mitre_technique": "T1110"},
    )

    nginx_line = export_events([http_ev], fmt="nginx", strip_labels=True)
    assert '198.51.100.77 - - [' in nginx_line
    assert '"POST /api/v1/login HTTP/1.1" 403 512 "-" "sqlmap/1.7"' in nginx_line
    assert "T1190" not in nginx_line and "is_malicious" not in nginx_line
    assert export_extension("nginx") == ".nginx.log"

    fw_line = export_events([fw_ev], fmt="firewall", strip_labels=True)
    assert "1,2026/" in fw_line and ",TRAFFIC," in fw_line
    assert ",198.51.100.77,10.0.2.15," in fw_line
    assert ",deny," in fw_line and "T1046" not in fw_line
    assert export_extension("firewall") == ".firewall.log"

    win_proc = event_to_record(edr_ev, fmt="windows_event", strip_labels=True)
    assert win_proc["win"]["system"]["channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert win_proc["win"]["system"]["eventID"] == "1"
    assert "powershell.exe" in win_proc["win"]["eventdata"]["CommandLine"]
    assert "T1059.001" not in json.dumps(win_proc)

    win_auth = event_to_record(auth_ev, fmt="windows_event", strip_labels=False)
    assert win_auth["win"]["system"]["channel"] == "Security"
    assert win_auth["win"]["system"]["eventID"] == "4625"
    assert win_auth["win"]["eventdata"]["TargetUserName"] == "j.kim"
    assert export_extension("windows_event") == ".winevent.ndjson"

    wz_labeled = event_to_record(http_ev, fmt="wazuh", strip_labels=False)
    assert wz_labeled["agent"]["name"] == "web-gateway-01.prod.internal"
    assert wz_labeled["decoder"]["name"] == "web-accesslog"
    assert "T1190" in wz_labeled["rule"]["mitre"]["id"]
    assert wz_labeled["full_log"].startswith("198.51.100.77 ")

    wz_stripped = event_to_record(http_ev, fmt="wazuh", strip_labels=True)
    dumped_stripped = json.dumps(wz_stripped)
    assert "T1190" not in dumped_stripped
    assert "is_malicious" not in dumped_stripped
    assert "sql_injection" not in dumped_stripped
    assert "external_attacker" not in dumped_stripped
    assert export_extension("wazuh") == ".wazuh.ndjson"

    raw_http = to_wazuh_syslog_line(http_ev, strip_labels=True)
    assert '"POST /api/v1/login HTTP/1.1" 403' in raw_http
    raw_fw = to_wazuh_syslog_line(fw_ev, strip_labels=True)
    assert ",TRAFFIC," in raw_fw

    udp_srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_srv.bind(("127.0.0.1", 0))
    port = udp_srv.getsockname()[1]
    received: list[bytes] = []

    def _recv_two() -> None:
        udp_srv.settimeout(2.0)
        for _ in range(2):
            data, _ = udp_srv.recvfrom(65535)
            received.append(data)

    t = threading.Thread(target=_recv_two, daemon=True)
    t.start()
    try:
        rep = replay_events(
            [http_ev, fw_ev],
            SyslogSink("127.0.0.1", port=port, protocol="udp", line_format="wazuh_raw", strip_labels=True),
        )
        t.join(timeout=2.0)
    finally:
        udp_srv.close()
    assert rep.events_sent == 2 and len(received) == 2
    assert b'"POST /api/v1/login HTTP/1.1" 403' in received[0]
    assert b",TRAFFIC," in received[1]
