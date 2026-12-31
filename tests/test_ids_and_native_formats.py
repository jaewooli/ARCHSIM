from __future__ import annotations

import datetime as dt
import json
import xml.etree.ElementTree as ET

from archsim.exporters import export_events, export_extension
from archsim.exporters.ids_native import (
    to_linux_auditd_line,
    to_linux_pam_line,
    to_linux_sudo_line,
    to_suricata_eve_record,
    to_windows_eventchannel_wire,
    to_zeek_record,
)
from archsim.models import ActorCategory, LogSourceType, SecurityEvent, Severity
from archsim.siem.wazuh_agent import format_event_for_wazuh_agent, format_ids_messages_for_event


def _sample_event(**overrides: object) -> SecurityEvent:
    ts = dt.datetime(2026, 12, 29, 5, 30, 0, tzinfo=dt.timezone.utc)
    base: dict[str, object] = {
        "event_id": "ev-ids-001",
        "timestamp": ts,
        "log_source": LogSourceType.HTTP_ACCESS,
        "vendor": "nginx",
        "event_type": "sql_injection_probe",
        "action": "GET",
        "outcome": "blocked",
        "severity": Severity.HIGH,
        "actor_id": "threat_ext_0001",
        "actor_category": ActorCategory.EXTERNAL_ATTACKER,
        "username": "anonymous",
        "src_ip": "198.51.100.42",
        "dst_ip": "10.10.1.10",
        "dst_component": "web_portal",
        "hostname": "web-01",
        "details": {
            "http_method": "GET",
            "uri_path": "/login?user=admin' UNION SELECT password FROM users--",
            "status_code": 403,
            "tls_ja3": "773906b0efdefa24a7f2b8eb6985bf37",
        },
        "correlation_id": "atk-sqli-1",
        "labels": {
            "is_malicious": True,
            "mitre_technique": "T1190",
            "mitre_tactic": "Initial Access",
        },
    }
    base.update(overrides)
    return SecurityEvent.model_validate(base)


def test_suricata_eve_alert_and_strip_labels() -> None:
    ev = _sample_event()
    rec = to_suricata_eve_record(ev, strip_labels=False)
    assert rec["event_type"] == "alert"
    assert rec["alert"]["signature_id"] == 2027865
    assert rec["alert"]["action"] == "blocked"
    assert rec["http"]["status"] == 403
    assert rec["tls"]["ja3"]["hash"] == "773906b0efdefa24a7f2b8eb6985bf37"
    assert "archsim_ground_truth" in rec

    stripped = to_suricata_eve_record(ev, strip_labels=True)
    assert "archsim_ground_truth" not in stripped
    assert "threat_ext" not in json.dumps(stripped)

    out = export_events([ev], fmt="suricata", strip_labels=True)
    parsed = json.loads(out)
    assert parsed["event_type"] == "alert"
    assert export_extension("suricata") == ".suricata.ndjson"


def test_zeek_dns_ssh_ssl_conn_and_export() -> None:
    dns_ev = _sample_event(
        log_source=LogSourceType.EDR_DNS,
        event_type="dns_tunnel_query",
        outcome="success",
        severity=Severity.MEDIUM,
        details={"query_name": "exfil01.c2-evil.top", "query_type": "TXT"},
        labels={},
    )
    zd = to_zeek_record(dns_ev, strip_labels=True)
    assert zd["bro_engine"] == "DNS"
    assert zd["query"] == "exfil01.c2-evil.top"
    assert zd["qtype_name"] == "TXT"

    ssh_ev = _sample_event(
        log_source=LogSourceType.SSH_AUTH,
        event_type="ssh_login",
        outcome="failure",
        details={"dst_port": 22},
        labels={},
    )
    zs = to_zeek_record(ssh_ev, strip_labels=True)
    assert zs["bro_engine"] == "SSH"
    assert zs["auth_success"] is False

    out = export_events([dns_ev], fmt="zeek", strip_labels=True)
    assert json.loads(out)["bro_engine"] == "DNS"
    assert export_extension("zeek") == ".zeek.ndjson"


def test_linux_auditd_sudo_and_pam_lines() -> None:
    proc_ev = _sample_event(
        log_source=LogSourceType.EDR_PROCESS,
        event_type="process_create",
        action="exec",
        outcome="success",
        severity=Severity.MEDIUM,
        username="j.kim",
        details={"os_type": "linux", "command_line": "/usr/bin/whoami", "pid": 4096, "ppid": 1024},
        labels={},
    )
    aud = to_linux_auditd_line(proc_ev, strip_labels=True)
    assert aud.startswith("type=SYSCALL msg=audit(")
    assert 'exe="/usr/bin/whoami"' in aud
    assert 'key="audit-wazuh-c"' in aud

    sudo_ev = _sample_event(
        log_source=LogSourceType.EDR_PROCESS,
        event_type="sudo_exec",
        action="privilege_escalation",
        outcome="success",
        username="j.kim",
        details={"os_type": "linux", "command_line": "sudo /bin/cat /etc/shadow"},
        labels={},
    )
    sudo_line = to_linux_sudo_line(sudo_ev, strip_labels=True)
    assert "sudo:" in sudo_line and "USER=root" in sudo_line

    pam_ev = _sample_event(
        log_source=LogSourceType.SSH_AUTH,
        event_type="ssh_login",
        outcome="failure",
        username="root",
        details={"os_type": "linux"},
        labels={},
    )
    pam_line = to_linux_pam_line(pam_ev, strip_labels=True)
    assert "pam_unix(sshd:auth): authentication failure" in pam_line


def test_windows_eventchannel_wire_xml_and_escaping() -> None:
    win_auth = _sample_event(
        log_source=LogSourceType.IDP_AUTH,
        vendor="microsoft_ad",
        event_type="logon_failed",
        outcome="failure",
        username="j.kim",
        details={"os_type": "windows"},
        labels={},
    )
    wire = to_windows_eventchannel_wire(win_auth, strip_labels=True)
    obj = json.loads(wire)
    root = ET.fromstring(obj["Event"])
    assert root.findtext(".//{*}EventID") == "4625"
    assert root.findtext(".//{*}Channel") == "Security"
    assert root.findtext(".//{*}Keywords") == "0x8010000000000000"

    win_sys = _sample_event(
        log_source=LogSourceType.EDR_PROCESS,
        vendor="crowdstrike",
        event_type="process_create",
        outcome="success",
        username="j.kim",
        details={
            "os_type": "windows",
            "process_name": "cmd.exe",
            "parent_process": "wscript.exe",
            "command_line": 'cmd.exe /c echo "a<b&c"',
        },
        labels={},
    )
    msg_ec = format_event_for_wazuh_agent(win_sys, strip_labels=True, native_eventchannel=True)
    assert msg_ec.startswith(b"f:EventChannel:")
    sys_obj = json.loads(msg_ec[len(b"f:EventChannel:") :].decode("utf-8"))
    sys_root = ET.fromstring(sys_obj["Event"])
    assert sys_root.findtext(".//{*}EventID") == "1"
    assert sys_root.findtext(".//{*}Channel") == "Microsoft-Windows-Sysmon/Operational"

    ids_msgs = format_ids_messages_for_event(_sample_event(), strip_labels=True)
    assert any(m.startswith(b"1:/var/log/suricata/eve.json:") for m in ids_msgs)
    assert any(m.startswith(b"1:/var/log/zeek/current.json:") for m in ids_msgs)


def test_api_simulate_and_stream_suricata_zeek() -> None:
    from pathlib import Path

    from fastapi.testclient import TestClient

    from archsim.api.app import app

    yaml_text = Path("examples/enterprise_saas.yaml").read_text(encoding="utf-8")
    client = TestClient(app)
    for fmt, must_key in (("suricata", "event_type"), ("zeek", "bro_engine")):
        r_sim = client.post(
            "/api/v1/simulate",
            json={
                "content": yaml_text,
                "format": "topology",
                "scale": {"total_actors": 8, "events_per_actor": 2.0, "volume_profile": "compact"},
                "export_format": fmt,
                "strip_labels": True,
                "use_llm": False,
                "max_events_returned": 10,
            },
        )
        assert r_sim.status_code == 200, r_sim.text
        evs = r_sim.json().get("events")
        assert isinstance(evs, list) and len(evs) > 0
        assert all(must_key in e for e in evs)

        r_str = client.post(
            "/api/v1/simulate/stream",
            json={
                "content": yaml_text,
                "format": "topology",
                "scale": {"total_actors": 8, "events_per_actor": 2.0, "volume_profile": "compact"},
                "export_format": fmt,
                "strip_labels": True,
                "use_llm": False,
                "max_events_returned": 10,
            },
        )
        assert r_str.status_code == 200, r_str.text
        assert "application/x-ndjson" in r_str.headers.get("content-type", "")
        lines = [ln for ln in r_str.text.splitlines() if ln.strip()]
        assert len(lines) > 0
        assert all(must_key in json.loads(ln) for ln in lines)


def test_iam_audit_event_ids_and_zeek_noise_gating() -> None:
    from archsim.exporters.siem_native import to_windows_event_record

    for action, expected_id in (
        ("DirectoryGroupRead", "4662"),
        ("LDAPBind", "4662"),
        ("KerberosTGTRequest", "4768"),
        ("create_user", "4720"),
        ("add_group_member", "4728"),
        ("delete_user", "4726"),
    ):
        ev = _sample_event(
            log_source=LogSourceType.IAM_AUDIT,
            vendor="microsoft_ad",
            event_type="ad_directory_audit",
            action=action,
            outcome="success",
            severity=Severity.INFO,
            details={"os_type": "windows"},
            labels={},
        )
        rec = to_windows_event_record(ev, strip_labels=True)
        assert rec["win"]["system"]["eventID"] == expected_id, f"{action} -> {rec['win']['system']['eventID']}"

    win_logon = _sample_event(
        log_source=LogSourceType.IDP_AUTH,
        vendor="microsoft_ad",
        event_type="ad_authentication",
        outcome="success",
        severity=Severity.INFO,
        details={"os_type": "windows", "domain": "CORP.LOCAL", "auth_protocol": "Kerberos", "logon_type": 3},
        labels={},
    )
    win_rec = to_windows_event_record(win_logon, strip_labels=True)
    assert win_rec["win"]["eventdata"]["SubjectDomainName"] == "CORP"

    benign_http_tls = _sample_event(
        log_source=LogSourceType.HTTP_ACCESS,
        outcome="success",
        severity=Severity.INFO,
        details={"tls_ja3": "773906b0efdefa24a7f2b8eb6985bf37", "uri_path": "/healthz", "status_code": 200},
        labels={},
    )
    benign_msgs = format_ids_messages_for_event(benign_http_tls, strip_labels=True)
    assert any(m.startswith(b"1:/var/log/suricata/eve.json:") for m in benign_msgs)
    assert not any(m.startswith(b"1:/var/log/zeek/current.json:") for m in benign_msgs)

    blocked_http_tls = _sample_event(
        log_source=LogSourceType.HTTP_ACCESS,
        outcome="blocked",
        severity=Severity.HIGH,
        details={"tls_ja3": "773906b0efdefa24a7f2b8eb6985bf37"},
    )
    alert_msgs = format_ids_messages_for_event(blocked_http_tls, strip_labels=True)
    assert any(m.startswith(b"1:/var/log/suricata/eve.json:") for m in alert_msgs)
    assert any(m.startswith(b"1:/var/log/zeek/current.json:") for m in alert_msgs)


def test_parsers_wrap_syntax_errors_and_ssrf_guard() -> None:
    import pytest
    from fastapi.testclient import TestClient

    from archsim.api.app import app
    from archsim.exporters.siem_native import to_windows_event_record
    from archsim.parsers import parse_architecture_text
    from archsim.siem.sinks import SinkError, SyslogSink
    from archsim.siem.wazuh_agent import _extract_execd_command_and_ip, _validate_manager_host

    for fmt, bad in (
        ("auto", 'resource "aws_instance" "x" { broken = '),
        ("terraform", 'resource "aws_instance" "x" { broken = '),
        ("topology", "a: [1, 2\nb: {"),
        ("kubernetes", "a: [1, 2\nb: {"),
        ("docker_compose", "a: [1, 2\nb: {"),
    ):
        with pytest.raises(ValueError):
            parse_architecture_text(bad, fmt=fmt)  # type: ignore[arg-type]

    client = TestClient(app)
    for ep in ("/api/v1/parse", "/api/v1/audit", "/api/v1/rules/generate"):
        r = client.post(ep, json={"content": 'resource "aws_instance" "x" { broken = ', "format": "auto"})
        assert r.status_code == 422, f"{ep} returned {r.status_code}: {r.text}"

    for bad_host in ("evil.com/capture#", "169.254.169.254", "::ffff:169.254.169.254", "user@evil.com"):
        with pytest.raises(SinkError):
            _validate_manager_host(bad_host)

    cmd_del, ip_del = _extract_execd_command_and_ip(
        '{"command":"delete","parameters":{"alert":{"agent":{"ip":"10.0.0.5"},"data":{"srcip":"198.51.100.7"}}}}'
    )
    assert cmd_del == "delete" and ip_del == "198.51.100.7"
    cmd_no_src, ip_no_src = _extract_execd_command_and_ip(
        '{"command":"add","parameters":{"alert":{"agent":{"ip":"10.0.0.5"},"data":{}}}}'
    )
    assert cmd_no_src == "add" and ip_no_src is None

    logoff_ev = _sample_event(
        log_source=LogSourceType.IDP_AUTH,
        vendor="microsoft_ad",
        event_type="windows_logoff_session",
        action="logoff",
        outcome="success",
        severity=Severity.INFO,
        details={"os_type": "windows", "event_id": 4634, "logon_type": 3},
        labels={},
    )
    assert to_windows_event_record(logoff_ev)["win"]["system"]["eventID"] == "4634"

    for fmt in ("suricata", "zeek"):
        s = SyslogSink("127.0.0.1", port=514, line_format=fmt, strip_labels=True)
        out = json.loads(s._format_event(_sample_event()).decode("utf-8"))
        assert ("event_type" if fmt == "suricata" else "bro_engine") in out

    r_stopped = client.post(
        "/api/v1/live/actions",
        json={"action_type": "block_ip", "target": "198.51.100.99", "reason": "test"},
    )
    assert r_stopped.status_code == 409

    from pathlib import Path

    from archsim.parsers.terraform import parse_terraform_text

    esc_spec = parse_terraform_text(
        'module "escape" { source = "../../../../etc" }\nresource "aws_s3_bucket" "b" { bucket = "ok" }\n',
        base_dir=Path("/tmp/archsim_tf_test/sub/proj"),
    )
    assert any("escapes root directory" in w for w in esc_spec.warnings)


def test_os_accurate_native_routing_and_wazuh_rules_xml() -> None:
    import xml.etree.ElementTree as ET
    from pathlib import Path

    from archsim.siem.wazuh_agent import format_event_for_wazuh_agent

    proc_ev = _sample_event(
        log_source=LogSourceType.EDR_PROCESS,
        vendor="crowdstrike",
        event_type="endpoint_daemon_process",
        action="process_start",
        outcome="success",
        severity=Severity.INFO,
        details={"process_name": "osqueryd", "command_line": "/usr/sbin/osqueryd"},
        labels={},
    )
    mac_msg = format_event_for_wazuh_agent(proc_ev, agent_os_profile="macos", native_linux_audit=True)
    assert not mac_msg.startswith(b"1:/var/log/audit/audit.log:")
    assert mac_msg.startswith(b"1:/var/log/archsim.json:")

    linux_msg = format_event_for_wazuh_agent(proc_ev, agent_os_profile="linux", native_linux_audit=True)
    assert linux_msg.startswith(b"1:/var/log/audit/audit.log:")

    sudo_ev = _sample_event(
        log_source=LogSourceType.EDR_PROCESS,
        vendor="linux",
        event_type="privilege_escalation",
        action="sudo_exec",
        outcome="success",
        severity=Severity.MEDIUM,
        details={"command_line": "sudo /usr/bin/id"},
        labels={},
    )
    sudo_msg = format_event_for_wazuh_agent(sudo_ev, agent_os_profile="linux", native_linux_audit=True)
    assert sudo_msg.startswith(b"1:/var/log/auth.log:") and b"sudo:" in sudo_msg

    # Deterministic check: across 20 Linux SSH successes, at least one emits pam_unix(sshd:session)
    saw_pam = False
    for idx in range(20):
        ssh_ev = _sample_event(
            event_id=f"ssh-ok-{idx}",
            log_source=LogSourceType.SSH_AUTH,
            vendor="openssh",
            event_type="ssh_login",
            action="login",
            outcome="success",
            severity=Severity.INFO,
            details={},
            labels={},
        )
        m = format_event_for_wazuh_agent(ssh_ev, agent_os_profile="linux", native_linux_audit=True)
        if b"pam_unix(sshd:session)" in m:
            saw_pam = True
            break
    assert saw_pam

    rules_path = Path(__file__).resolve().parent.parent / "labs" / "wazuh" / "archsim_rules.xml"
    root = ET.fromstring(rules_path.read_text(encoding="utf-8"))
    rule_ids = {el.attrib.get("id") for el in root.findall(".//rule")}
    assert {"100500", "100513", "100515", "100516", "100517"} <= rule_ids
