from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any
from xml.sax.saxutils import escape as xml_escape

from archsim.exporters.siem_native import to_windows_event_record
from archsim.llm.guardrails import (
    sanitize_actor_identity,
    sanitize_correlation_id,
    sanitize_event_details,
)
from archsim.models import LogSourceType, SecurityEvent, Severity

_MONTH_ABBR = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

_ET_SIGNATURES: tuple[tuple[tuple[str, ...], int, str, str, int], ...] = (
    (("T1190", "sqli", "sql_injection", "union select"), 2027865, "ET EXPLOIT SQL Injection Attempt", "Web Application Attack", 1),
    (("T1552.005", "ssrf", "169.254.169.254", "imds"), 2029140, "ET EXPLOIT Cloud Metadata SSRF Attempt", "Attempted Information Leak", 1),
    (("T1595", "recon", "scan", "nikto", "sqlmap"), 2009582, "ET SCAN Suspicious Automated Web Reconnaissance", "Attempted Information Leak", 2),
    (("T1110", "brute", "stuffing", "failed_login"), 2010935, "ET SCAN Potential Credential Stuffing / Brute Force", "Attempted Administrator Privilege Gain", 2),
    (("T1071.004", "T1048.003", "dns_tunnel", "tunnel"), 2028401, "ET TROJAN Possible DNS Tunneling Exfiltration", "A Network Trojan was detected", 1),
    (("T1071", "c2", "beacon"), 2031204, "ET MALWARE Outbound C2 Beacon Activity", "A Network Trojan was detected", 1),
    (("T1486", "T1490", "ransom"), 2034110, "ET MALWARE Ransomware Encryption Traffic Pattern", "A Network Trojan was detected", 1),
    (("T1048", "exfil", "bulk_download"), 2025610, "ET POLICY Unusual High-Volume Outbound Data Transfer", "Potential Corporate Privacy Violation", 2),
    (("T1609", "T1611", "escape", "pod_exec"), 2035902, "ET EXPLOIT Container Escape / Remote Exec Attempt", "Attempted Administrator Privilege Gain", 1),
)


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _clean_line(val: object, max_len: int = 320) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(val)).strip()[:max_len]


def _int_hash(seed: str, mod: int, offset: int = 0) -> int:
    return (int(hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8], 16) % mod) + offset


def _default_port(event: SecurityEvent) -> int:
    raw = event.details.get("dst_port")
    if isinstance(raw, int) and not isinstance(raw, bool) and 1 <= raw <= 65535:
        return raw
    if event.log_source in (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS):
        return 53
    if event.log_source == LogSourceType.SSH_AUTH:
        return 22
    if event.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        return 443
    return 443


def _match_et_signature(event: SecurityEvent) -> tuple[int, str, str, int]:
    haystack = " ".join(
        [
            str(event.labels.get("mitre_technique") or ""),
            event.event_type,
            event.action,
            str(event.details.get("uri_path") or ""),
            str(event.details.get("command_line") or ""),
            str(event.details.get("query_name") or ""),
            str(event.details.get("defense_rule") or ""),
        ]
    ).lower()
    for tokens, sid, sig, cat, sev in _ET_SIGNATURES:
        if any(tok.lower() in haystack for tok in tokens):
            return sid, sig, cat, sev
    if event.severity in (Severity.CRITICAL, Severity.HIGH):
        return 2099001, f"ET POLICY Suspicious Activity ({event.event_type})", "Potentially Bad Traffic", 1
    return 2099002, f"ET INFO Security Policy Event ({event.event_type})", "Misc Activity", 2


def to_suricata_eve_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)

    dport = _default_port(event)
    sport = _int_hash(event.event_id + ":sp", 16000, 49152)
    flow_id = _int_hash(safe_corr or event.event_id, 900_000_000_000, 100_000_000_000)
    is_dns = event.log_source in (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS) or dport == 53
    is_http = event.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF)
    is_ssh = event.log_source == LogSourceType.SSH_AUTH or dport == 22
    proto = "UDP" if is_dns else "TCP"
    app_proto = "dns" if is_dns else ("http" if is_http else ("ssh" if is_ssh else "tls"))
    has_alert = (
        event.outcome in ("blocked", "alert")
        or event.severity in (Severity.HIGH, Severity.CRITICAL)
        or (not strip_labels and bool(event.labels.get("is_malicious")))
    )
    if has_alert:
        ev_type = "alert"
    elif is_dns:
        ev_type = "dns"
    elif is_http:
        ev_type = "http"
    elif safe_details.get("tls_ja3") or app_proto == "tls":
        ev_type = "tls"
    else:
        ev_type = "flow"

    record: dict[str, Any] = {
        "timestamp": f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{dt.microsecond:06d}+0000",
        "flow_id": flow_id,
        "in_iface": "eth0",
        "event_type": ev_type,
        "src_ip": event.src_ip,
        "src_port": sport,
        "dest_ip": event.dst_ip or "10.30.0.10",
        "dest_port": dport,
        "proto": proto,
        "app_proto": app_proto,
        "host": str(event.hostname or event.dst_component or "ids-sensor-01"),
    }
    if safe_corr:
        record["community_id"] = f"1:{hashlib.sha1(safe_corr.encode('utf-8')).hexdigest()[:27]}="
    if has_alert:
        sid, sig, cat, sev = _match_et_signature(event)
        record["alert"] = {
            "action": "blocked" if event.outcome == "blocked" else "allowed",
            "gid": 1,
            "signature_id": sid,
            "rev": 3,
            "signature": sig,
            "category": cat,
            "severity": sev,
        }
    if is_http:
        status_raw = safe_details.get("status_code")
        status_code = int(status_raw) if isinstance(status_raw, int) and not isinstance(status_raw, bool) else (403 if event.outcome == "blocked" else 200)
        record["http"] = {
            "hostname": str(safe_details.get("dst_fqdn") or event.dst_component or "app.internal"),
            "url": str(safe_details.get("uri_path") or safe_details.get("http_path") or "/"),
            "http_user_agent": str(safe_details.get("user_agent") or "Mozilla/5.0"),
            "http_method": str(safe_details.get("http_method") or "GET").upper(),
            "protocol": "HTTP/1.1",
            "status": status_code,
            "length": int(safe_details.get("bytes_sent") or 512) if isinstance(safe_details.get("bytes_sent"), int) else 512,
        }
    if is_dns:
        record["dns"] = {
            "type": "query",
            "id": _int_hash(event.event_id + ":dns", 65000, 1),
            "rrname": str(safe_details.get("query_name") or safe_details.get("dst_domain") or "corp.example.com"),
            "rrtype": str(safe_details.get("query_type") or safe_details.get("record_type") or "A").upper(),
            "rcode": "NXDOMAIN" if event.outcome == "failure" else "NOERROR",
        }
    if safe_details.get("tls_ja3") or ev_type == "tls":
        tls_obj: dict[str, Any] = {
            "sni": str(safe_details.get("dst_domain") or safe_details.get("dst_fqdn") or event.dst_component or "app.internal"),
            "version": "TLS 1.3",
        }
        if safe_details.get("tls_ja3"):
            tls_obj["ja3"] = {"hash": str(safe_details["tls_ja3"])}
        record["tls"] = tls_obj
    if not strip_labels and event.labels:
        record["archsim_ground_truth"] = dict(event.labels)
    return record


def to_zeek_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    dport = _default_port(event)
    sport = _int_hash(event.event_id + ":zsp", 16000, 49152)
    uid = "C" + hashlib.sha256(event.event_id.encode("utf-8")).hexdigest()[:17]

    if event.log_source in (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS) or dport == 53:
        engine = "DNS"
        proto = "udp"
    elif event.log_source == LogSourceType.SSH_AUTH or dport == 22:
        engine = "SSH"
        proto = "tcp"
    elif safe_details.get("tls_ja3") or dport == 443:
        engine = "SSL"
        proto = "tcp"
    else:
        engine = "CONN"
        proto = "tcp"

    record: dict[str, Any] = {
        "bro_engine": engine,
        "ts": round(dt.timestamp(), 6),
        "uid": uid,
        "id.orig_h": event.src_ip,
        "id.orig_p": sport,
        "id.resp_h": event.dst_ip or "10.30.0.10",
        "id.resp_p": dport,
        "proto": proto,
    }
    if engine == "DNS":
        record["query"] = str(safe_details.get("query_name") or safe_details.get("dst_domain") or "corp.example.com")
        record["qtype_name"] = str(safe_details.get("query_type") or safe_details.get("record_type") or "A").upper()
        record["rcode_name"] = "NXDOMAIN" if event.outcome == "failure" else "NOERROR"
    elif engine == "SSH":
        record["auth_success"] = event.outcome not in ("failure", "blocked")
        record["client"] = "SSH-2.0-OpenSSH_9.3"
    elif engine == "SSL":
        record["server_name"] = str(safe_details.get("dst_domain") or safe_details.get("dst_fqdn") or event.dst_component or "app.internal")
        record["version"] = "TLSv13"
        if safe_details.get("tls_ja3"):
            record["ja3"] = str(safe_details["tls_ja3"])
    else:
        record["conn_state"] = "REJ" if event.outcome == "blocked" else "SF"
        record["orig_bytes"] = int(safe_details.get("bytes_in") or 512) if isinstance(safe_details.get("bytes_in"), int) else 512
        record["resp_bytes"] = int(safe_details.get("bytes_out") or safe_details.get("bytes_sent") or 1024) if isinstance(safe_details.get("bytes_out") or safe_details.get("bytes_sent"), int) else 1024
    if not strip_labels and event.labels:
        record["archsim_ground_truth"] = dict(event.labels)
    return record


def to_linux_auditd_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    seq = _int_hash(event.event_id + ":aud", 90000, 100)
    epoch = dt.timestamp()
    pid = safe_details.get("pid") if isinstance(safe_details.get("pid"), int) else _int_hash(event.event_id + ":pid", 25000, 1200)
    ppid = safe_details.get("ppid") if isinstance(safe_details.get("ppid"), int) else 1024
    cmd = _clean_line(safe_details.get("command_line") or safe_details.get("process_name") or event.action, 200)
    first_tok = cmd.split()[0] if cmd.split() else "bash"
    if first_tok.startswith("/"):
        exe = re.sub(r'["\x00-\x1f\x7f]', "", first_tok)[:200] or "/bin/bash"
        comm = re.sub(r'["\x00-\x1f\x7f]', "", exe.rsplit("/", 1)[-1])[:32] or "bash"
    else:
        comm = re.sub(r"[^a-zA-Z0-9_.-]", "", first_tok)[:32] or "bash"
        exe = f"/usr/bin/{comm}"
    is_root = str(safe_details.get("privilege_level") or "") == "admin" or "sudo" in cmd.lower() or "root" in safe_user.lower()
    uid = 0 if is_root else 1000
    success = "no" if event.outcome in ("failure", "blocked") else "yes"
    exit_code = 13 if success == "no" else 0
    return (
        f"type=SYSCALL msg=audit({epoch:.3f}:{seq}): arch=c000003e syscall=59 success={success} "
        f"exit={exit_code} a0=55a1 a1=55a2 a2=55a3 a3=0 items=2 ppid={ppid} pid={pid} "
        f"auid=1000 uid={uid} gid={uid} euid={uid} suid={uid} fsuid={uid} egid={uid} sgid={uid} fsgid={uid} "
        f'tty=pts0 ses=1 comm="{comm}" exe="{exe}" key="audit-wazuh-c"'
    )


def to_linux_sudo_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    bsd_ts = f"{_MONTH_ABBR[dt.month - 1]} {dt.day:2d} {dt.strftime('%H:%M:%S')}"
    host = _clean_line(event.hostname or event.dst_component or "linux-srv-01", 48).replace(" ", "_")
    cmd = _clean_line(safe_details.get("command_line") or "/bin/bash", 220)
    if event.outcome in ("failure", "blocked"):
        return f"{bsd_ts} {host} sudo:   {safe_user} : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/{safe_user} ; USER=root ; COMMAND={cmd}"
    return f"{bsd_ts} {host} sudo:   {safe_user} : TTY=pts/0 ; PWD=/home/{safe_user} ; USER=root ; COMMAND={cmd}"


def to_linux_pam_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    bsd_ts = f"{_MONTH_ABBR[dt.month - 1]} {dt.day:2d} {dt.strftime('%H:%M:%S')}"
    host = _clean_line(event.hostname or event.dst_component or "linux-srv-01", 48).replace(" ", "_")
    pid = _int_hash(event.event_id + ":pam", 50000, 10000)
    if event.outcome in ("failure", "blocked"):
        return (
            f"{bsd_ts} {host} sshd[{pid}]: pam_unix(sshd:auth): authentication failure; "
            f"logname= uid=0 euid=0 tty=ssh ruser= rhost={event.src_ip}  user={safe_user}"
        )
    return f"{bsd_ts} {host} sshd[{pid}]: pam_unix(sshd:session): session opened for user {safe_user}(uid=1000) by (uid=0)"


def _xml_attr_escape(val: str) -> str:
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", val)
    return xml_escape(cleaned, {"'": "&apos;", '"': "&quot;"})


def to_windows_eventchannel_wire(event: SecurityEvent, strip_labels: bool = False) -> str:
    win_rec = to_windows_event_record(event, strip_labels=strip_labels)
    sys_obj = win_rec["win"]["system"]
    ev_data = win_rec["win"]["eventdata"]
    dt = _to_utc(event.timestamp)
    sys_time = f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{dt.microsecond:06d}0Z"
    channel = str(sys_obj.get("channel") or "Security")
    event_id = str(sys_obj.get("eventID") or "4688")
    provider = str(sys_obj.get("providerName") or "Microsoft-Windows-Security-Auditing")
    computer = str(sys_obj.get("computer") or "WIN-HOST-01")
    rec_id = str(_int_hash(event.event_id + ":evr", 900000, 1000))
    message = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", str(sys_obj.get("message") or event.event_type))

    if channel == "Security":
        level = "0"
        task = "12544" if event_id in ("4624", "4625", "4634") else "13824"
        keywords = "0x8010000000000000" if event_id == "4625" or event.outcome in ("failure", "blocked") else "0x8020000000000000"
    else:
        level = "4"
        task = event_id
        keywords = "0x8000000000000000"

    data_xml = "".join(
        f"<Data Name='{_xml_attr_escape(str(k))}'>{_xml_attr_escape(str(v))}</Data>"
        for k, v in ev_data.items()
        if v is not None
    )
    event_xml = (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
        "<System>"
        f"<Provider Name='{_xml_attr_escape(provider)}'/>"
        f"<EventID>{_xml_attr_escape(event_id)}</EventID>"
        f"<Version>0</Version>"
        f"<Level>{level}</Level>"
        f"<Task>{task}</Task>"
        "<Opcode>0</Opcode>"
        f"<Keywords>{keywords}</Keywords>"
        f"<TimeCreated SystemTime='{sys_time}'/>"
        f"<EventRecordID>{rec_id}</EventRecordID>"
        f"<Channel>{_xml_attr_escape(channel)}</Channel>"
        f"<Computer>{_xml_attr_escape(computer)}</Computer>"
        "</System>"
        f"<EventData>{data_xml}</EventData>"
        "</Event>"
    )
    return json.dumps({"Event": event_xml, "Message": message}, ensure_ascii=False)
