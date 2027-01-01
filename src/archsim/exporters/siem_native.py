from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any

from archsim.llm.guardrails import (
    sanitize_actor_category,
    sanitize_actor_identity,
    sanitize_correlation_id,
    sanitize_event_details,
)
from archsim.models import LogSourceType, SecurityEvent, Severity

_MONTH_ABBR = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _clean_line(val: object, max_len: int = 400) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(val)).strip()[:max_len]


def _deterministic_guid(seed_text: str) -> str:
    h = hashlib.sha256(seed_text.encode("utf-8")).hexdigest().upper()
    return f"{{{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}}}"


def _original_file_name(image_path: str) -> str:
    base = image_path.replace("\\", "/").rsplit("/", 1)[-1]
    low = base.lower()
    known = {
        "powershell.exe": "PowerShell.EXE",
        "pwsh.exe": "pwsh.exe",
        "cmd.exe": "Cmd.Exe",
        "certutil.exe": "CertUtil.exe",
        "vssadmin.exe": "VSSADMIN.EXE",
        "rundll32.exe": "RUNDLL32.EXE",
        "mshta.exe": "MSHTA.EXE",
        "wscript.exe": "wscript.exe",
        "whoami.exe": "whoami.exe",
        "mimikatz.exe": "mimikatz.exe",
        "svchost.exe": "svchost.exe",
    }
    return known.get(low, base)


def _agent_id_for_host(host: str) -> str:
    n = (int(hashlib.sha256(host.encode("utf-8")).hexdigest()[:6], 16) % 998) + 1
    return f"{n:03d}"


def _attach_gt(record: dict[str, Any], event: SecurityEvent, strip_labels: bool) -> dict[str, Any]:
    if not strip_labels and event.labels:
        record["archsim_ground_truth"] = dict(event.labels)
    return record


def to_nginx_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    """Format a SecurityEvent as a standard Nginx/Apache Combined access log line (Wazuh web-accesslog compatible)."""
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    user_field = "-" if (not safe_user or safe_user == "anonymous") else _clean_line(safe_user, 64).replace(" ", "_")
    ts_str = f"{dt.day:02d}/{_MONTH_ABBR[dt.month - 1]}/{dt.year}:{dt.strftime('%H:%M:%S')} +0000"
    method = _clean_line(
        safe_details.get("http_method") or safe_details.get("method") or event.action or "GET", 16
    ).upper()
    if method not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
        method = "POST" if event.action.lower() in ("post", "put", "create") else "GET"
    uri = _clean_line(safe_details.get("uri_path") or safe_details.get("http_path") or "/", 256).replace('"', "%22")
    if not uri.startswith("/"):
        uri = f"/{uri}"
    default_status = 403 if event.outcome == "blocked" else (401 if event.outcome == "failure" else 200)
    raw_status = safe_details.get("status_code")
    status = int(raw_status) if isinstance(raw_status, int) and not isinstance(raw_status, bool) else default_status
    raw_bytes = safe_details.get("bytes_sent") or safe_details.get("bytes_out") or 512
    bytes_sent = int(raw_bytes) if isinstance(raw_bytes, int) and not isinstance(raw_bytes, bool) else 512
    referer = _clean_line(safe_details.get("referer") or "-", 160).replace('"', "")
    ua = _clean_line(safe_details.get("user_agent") or "Mozilla/5.0 (compatible; ArchSim/1.0)", 180).replace('"', "")
    base_line = f'{event.src_ip} - {user_field} [{ts_str}] "{method} {uri} HTTP/1.1" {status} {bytes_sent} "{referer}" "{ua}"'
    extras: list[str] = []
    if safe_details.get("x_forwarded_for"):
        xff = _clean_line(safe_details["x_forwarded_for"], 120).replace('"', "")
        extras.append(f'xff="{xff}"')
    if safe_details.get("x_request_id"):
        req_id = _clean_line(safe_details["x_request_id"], 64).replace('"', "")
        extras.append(f'req_id="{req_id}"')
    if safe_details.get("trace_id"):
        trace_id = _clean_line(safe_details["trace_id"], 64).replace('"', "")
        extras.append(f'trace_id="{trace_id}"')
    if safe_details.get("waf_rule_matched"):
        waf_rule = _clean_line(safe_details["waf_rule_matched"], 96).replace('"', "")
        extras.append(f'waf_rule="{waf_rule}"')
    if safe_details.get("payload_sample"):
        payload_s = _clean_line(safe_details["payload_sample"], 160).replace('"', "")
        extras.append(f'payload="{payload_s}"')
    return f"{base_line} {' '.join(extras)}" if extras else base_line


def to_firewall_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    """Format a SecurityEvent as a Palo Alto PAN-OS CSV TRAFFIC/THREAT syslog line (Wazuh paloalto decoder compatible)."""
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    host = _clean_line(event.hostname or event.dst_component or "fw-edge", 48).replace(" ", "_")
    bsd_ts = f"{_MONTH_ABBR[dt.month - 1]} {dt.day:2d} {dt.strftime('%H:%M:%S')}"
    pan_ts = dt.strftime("%Y/%m/%d %H:%M:%S")
    is_threat = event.outcome in ("blocked", "alert") and event.log_source in (LogSourceType.WAF, LogSourceType.EDR_NETWORK)
    log_type = "THREAT" if is_threat else "TRAFFIC"
    subtype = "vulnerability" if is_threat else ("drop" if event.outcome == "blocked" else "end")
    dst_ip = event.dst_ip or "10.30.0.10"
    rule_name = _clean_line(safe_details.get("rule_name") or safe_details.get("defense_rule") or "ALLOW-POLICY", 48).replace(",", "_")
    user_field = "" if safe_user == "anonymous" else _clean_line(safe_user, 48).replace(",", "_")
    proto = _clean_line(safe_details.get("protocol") or "tcp", 12).lower()
    raw_dport = safe_details.get("dst_port")
    dport = int(raw_dport) if isinstance(raw_dport, int) and not isinstance(raw_dport, bool) else 443
    sport = 49152 + (int(hashlib.sha256(event.event_id.encode()).hexdigest()[:4], 16) % 16000)
    action = "deny" if event.outcome in ("blocked", "failure") else ("alert" if event.outcome == "alert" else "allow")
    bytes_in = int(safe_details.get("bytes_in") or 512) if isinstance(safe_details.get("bytes_in"), int) else 512
    bytes_out = int(safe_details.get("bytes_out") or 1024) if isinstance(safe_details.get("bytes_out"), int) else 1024
    app = "ssl" if dport == 443 else ("dns" if dport == 53 else ("ssh" if dport == 22 else "web-browsing"))
    pri = 132 if action in ("deny", "alert") else 134
    csv_fields = (
        f"1,{pan_ts},001801000001,{log_type},{subtype},2561,{pan_ts},"
        f"{event.src_ip},{dst_ip},,,{rule_name},{user_field},,{app},vsys1,"
        f"untrust,trust,ethernet1/1,ethernet1/2,archsim,,1,1,{sport},{dport},0,0,0x0,"
        f"{proto},{action},{bytes_in + bytes_out},{bytes_out},{bytes_in},1,{pan_ts},0,any"
    )
    return f"<{pri}>{bsd_ts} {host} {csv_fields}"


def to_windows_event_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Convert a SecurityEvent to Windows EventChannel Security / Sysmon JSON (Wazuh windows_eventchannel compatible)."""
    dt = _to_utc(event.timestamp)
    safe_actor_id, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    computer = str(event.hostname or event.dst_component or "WIN-HOST-01")
    domain = str(safe_details.get("domain") or "CORP").split(".")[0].upper()

    channel = "Security"
    provider = "Microsoft-Windows-Security-Auditing"
    event_id = 4688
    task_msg = event.event_type
    event_data: dict[str, Any] = {}

    if event.log_source in (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH, LogSourceType.SSH_AUTH):
        if event.action == "logoff" or str(safe_details.get("event_id") or "") == "4634":
            event_id = 4634
            task_msg = "An account was logged off."
            event_data = {
                "TargetUserName": str(safe_details.get("target_username") or safe_user),
                "TargetDomainName": domain,
                "LogonType": str(safe_details.get("logon_type") or 3),
            }
        elif event.outcome in ("failure", "blocked"):
            event_id = 4625
            task_msg = "An account failed to log on."
            event_data = {
                "SubjectDomainName": domain,
                "TargetUserName": str(safe_details.get("target_username") or safe_user),
                "TargetDomainName": domain,
                "LogonType": str(safe_details.get("logon_type") or 3),
                "IpAddress": event.src_ip,
                "WorkstationName": computer,
                "LogonGuid": _deterministic_guid(f"logon:{event.event_id}:{safe_user}"),
                "FailureReason": str(safe_details.get("failure_reason") or "%%2313"),
                "Status": "0xc000006d",
            }
        else:
            event_id = 4624
            task_msg = "An account was successfully logged on."
            event_data = {
                "SubjectDomainName": domain,
                "TargetUserName": str(safe_details.get("target_username") or safe_user),
                "TargetDomainName": domain,
                "LogonType": str(safe_details.get("logon_type") or 3),
                "IpAddress": event.src_ip,
                "WorkstationName": computer,
                "LogonGuid": _deterministic_guid(f"logon:{event.event_id}:{safe_user}"),
                "AuthenticationPackageName": str(safe_details.get("auth_protocol") or "Kerberos"),
            }
    elif event.log_source == LogSourceType.EDR_PROCESS:
        channel = "Microsoft-Windows-Sysmon/Operational"
        provider = "Microsoft-Windows-Sysmon"
        event_id = 1
        task_msg = "Process Create"
        proc = str(safe_details.get("process_name") or "powershell.exe")
        parent = str(safe_details.get("parent_process") or "explorer.exe")
        image = proc if ("\\" in proc or "/" in proc) else f"C:\\Windows\\System32\\{proc}"
        parent_image = parent if ("\\" in parent or "/" in parent) else f"C:\\Windows\\System32\\{parent}"
        user_low = safe_user.lower()
        integrity = str(
            safe_details.get("integrity_level")
            or ("System" if user_low in ("system", "local service") else ("High" if "admin" in user_low or "svc" in user_low or event.severity in (Severity.HIGH, Severity.CRITICAL) else "Medium"))
        )
        event_data = {
            "ProcessGuid": _deterministic_guid(f"proc:{event.event_id}:{image}"),
            "ParentProcessGuid": _deterministic_guid(f"pproc:{event.event_id}:{parent_image}"),
            "LogonGuid": _deterministic_guid(f"logon:{safe_actor_id}:{computer}"),
            "Image": image,
            "OriginalFileName": str(safe_details.get("original_file_name") or _original_file_name(image)),
            "ParentImage": parent_image,
            "CommandLine": str(safe_details.get("command_line") or proc),
            "CurrentDirectory": str(safe_details.get("current_directory") or f"C:\\Users\\{safe_user}\\"),
            "IntegrityLevel": integrity,
            "ProcessId": str(safe_details.get("pid") or 4096),
            "ParentProcessId": str(safe_details.get("ppid") or safe_details.get("parent_pid") or 1024),
            "User": f"{domain}\\{safe_user}",
            "Hashes": f"SHA256={safe_details['sha256']}" if safe_details.get("sha256") else None,
        }
    elif event.log_source == LogSourceType.EDR_NETWORK:
        channel = "Microsoft-Windows-Sysmon/Operational"
        provider = "Microsoft-Windows-Sysmon"
        event_id = 3
        task_msg = "Network connection detected"
        img_net = str(safe_details.get("process_name") or "svchost.exe")
        event_data = {
            "ProcessGuid": _deterministic_guid(f"proc:{event.event_id}:{img_net}"),
            "ProcessId": str(safe_details.get("pid") or 4096),
            "Image": img_net,
            "User": f"{domain}\\{safe_user}",
            "Protocol": "tcp",
            "SourceIp": event.src_ip,
            "DestinationIp": event.dst_ip or "10.30.0.10",
            "DestinationPort": str(safe_details.get("dst_port") or 443),
            "DestinationHostname": safe_details.get("dst_domain"),
        }
    elif event.log_source == LogSourceType.EDR_FILE:
        channel = "Microsoft-Windows-Sysmon/Operational"
        provider = "Microsoft-Windows-Sysmon"
        event_id = 11
        task_msg = "File created"
        img_file = str(safe_details.get("process_name") or "explorer.exe")
        event_data = {
            "ProcessGuid": _deterministic_guid(f"proc:{event.event_id}:{img_file}"),
            "ProcessId": str(safe_details.get("pid") or 4096),
            "Image": img_file,
            "TargetFilename": str(safe_details.get("file_path") or f"C:\\Users\\{safe_user}\\Documents\\file.dat"),
            "User": f"{domain}\\{safe_user}",
        }
    elif event.log_source in (LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY):
        channel = "Microsoft-Windows-Sysmon/Operational"
        provider = "Microsoft-Windows-Sysmon"
        event_id = 22
        task_msg = "Dns query"
        img_dns = str(safe_details.get("process_name") or "svchost.exe")
        event_data = {
            "ProcessGuid": _deterministic_guid(f"proc:{event.event_id}:{img_dns}"),
            "ProcessId": str(safe_details.get("pid") or 4096),
            "Image": img_dns,
            "QueryName": str(safe_details.get("query_name") or safe_details.get("dst_domain") or "corp.example.com"),
            "QueryResults": str(safe_details.get("resolved_ip") or event.dst_ip or ""),
            "User": f"{domain}\\{safe_user}",
        }
    elif event.log_source == LogSourceType.IAM_AUDIT:
        act_low = (event.action or "").lower()
        ev_low = (event.event_type or "").lower()
        extra_iam: dict[str, Any] = {}
        if "kerberoast" in act_low or "kerberoast" in ev_low or "tgs" in act_low or "tgs_req" in ev_low:
            event_id = 4769
            task_msg = "A Kerberos service ticket was requested."
            extra_iam = {
                "TicketEncryptionType": str(safe_details.get("ticket_encryption_type") or "0x17"),
                "TicketOptions": str(safe_details.get("ticket_options") or "0x40810000"),
                "ServiceName": str(safe_details.get("service_name") or f"MSSQLSvc/db.{domain.lower()}:1433"),
            }
        elif (
            any(tok in act_low for tok in ("create_user", "add_user", "new_user", "enable_user", "user_create"))
            or "create_account" in ev_low
        ):
            event_id = 4720
            task_msg = "A user account was created."
        elif any(tok in act_low for tok in ("delete_user", "remove_user", "disable_user")):
            event_id = 4726
            task_msg = "A user account was deleted."
        elif any(tok in act_low for tok in ("group", "member")) and any(
            v in act_low for v in ("add", "attach", "grant", "modify", "update", "assign", "elevat", "escalat")
        ):
            event_id = 4728
            task_msg = "A member was added to a security-enabled global group."
        elif "tgt" in act_low or "kerberos" in act_low:
            event_id = 4768
            task_msg = "A Kerberos authentication ticket (TGT) was requested."
            extra_iam = {
                "TicketEncryptionType": str(safe_details.get("ticket_encryption_type") or "0x12"),
            }
        else:
            event_id = 4662
            task_msg = "An operation was performed on an object."
        event_data = {
            "SubjectDomainName": domain,
            "SubjectUserName": safe_user,
            "TargetUserName": str(safe_details.get("target_user") or safe_details.get("target_resource") or safe_user),
            "Action": event.action,
            "IpAddress": event.src_ip,
            **extra_iam,
        }
    else:
        event_id = 4688
        event_data = {
            "SubjectUserName": safe_user,
            "SubjectUserSid": safe_actor_id,
            "TargetComponent": event.dst_component,
            "Action": event.action,
            "Outcome": event.outcome,
            "IpAddress": event.src_ip,
        }

    sev_level = {
        Severity.INFO: "4",
        Severity.LOW: "4",
        Severity.MEDIUM: "3",
        Severity.HIGH: "2",
        Severity.CRITICAL: "1",
    }[event.severity]
    record: dict[str, Any] = {
        "win": {
            "system": {
                "providerName": provider,
                "eventID": str(event_id),
                "level": sev_level,
                "channel": channel,
                "computer": computer,
                "systemTime": dt.isoformat().replace("+00:00", "Z"),
                "eventRecordID": event.event_id,
                "severityValue": event.severity.value.upper(),
                "message": task_msg,
            },
            "eventdata": {k: v for k, v in event_data.items() if v is not None},
        }
    }
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)
    if safe_corr:
        record["win"]["system"]["correlationActivityID"] = safe_corr
    return _attach_gt(record, event, strip_labels)


def to_wazuh_syslog_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    """Produce a Wazuh built-in decoder-compatible raw syslog line (sshd / nginx / paloalto / json)."""
    dt = _to_utc(event.timestamp)
    bsd_ts = f"{_MONTH_ABBR[dt.month - 1]} {dt.day:2d} {dt.strftime('%H:%M:%S')}"
    host = _clean_line(event.hostname or event.dst_component or "srv-01", 48).replace(" ", "_")
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)

    if event.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        return to_nginx_line(event, strip_labels=strip_labels)
    if event.log_source == LogSourceType.FIREWALL:
        return to_firewall_line(event, strip_labels=strip_labels)
    if event.log_source == LogSourceType.SSH_AUTH:
        pid = 10000 + (int(hashlib.sha256(event.event_id.encode()).hexdigest()[:4], 16) % 50000)
        port = 40000 + (pid % 20000)
        method = str(safe_details.get("auth_method") or "publickey")
        if event.outcome in ("failure", "blocked"):
            return f"<38>{bsd_ts} {host} sshd[{pid}]: Failed {method} for {safe_user} from {event.src_ip} port {port} ssh2"
        return f"<38>{bsd_ts} {host} sshd[{pid}]: Accepted {method} for {safe_user} from {event.src_ip} port {port} ssh2"
    if event.log_source in (LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE, LogSourceType.EDR_NETWORK, LogSourceType.EDR_DNS):
        os_type = str(safe_details.get("os_type") or "").lower()
        if os_type == "windows":
            return json.dumps(to_windows_event_record(event, strip_labels=strip_labels), ensure_ascii=False)
        proc = _clean_line(safe_details.get("process_name") or "auditd", 32)
        pid = safe_details.get("pid") or 4096
        detail_msg = _clean_line(
            safe_details.get("command_line")
            or safe_details.get("file_path")
            or safe_details.get("query_name")
            or safe_details.get("dst_domain")
            or event.action,
            240,
        )
        return f"<86>{bsd_ts} {host} {proc}[{pid}]: user={safe_user} action={event.action} outcome={event.outcome} detail={detail_msg}"
    if event.log_source == LogSourceType.DB_AUDIT:
        pid = 2000 + (int(hashlib.sha256(event.event_id.encode()).hexdigest()[:4], 16) % 20000)
        if str(safe_details.get("cache_engine") or "").lower() == "redis" or "redis" in (event.vendor or "").lower():
            cmd = _clean_line(safe_details.get("command") or safe_details.get("redis_command") or event.action.upper(), 160)
            key = _clean_line(safe_details.get("key") or "", 120)
            return f"<134>{bsd_ts} {host} redis-server[{pid}]: AUDIT user={safe_user} client={event.src_ip} cmd={cmd} key={key} outcome={event.outcome}"
        db_name = _clean_line(safe_details.get("database") or "app_db", 64)
        stmt = _clean_line(safe_details.get("sql_statement") or event.action.upper(), 240).replace('"', "'")
        return f'<134>{bsd_ts} {host} postgres[{pid}]: LOG: AUDIT: user={safe_user},db={db_name},client={event.src_ip},statement="{stmt}"'
    return json.dumps(to_wazuh_record(event, strip_labels=strip_labels), ensure_ascii=False)


def to_wazuh_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Convert a SecurityEvent to Wazuh Manager archives.json / alerts.json native structure."""
    dt = _to_utc(event.timestamp)
    safe_actor_id, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_cat = sanitize_actor_category(event.actor_category.value, strip_labels)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)

    agent_name = str(event.hostname or event.dst_component or "archsim-host")
    agent_ip = str(event.dst_ip or event.src_ip)
    sev_to_level = {
        Severity.INFO: 3,
        Severity.LOW: 5,
        Severity.MEDIUM: 7,
        Severity.HIGH: 10,
        Severity.CRITICAL: 13,
    }

    decoder_name = "json"
    location = f"/var/log/{event.vendor}.log"
    full_log = ""
    data_payload: dict[str, Any] = {
        "srcip": event.src_ip,
        "dstip": event.dst_ip,
        "srcuser": safe_user,
        "actor_id": safe_actor_id,
        "actor_category": safe_cat,
        "dst_component": event.dst_component,
        "action": event.action,
        "outcome": event.outcome,
        **safe_details,
    }

    if event.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        decoder_name = "web-accesslog"
        location = "/var/log/nginx/access.log"
        full_log = to_nginx_line(event, strip_labels=strip_labels)
        data_payload["url"] = safe_details.get("uri_path")
        data_payload["protocol"] = safe_details.get("http_method") or "GET"
    elif event.log_source == LogSourceType.FIREWALL:
        decoder_name = "paloalto"
        location = "syslog"
        full_log = to_firewall_line(event, strip_labels=strip_labels)
    elif event.log_source == LogSourceType.SSH_AUTH:
        decoder_name = "sshd"
        location = "/var/log/auth.log"
        full_log = to_wazuh_syslog_line(event, strip_labels=strip_labels)
    elif str(safe_details.get("os_type") or "").lower() == "windows" or event.vendor == "microsoft_ad":
        decoder_name = "windows_eventchannel"
        location = "EventChannel"
        win_rec = to_windows_event_record(event, strip_labels=strip_labels)
        data_payload = win_rec
        full_log = json.dumps(win_rec, ensure_ascii=False)
    elif event.log_source == LogSourceType.EDR_FILE:
        decoder_name = "syscheck_integrity_changed"
        location = "syscheck"
        full_log = f"File '{safe_details.get('file_path') or ''}' action={event.action} user={safe_user}"
    else:
        full_log = json.dumps(
            {k: v for k, v in data_payload.items() if v is not None},
            ensure_ascii=False,
        )

    rule_id = str(100100 + (int(hashlib.sha256(event.event_type.encode()).hexdigest()[:4], 16) % 9000))
    rule_obj: dict[str, Any] = {
        "level": sev_to_level[event.severity],
        "description": f"{event.vendor}: {event.event_type} ({event.action})",
        "id": rule_id,
        "groups": [event.log_source.value, event.vendor],
    }
    if not strip_labels and event.labels.get("mitre_technique"):
        rule_obj["mitre"] = {
            "id": [str(event.labels["mitre_technique"])],
            "tactic": [str(event.labels.get("mitre_tactic") or "")],
        }

    record: dict[str, Any] = {
        "timestamp": f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{dt.microsecond // 1000:03d}+0000",
        "id": event.event_id,
        "agent": {
            "id": _agent_id_for_host(agent_name),
            "name": agent_name,
            "ip": agent_ip,
        },
        "manager": {"name": "wazuh-manager"},
        "decoder": {"name": decoder_name},
        "rule": rule_obj,
        "location": location,
        "full_log": full_log,
        "data": {k: v for k, v in data_payload.items() if v is not None} if isinstance(data_payload, dict) else data_payload,
    }
    if safe_corr:
        record["correlation_id"] = safe_corr
    return _attach_gt(record, event, strip_labels)
