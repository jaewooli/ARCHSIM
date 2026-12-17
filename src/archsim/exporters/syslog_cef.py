"""RFC 5424 Syslog and ArcSight CEF security log exporters."""

from __future__ import annotations

import re
from datetime import timezone

from archsim.guardrails import (
    sanitize_actor_category,
    sanitize_actor_identity,
    sanitize_correlation_id,
    sanitize_event_details,
)
from archsim.models import SecurityEvent, Severity

SYSLOG_SEV: dict[Severity, int] = {
    Severity.INFO: 6,
    Severity.LOW: 5,
    Severity.MEDIUM: 4,
    Severity.HIGH: 3,
    Severity.CRITICAL: 2,
}

CEF_SEV: dict[Severity, int] = {
    Severity.INFO: 1,
    Severity.LOW: 3,
    Severity.MEDIUM: 5,
    Severity.HIGH: 8,
    Severity.CRITICAL: 10,
}


def _strip_ctrl(val: object) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(val))


def _cef_header_escape(val: object) -> str:
    """Escape CEF header fields (`\\` and `|` only; keep `=` unescaped)."""
    return _strip_ctrl(val).replace("\\", "\\\\").replace("|", "\\|")


def _cef_ext_escape(val: object) -> str:
    """Escape CEF extension values (`\\` and `=` only; keep `|` unescaped)."""
    return _strip_ctrl(val).replace("\\", "\\\\").replace("=", "\\=")


def _syslog_token(val: str, max_len: int = 48) -> str:
    """Sanitize RFC 5424 header tokens (HOSTNAME / APP-NAME / MSGID) to printable non-space ASCII."""
    cleaned = re.sub(r"[^\x21-\x7e]+", "_", val.strip())[:max_len]
    return cleaned or "-"


def _syslog_sd_escape(val: object) -> str:
    """Escape RFC 5424 SD-PARAM value (`\\`, `"`, `]`) and strip control characters."""
    return (
        _strip_ctrl(val)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("]", "\\]")
    )


def _syslog_msg_clean(val: object) -> str:
    """Strip CR/LF and control characters from free-form syslog MSG text."""
    return _strip_ctrl(val)


def to_cef_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    sev = CEF_SEV[event.severity]
    safe_id, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_cat = sanitize_actor_category(event.actor_category.value, strip_labels)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)
    ext_parts = [
        f"rt={int(event.timestamp.timestamp() * 1000)}",
        f"src={_cef_ext_escape(event.src_ip)}",
        f"dst={_cef_ext_escape(event.dst_ip or '')}",
        f"suser={_cef_ext_escape(safe_user)}",
        f"suid={_cef_ext_escape(safe_id)}",
        f"act={_cef_ext_escape(event.action)}",
        f"outcome={_cef_ext_escape(event.outcome)}",
        f"cs1Label=ActorCategory cs1={_cef_ext_escape(safe_cat)}",
        f"cs2Label=DstComponent cs2={_cef_ext_escape(event.dst_component)}",
    ]
    if event.hostname:
        ext_parts.append(f"shost={_cef_ext_escape(event.hostname)}")
    dhost = event.details.get("dst_fqdn") or event.details.get("query_name") or event.details.get("dst_domain")
    if dhost:
        ext_parts.append(f"dhost={_cef_ext_escape(dhost)}")
    dst_port = event.details.get("dst_port")
    if isinstance(dst_port, int) and not isinstance(dst_port, bool):
        ext_parts.append(f"dpt={dst_port}")
    if event.edr_agent_id:
        ext_parts.append(f"cs3Label=EdrAgentId cs3={_cef_ext_escape(event.edr_agent_id)}")
    if safe_corr:
        ext_parts.append(f"cs4Label=CorrelationId cs4={_cef_ext_escape(safe_corr)}")
    if "command_line" in event.details:
        ext_parts.append(f"cs5Label=CommandLine cs5={_cef_ext_escape(event.details['command_line'])}")
    if "process_name" in event.details:
        ext_parts.append(f"dproc={_cef_ext_escape(event.details['process_name'])}")
    if "file_path" in event.details:
        ext_parts.append(f"fname={_cef_ext_escape(event.details['file_path'])}")
    if "uri_path" in event.details:
        ext_parts.append(f"request={_cef_ext_escape(event.details['uri_path'])}")
    msg_val = (
        event.details.get("sql_statement")
        if strip_labels
        else (event.details.get("edr_detection_name") or event.details.get("sql_statement"))
    )
    if msg_val:
        ext_parts.append(f"msg={_cef_ext_escape(str(msg_val)[:200])}")
    if not strip_labels and event.labels.get("mitre_technique"):
        ext_parts.append(f"cs6Label=MitreTechnique cs6={_cef_ext_escape(event.labels['mitre_technique'])}")

    ext = " ".join(ext_parts)
    return (
        f"CEF:0|ArchSim|{_cef_header_escape(event.vendor)}|0.1|"
        f"{_cef_header_escape(event.log_source.value)}|{_cef_header_escape(event.event_type)}|{sev}|{ext}"
    )


def to_syslog_line(event: SecurityEvent, strip_labels: bool = False) -> str:
    # Facility 10 (security/authpriv) * 8 + severity
    pri = 10 * 8 + SYSLOG_SEV[event.severity]
    dt_utc = (
        event.timestamp.replace(tzinfo=timezone.utc)
        if event.timestamp.tzinfo is None
        else event.timestamp.astimezone(timezone.utc)
    )
    ts = dt_utc.isoformat().replace("+00:00", "Z")
    host = _syslog_token(event.hostname or event.dst_component, max_len=255)
    app = _syslog_token(event.vendor, max_len=48)
    msgid = _syslog_token(event.log_source.value, max_len=32)
    safe_id, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_cat = sanitize_actor_category(event.actor_category.value, strip_labels)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)

    sd_fields = [
        f'actor="{_syslog_sd_escape(safe_id)}"',
        f'user="{_syslog_sd_escape(safe_user)}"',
        f'category="{_syslog_sd_escape(safe_cat)}"',
        f'src="{_syslog_sd_escape(event.src_ip)}"',
        f'dst="{_syslog_sd_escape(event.dst_ip or "-")}"',
        f'action="{_syslog_sd_escape(event.action)}"',
        f'outcome="{_syslog_sd_escape(event.outcome)}"',
    ]
    if safe_corr:
        sd_fields.append(f'corr="{_syslog_sd_escape(safe_corr)}"')
    if not strip_labels and event.labels.get("mitre_technique"):
        sd_fields.append(f'mitre="{_syslog_sd_escape(event.labels["mitre_technique"])}"')

    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    detail_preview = " ".join(
        f"{_syslog_msg_clean(k)}={_syslog_msg_clean(v)}"
        for k, v in list(safe_details.items())[:12]
        if v is not None
    )
    sd = f"[archsim@32473 {' '.join(sd_fields)}]"
    return f"<{pri}>1 {ts} {host} {app} - {msgid} {sd} {_syslog_msg_clean(event.event_type)} {detail_preview}".strip()
