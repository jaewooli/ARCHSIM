from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from archsim.exporters.ocsf import to_ocsf_record
from archsim.llm.guardrails import (
    has_leak_marker,
    sanitize_actor_identity,
    sanitize_correlation_id,
    sanitize_event_details,
)
from archsim.models import ActorCategory, LogSourceType, SecurityEvent, Severity


def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

_SERVICE_ACTORS = frozenset(
    {
        ActorCategory.SERVICE_ACCOUNT,
        ActorCategory.COMPROMISED_SERVICE,
        ActorCategory.CICD_AUTOMATION,
    }
)


def _attach_ground_truth(record: dict[str, Any], event: SecurityEvent, strip_labels: bool) -> dict[str, Any]:
    if not strip_labels:
        record["archsim_ground_truth"] = dict(event.labels)
    return record


def to_cloudtrail_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Convert a SecurityEvent to AWS CloudTrail v1.09 record format."""
    api_op = str(event.details.get("api_operation") or event.action)
    if event.log_source == LogSourceType.K8S_AUDIT:
        event_source = "eks.amazonaws.com"
        op_name = api_op
    elif ":" in api_op:
        svc_prefix, op_name = api_op.split(":", 1)
        event_source = f"{svc_prefix.lower()}.amazonaws.com"
    elif event.log_source == LogSourceType.STORAGE_ACCESS:
        event_source = "s3.amazonaws.com"
        op_name = event.action
    else:
        event_source = f"{event.vendor.replace('_', '-').lower()}.amazonaws.com"
        op_name = api_op

    safe_actor_id, safe_username = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    is_service = event.actor_category in _SERVICE_ACTORS
    user_identity: dict[str, Any] = {
        "type": "AssumedRole" if is_service else "IAMUser",
        "principalId": safe_actor_id,
        "arn": (
            f"arn:aws:sts::123456789012:assumed-role/{safe_username}/archsim-session"
            if is_service
            else f"arn:aws:iam::123456789012:user/{safe_username}"
        ),
        "accountId": "123456789012",
        "userName": safe_username,
    }

    req_params: dict[str, Any] = {}
    for k, v in event.details.items():
        if v is None:
            continue
        if k == "bucket":
            req_params.setdefault("bucketName", v)
        elif k == "object_key":
            req_params.setdefault("key", v)
        elif k in (
            "bucketName",
            "key",
            "resource_arn",
            "role_arn",
            "policy_arn",
            "key_alias",
            "key_id",
            "secret_ids_accessed",
            "assumed_role",
            "target_user",
        ):
            if k == "target_user" and strip_labels and isinstance(v, str) and has_leak_marker(v):
                req_params[k] = safe_username
            else:
                req_params[k] = v

    record: dict[str, Any] = {
        "eventVersion": "1.09",
        "userIdentity": user_identity,
        "eventTime": _to_utc(event.timestamp).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": event_source,
        "eventName": op_name,
        "awsRegion": str(event.details.get("region") or "ap-northeast-2"),
        "sourceIPAddress": event.src_ip,
        "userAgent": str(event.details.get("user_agent") or "aws-sdk-python/1.34"),
        "requestParameters": req_params or {"targetComponent": event.dst_component},
        "responseElements": None,
        "readOnly": op_name.lower().startswith(("get", "list", "describe", "select", "watch", "head", "lookup")),
        "eventID": event.event_id,
        "eventType": "AwsApiCall",
        "recipientAccountId": "123456789012",
    }
    if event.outcome in ("failure", "blocked"):
        record["errorCode"] = str(event.details.get("error_code") or "AccessDenied")
        record["errorMessage"] = f"Action {op_name} failed with outcome={event.outcome}"
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)
    if safe_corr:
        record["sharedEventID"] = safe_corr

    return _attach_ground_truth(record, event, strip_labels)


def to_okta_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Convert a SecurityEvent to Okta System Log API v1 format."""
    sev_map = {
        Severity.INFO: "INFO",
        Severity.LOW: "INFO",
        Severity.MEDIUM: "WARN",
        Severity.HIGH: "ERROR",
        Severity.CRITICAL: "ERROR",
    }
    outcome_map = {
        "success": "SUCCESS",
        "failure": "FAILURE",
        "blocked": "DENY",
        "alert": "CHALLENGE",
    }
    if event.log_source == LogSourceType.IDP_AUTH:
        if event.outcome == "failure":
            okta_type = "user.session.start.failed"
        elif not strip_labels and event.details.get("impossible_travel_alert"):
            okta_type = "policy.evaluate_sign_on.impossible_travel"
        else:
            okta_type = "user.authentication.sso"
    elif event.log_source == LogSourceType.VPN_AUTH:
        okta_type = "user.vpn.session"
    else:
        okta_type = f"system.{event.log_source.value}.{event.action}"

    safe_actor_id, safe_username = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    target_user = str(event.details.get("target_username") or safe_username)
    if strip_labels and has_leak_marker(target_user):
        target_user = safe_username
    display_name = (
        target_user.split("@")[0]
        if event.details.get("target_username") and safe_username == "anonymous"
        else safe_username
    )
    app_name = str(event.details.get("app_name") or event.dst_component)

    record: dict[str, Any] = {
        "uuid": event.event_id,
        "published": _to_utc(event.timestamp).isoformat().replace("+00:00", "Z"),
        "eventType": okta_type,
        "version": "0",
        "severity": sev_map[event.severity],
        "legacyEventType": event.event_type,
        "displayMessage": f"{event.event_type} ({event.action}) -> {app_name}",
        "actor": {
            "id": safe_actor_id,
            "type": "User",
            "alternateId": target_user,
            "displayName": display_name,
        },
        "client": {
            "ipAddress": event.src_ip,
            "userAgent": {
                "rawUserAgent": str(event.details.get("user_agent") or "OktaClient/1.0"),
            },
            "geographicalContext": {
                "country": str(event.details.get("geo_country") or "Unknown"),
            },
        },
        "outcome": {
            "result": outcome_map.get(event.outcome, "UNKNOWN"),
            "reason": event.details.get("failure_reason"),
        },
        "target": [
            {
                "id": event.dst_component,
                "type": "AppInstance",
                "displayName": app_name,
            }
        ],
        "transaction": {
            "id": sanitize_correlation_id(event.correlation_id, strip_labels) or event.event_id,
            "type": "WEB",
        },
        "debugContext": {
            "debugData": {
                k: v
                for k, v in sanitize_event_details(event.details, strip_labels, safe_username).items()
                if k not in ("user_agent", "geo_country") and v is not None
            }
        },
    }
    return _attach_ground_truth(record, event, strip_labels)


def to_crowdstrike_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Convert a SecurityEvent to CrowdStrike Falcon FDR native event format."""
    if event.log_source == LogSourceType.EDR_PROCESS:
        simple_name = "ProcessRollup2"
    elif event.log_source == LogSourceType.EDR_FILE:
        simple_name = "FileWritten" if event.action == "file_write" else "FileOpenInfo"
    elif event.log_source == LogSourceType.EDR_NETWORK:
        simple_name = "NetworkConnectIP4"
    elif event.log_source in (LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY):
        simple_name = "DnsRequest"
    else:
        simple_name = "SyntheticHostEvent"

    safe_actor_id, safe_username = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    raw_os = event.details.get("os_type")
    cmd_low = str(event.details.get("command_line", "")).lower()
    fpath_str = str(event.details.get("file_path", ""))
    if raw_os:
        os_type = str(raw_os).lower()
    elif ".exe" in cmd_low or "c:\\" in cmd_low or "c:\\" in fpath_str.lower():
        os_type = "windows"
    elif fpath_str.startswith("/") or cmd_low.startswith("/") or event.hostname is None:
        os_type = "linux"
    else:
        os_type = "windows"
    platform_map = {"windows": "Win", "macos": "Mac", "linux": "Lin"}

    record: dict[str, Any] = {
        "cid": "0123456789abcdef0123456789abcdef",
        "aid": event.edr_agent_id or f"aid-{safe_actor_id}",
        "timestamp": str(int(_to_utc(event.timestamp).timestamp() * 1000)),
        "event_simpleName": simple_name,
        "event_platform": platform_map.get(os_type, "Lin"),
        "ComputerName": event.hostname or event.dst_component,
        "UserName": safe_username,
        "LocalAddressIP4": event.src_ip,
        "id": event.event_id,
    }
    if event.details.get("process_name"):
        record["ImageFileName"] = event.details["process_name"]
    if event.details.get("parent_process"):
        record["ParentBaseFileName"] = event.details["parent_process"]
    if event.details.get("command_line"):
        record["CommandLine"] = event.details["command_line"]
    if event.details.get("pid") is not None:
        record["RawProcessId"] = str(event.details["pid"])
    if event.details.get("ppid") is not None:
        record["ParentProcessId"] = str(event.details["ppid"])
    if event.details.get("sha256"):
        record["SHA256HashData"] = event.details["sha256"]
    if event.details.get("file_path"):
        record["TargetFileName"] = event.details["file_path"]
    if event.details.get("file_size_bytes") is not None:
        record["Size"] = str(event.details["file_size_bytes"])
    if event.details.get("query_name"):
        record["DomainName"] = event.details["query_name"]
        record["RequestType"] = str(event.details.get("query_type") or "A")
    elif event.details.get("dst_domain"):
        record["DomainName"] = event.details["dst_domain"]
    if event.log_source == LogSourceType.EDR_NETWORK:
        record["RemoteAddressIP4"] = event.dst_ip or ""
        record["RemotePort"] = str(event.details.get("dst_port") or 443)
        record["Protocol"] = "6"
        if event.details.get("bytes_out") is not None:
            record["BytesOut"] = str(event.details["bytes_out"])
        if event.details.get("bytes_in") is not None:
            record["BytesIn"] = str(event.details["bytes_in"])

    return _attach_ground_truth(record, event, strip_labels)


def to_db_audit_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Convert a SecurityEvent to a PostgreSQL/MySQL/Redis database audit record."""
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)
    is_cache = str(safe_details.get("cache_engine") or "").lower() == "redis" or "redis" in (event.vendor or "").lower()
    engine = "redis" if is_cache else ("mysql" if "mysql" in (event.vendor or "").lower() else "postgres")
    record: dict[str, Any] = {
        "schema": "db_audit",
        "engine": engine,
        "timestamp": dt.isoformat().replace("+00:00", "Z"),
        "event_id": event.event_id,
        "database": str(safe_details.get("database") or ("redis-0" if is_cache else "app_db")),
        "user": safe_user,
        "client_ip": event.src_ip,
        "host": event.hostname or event.dst_component,
        "application_name": str(safe_details.get("application_name") or event.vendor or engine),
        "action": event.action,
        "status": "OK" if event.outcome == "success" else event.outcome.upper(),
        "duration_ms": int(safe_details.get("duration_ms") or 0),
    }
    if is_cache:
        record["command"] = str(safe_details.get("command") or safe_details.get("redis_command") or event.action.upper())
        if safe_details.get("key") is not None:
            record["key"] = str(safe_details["key"])
    else:
        record["statement"] = str(safe_details.get("sql_statement") or event.action.upper())
        if safe_details.get("table") is not None:
            record["object_name"] = str(safe_details["table"])
        if safe_details.get("rows_returned") is not None:
            record["rows_affected"] = int(safe_details["rows_returned"])
    if safe_corr:
        record["correlation_id"] = safe_corr
    return _attach_ground_truth(record, event, strip_labels)


def to_cicd_audit_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Convert a SecurityEvent to a GitHub Actions / GitLab Enterprise CI/CD audit JSON record."""
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)
    repo = str(safe_details.get("repository") or "org/core-service")
    org = repo.split("/", 1)[0] if "/" in repo else "org"
    record: dict[str, Any] = {
        "schema": "cicd_audit",
        "@timestamp": int(dt.timestamp() * 1000),
        "timestamp": dt.isoformat().replace("+00:00", "Z"),
        "document_id": event.event_id,
        "action": f"workflows.{event.action}" if "." not in event.action else event.action,
        "actor": safe_user,
        "actor_ip": event.src_ip,
        "org": org,
        "repo": repo,
        "branch": str(safe_details.get("branch") or "main"),
        "commit_sha": str(safe_details.get("commit_sha") or ""),
        "workflow": str(safe_details.get("workflow") or safe_details.get("pipeline_name") or "ci-cd.yml"),
        "runner": str(safe_details.get("runner") or "ubuntu-latest"),
        "outcome": event.outcome,
        "target_component": event.dst_component,
    }
    if safe_corr:
        record["correlation_id"] = safe_corr
    return _attach_ground_truth(record, event, strip_labels)


def to_email_security_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Convert a SecurityEvent to a Proofpoint / M365 Defender Email Security gateway record."""
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)
    disposition = (
        "blocked"
        if event.outcome == "blocked"
        else ("quarantined" if event.outcome in ("failure", "alert") else "delivered")
    )
    record: dict[str, Any] = {
        "schema": "email_security",
        "GUID": event.event_id,
        "messageTime": dt.isoformat().replace("+00:00", "Z"),
        "sender": str(safe_details.get("sender") or "unknown@external.example"),
        "recipient": [str(safe_details.get("recipient") or f"{safe_user}@corp.example")],
        "subject": str(safe_details.get("subject") or "Notification"),
        "senderIP": event.src_ip,
        "disposition": disposition,
        "authResults": {
            "spf": str(safe_details.get("spf") or "none"),
            "dkim": str(safe_details.get("dkim") or "none"),
            "dmarc": str(safe_details.get("dmarc") or "none"),
        },
        "attachment": safe_details.get("attachment"),
        "threatsInfoMap": list(safe_details.get("threats") or []),
    }
    if safe_corr:
        record["correlationId"] = safe_corr
    return _attach_ground_truth(record, event, strip_labels)


def to_native_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Route a SecurityEvent to its vendor-native format (CloudTrail/Okta/CrowdStrike/DB/CICD/Email), else OCSF."""
    if event.log_source in (
        LogSourceType.CLOUD_AUDIT,
        LogSourceType.IAM_AUDIT,
        LogSourceType.STORAGE_ACCESS,
        LogSourceType.K8S_AUDIT,
    ):
        if event.vendor == "microsoft_ad":
            return to_ocsf_record(event, strip_labels=strip_labels)
        return to_cloudtrail_record(event, strip_labels=strip_labels)
    if event.log_source == LogSourceType.IDP_AUTH or (
        event.log_source == LogSourceType.VPN_AUTH and "okta" in (event.vendor or "").lower()
    ):
        return to_okta_record(event, strip_labels=strip_labels)
    if event.log_source in (
        LogSourceType.EDR_PROCESS,
        LogSourceType.EDR_FILE,
        LogSourceType.EDR_NETWORK,
        LogSourceType.EDR_DNS,
        LogSourceType.DNS_QUERY,
    ):
        return to_crowdstrike_record(event, strip_labels=strip_labels)
    if event.log_source == LogSourceType.DB_AUDIT:
        return to_db_audit_record(event, strip_labels=strip_labels)
    if event.log_source == LogSourceType.CICD_AUDIT:
        return to_cicd_audit_record(event, strip_labels=strip_labels)
    if event.log_source == LogSourceType.EMAIL_SECURITY:
        return to_email_security_record(event, strip_labels=strip_labels)
    return to_ocsf_record(event, strip_labels=strip_labels)
