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
    event_time_iso = _to_utc(event.timestamp).strftime("%Y-%m-%dT%H:%M:%SZ")
    mfa_auth = "true" if event.details.get("mfa_used") or event.details.get("mfa_authenticated") else "false"
    session_ctx: dict[str, Any] = {
        "attributes": {
            "mfaAuthenticated": mfa_auth,
            "creationDate": event_time_iso,
        }
    }
    if is_service:
        session_ctx["sessionIssuer"] = {
            "type": "Role",
            "userName": safe_username,
            "arn": f"arn:aws:iam::123456789012:role/{safe_username}",
            "accountId": "123456789012",
        }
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
        "sessionContext": session_ctx,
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

    op_low = op_name.lower()
    response_elements: dict[str, Any] | None = None
    if event.outcome not in ("failure", "blocked"):
        if op_low.startswith("assumerole"):
            response_elements = {
                "credentials": {
                    "accessKeyId": f"ASIA{safe_actor_id[:12].upper().ljust(12, '0')}",
                    "expiration": event_time_iso,
                }
            }
        elif op_low == "createaccesskey":
            response_elements = {
                "accessKey": {
                    "userName": str(req_params.get("target_user") or safe_username),
                    "status": "Active",
                    "accessKeyId": f"AKIA{safe_actor_id[:12].upper().ljust(12, '0')}",
                }
            }

    if not req_params:
        req_params = {"targetComponent": event.dst_component}
    additional_data: dict[str, Any] = {}
    if event.details.get("bytes_transferred") is not None:
        additional_data["bytesTransferredOut"] = int(event.details["bytes_transferred"])
    if event.details.get("objects_downloaded") is not None:
        additional_data["objectsCount"] = int(event.details["objects_downloaded"])

    record: dict[str, Any] = {
        "eventVersion": "1.09",
        "userIdentity": user_identity,
        "eventTime": event_time_iso,
        "eventSource": event_source,
        "eventName": op_name,
        "awsRegion": str(event.details.get("region") or "ap-northeast-2"),
        "sourceIPAddress": event.src_ip,
        "userAgent": str(event.details.get("user_agent") or "aws-sdk-python/1.34"),
        "requestParameters": req_params,
        "responseElements": response_elements,
        "readOnly": op_low.startswith(("get", "list", "describe", "select", "watch", "head", "lookup")),
        "eventID": event.event_id,
        "eventType": "AwsApiCall",
        "recipientAccountId": "123456789012",
    }
    if additional_data:
        record["additionalEventData"] = additional_data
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


def to_k8s_audit_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Convert a SecurityEvent to standard Kubernetes ``audit.k8s.io/v1`` Event JSON.

    Derives all fields strictly from ``event.action``, ``event.outcome``, and sanitized
    ``event.details`` without emitting internal ``severity`` or ground-truth ``labels``
    when ``strip_labels=True``.
    """
    dt = _to_utc(event.timestamp)
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)

    action_raw = str(event.action or "").strip()
    act_low = action_raw.lower()
    ev_low = str(event.event_type or "").lower()

    raw_verb = str(safe_details.get("verb") or "").strip().lower()
    if raw_verb:
        verb = raw_verb
    elif ":" in act_low:
        verb = act_low.split(":", 1)[0].strip() or "get"
    elif act_low in ("get", "list", "watch", "create", "update", "patch", "delete"):
        verb = act_low
    else:
        verb = "create" if any(k in ev_low for k in ("exec", "create", "deploy", "apply")) else "get"

    resource = str(safe_details.get("resource") or "").strip().lower()
    subresource = str(safe_details.get("subresource") or "").strip().lower()
    if "/" in resource:
        res_part, sub_part = resource.split("/", 1)
        resource = res_part.strip() or "pods"
        if not subresource and sub_part.strip():
            subresource = sub_part.strip()
    if not resource:
        if "secret" in act_low or "secret" in ev_low:
            resource = "secrets"
        elif "configmap" in act_low or "configmap" in ev_low:
            resource = "configmaps"
        elif "pod" in act_low or "pod" in ev_low or "exec" in act_low or "exec" in ev_low:
            resource = "pods"
        elif "deployment" in act_low or "deployment" in ev_low:
            resource = "deployments"
        else:
            resource = "pods"
    if not subresource and (
        "pods/exec" in act_low
        or "pod_exec" in act_low
        or "pod_exec" in ev_low
        or (resource == "pods" and "exec" in ev_low)
    ):
        subresource = "exec"

    namespace = str(safe_details.get("namespace") or "default").strip() or "default"
    obj_name = str(
        safe_details.get("pod_name")
        or safe_details.get("pod")
        or safe_details.get("object_name")
        or safe_details.get("name")
        or ""
    ).strip()

    ns_part = f"/namespaces/{namespace}" if namespace != "*" else ""
    req_uri = str(safe_details.get("request_uri") or safe_details.get("uri_path") or "").strip()
    if not req_uri:
        req_uri = f"/api/v1{ns_part}/{resource}"
        if obj_name:
            req_uri += f"/{obj_name}"
        if subresource and not req_uri.endswith(f"/{subresource}"):
            req_uri += f"/{subresource}"

    raw_code = safe_details.get("response_code")
    if isinstance(raw_code, int) and not isinstance(raw_code, bool):
        status_code = raw_code
    elif event.outcome in ("blocked", "failure"):
        status_code = 403
    else:
        status_code = 200

    obj_ref: dict[str, Any] = {
        "resource": resource,
        "namespace": namespace,
        "apiVersion": "v1",
    }
    if obj_name:
        obj_ref["name"] = obj_name
    if subresource:
        obj_ref["subresource"] = subresource

    annotations: dict[str, str] = {}
    for k in ("command", "command_line", "host_path", "hostPath", "volume_mount", "image", "container_name", "reason"):
        v = safe_details.get(k)
        if v is not None and str(v).strip():
            annotations[f"archsim.io/{k}"] = str(v)
    if safe_details.get("privileged") is not None:
        annotations["archsim.io/privileged"] = str(safe_details["privileged"]).lower()

    ts_iso = dt.isoformat().replace("+00:00", "Z")
    record: dict[str, Any] = {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "RequestResponse",
        "auditID": safe_corr or event.event_id,
        "stage": "ResponseComplete",
        "requestURI": req_uri,
        "verb": verb,
        "user": {
            "username": safe_user,
            "groups": ["system:authenticated"],
        },
        "sourceIPs": [event.src_ip],
        "userAgent": str(safe_details.get("user_agent") or "kubectl/v1.29.0"),
        "objectRef": obj_ref,
        "responseStatus": {
            "metadata": {},
            "code": status_code,
        },
        "requestReceivedTimestamp": ts_iso,
        "stageTimestamp": ts_iso,
    }
    if annotations:
        record["annotations"] = annotations
    return _attach_ground_truth(record, event, strip_labels)


def to_native_record(event: SecurityEvent, strip_labels: bool = False) -> dict[str, Any]:
    """Route a SecurityEvent to its vendor-native format (CloudTrail/K8sAudit/Okta/CrowdStrike/DB/CICD/Email), else OCSF."""
    if event.log_source == LogSourceType.K8S_AUDIT:
        return to_k8s_audit_record(event, strip_labels=strip_labels)
    if event.log_source in (
        LogSourceType.CLOUD_AUDIT,
        LogSourceType.IAM_AUDIT,
        LogSourceType.STORAGE_ACCESS,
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
