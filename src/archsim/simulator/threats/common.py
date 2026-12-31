from __future__ import annotations

import hashlib
import random
from datetime import datetime
from typing import TYPE_CHECKING, Any

from archsim.models import (
    ActorCategory,
    AssetType,
    LogSourceType,
    MockActor,
    SecurityEvent,
    Severity,
)
from archsim.simulator.baseline import _endpoint_meta
from archsim.simulator.context import TopologyContext

if TYPE_CHECKING:
    from archsim.llm.content import TelemetryPlan
    from archsim.models import InfraComponent

_PHISH_SUBJECTS_BY_INDUSTRY: dict[str, str] = {
    "healthcare": "URGENT: Clinical Portal Credential Verification Required",
    "fintech": "URGENT: Wire Transfer Confirmation Required",
    "ecommerce": "URGENT: Supplier Settlement Confirmation Required",
}

_BLIND_HTTP_PROBES: tuple[tuple[str, str, int], ...] = (
    ("GET", "/wp-login.php", 404),
    ("GET", "/phpmyadmin/index.php", 404),
    ("GET", "/.git/config", 403),
    ("GET", "/cgi-bin/.%2e/bin/sh", 403),
    ("GET", "/jenkins/login", 404),
)

_ANOMALY_GEO_INFO: dict[str, tuple[str, int]] = {
    "RU": ("91.214.124.77", 6600),
    "DE": ("185.220.101.45", 8560),
    "BR": ("177.54.144.82", 18300),
    "US": ("104.244.72.115", 11050),
    "SG": ("103.21.244.33", 4670),
}

_CORPORATE_VICTIMS: tuple[str, ...] = (
    "j.kim", "s.park", "m.lee", "h.choi", "d.jung", "y.kang", "a.chen", "l.smith",
)


def _rfc1035_chunk_query(rng: random.Random, idx: int, base_domain: str) -> str:
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    lbl1 = "".join(rng.choice(alphabet) for _ in range(24))
    lbl2 = f"c{idx:02d}" + "".join(rng.choice(alphabet) for _ in range(12))
    fqdn = f"{lbl1}.{lbl2}.{base_domain}".lower()
    return fqdn[:253].strip(".")


def _build_probe_by_kind(
    kind: str,
    topo: TopologyContext,
    actor: MockActor,
    ts: datetime,
    corr_id: str,
    step_fn: Any,
    rng: random.Random,
    corp_domain: str,
    plan: TelemetryPlan,
) -> SecurityEvent | None:
    from archsim.llm.content import ComponentTelemetrySpec

    if kind == "http" and topo.has_any_log_source(LogSourceType.HTTP_ACCESS):
        method, path, status = rng.choice(_BLIND_HTTP_PROBES)
        return _make_event(
            topo, actor, LogSourceType.HTTP_ACCESS, ts,
            corr_id, step_fn(), "Reconnaissance", "T1595",
            "blind_endpoint_probe", method.lower(), "failure", Severity.LOW,
            "10.10.1.10", "nginx", "web_app",
            {
                "http_method": method,
                "uri_path": path,
                "status_code": status,
                "user_agent": actor.user_agent,
                "probe_result": "NOT_FOUND_OR_DENIED",
            },
            preferred_asset_types=(
                AssetType.WEB_APP,
                AssetType.LOAD_BALANCER,
                AssetType.API_GATEWAY,
                AssetType.MICROSERVICE,
                AssetType.CDN,
                AssetType.WAF,
            ),
        )
    if kind == "waf" and topo.has_any_asset_type((AssetType.WAF, AssetType.CDN)):
        method, path, _ = rng.choice(_BLIND_HTTP_PROBES)
        return _make_event(
            topo, actor, LogSourceType.WAF, ts,
            corr_id, step_fn(), "Reconnaissance", "T1595",
            "blind_waf_probe", "block", "blocked", Severity.LOW,
            "10.10.1.5", "aws_waf", "edge_waf",
            {
                "http_method": method,
                "uri_path": path,
                "status_code": 403,
                "waf_rule_matched": "GenericMismatchScannerRule",
            },
            preferred_asset_types=(AssetType.WAF, AssetType.CDN),
        )
    if kind == "storage" and topo.has_any_log_source(LogSourceType.STORAGE_ACCESS):
        s3_comp, _, _, _ = topo.resolve_threat_target(
            LogSourceType.STORAGE_ACCESS,
            "aws_s3",
            "object_storage",
            "10.30.2.10",
            preferred_asset_types=(AssetType.OBJECT_STORAGE,),
        )
        s3_plan = (plan.components.get(s3_comp.id) if s3_comp else None) or ComponentTelemetrySpec()
        return _make_event(
            topo, actor, LogSourceType.STORAGE_ACCESS, ts,
            corr_id, step_fn(), "Discovery", "T1526",
            "blind_storage_access_denied", "GetObject", "failure", Severity.LOW,
            "10.30.2.10", "aws_s3", "object_storage",
            {
                "bucket": s3_plan.storage_bucket,
                "object_key": "admin/backup_master.tar.gz.enc",
                "error_code": "AccessDenied",
            },
            preferred_asset_types=(AssetType.OBJECT_STORAGE,),
        )
    if kind == "db" and topo.has_any_log_source(LogSourceType.DB_AUDIT):
        db_comp, _, _, _ = topo.resolve_threat_target(
            LogSourceType.DB_AUDIT,
            "postgresql",
            "primary_db",
            "10.30.1.50",
            preferred_asset_types=(AssetType.DATABASE, AssetType.DATA_WAREHOUSE, AssetType.CACHE),
        )
        if db_comp is not None and db_comp.type == AssetType.CACHE:
            return _make_event(
                topo, actor, LogSourceType.DB_AUDIT, ts,
                corr_id, step_fn(), "Credential Access", "T1110",
                "blind_cache_auth_failed", "auth", "failure", Severity.LOW,
                "10.40.1.20", "redis", db_comp.id,
                {"cache_engine": "redis", "command": "AUTH", "error_code": "WRONGPASS"},
                preferred_asset_types=(AssetType.CACHE,),
            )
        db_plan = (plan.components.get(db_comp.id) if db_comp else None) or ComponentTelemetrySpec()
        return _make_event(
            topo, actor, LogSourceType.DB_AUDIT, ts,
            corr_id, step_fn(), "Discovery", "T1087",
            "blind_db_table_probe", "select", "failure", Severity.LOW,
            "10.40.1.50", "postgresql", "primary_db",
            {
                "database": db_plan.db_name,
                "table": "sys_admin_secrets",
                "sql_statement": "SELECT * FROM sys_admin_secrets LIMIT 1;",
                "rows_returned": 0,
                "error_code": "42P01",
            },
            preferred_asset_types=(AssetType.DATABASE, AssetType.DATA_WAREHOUSE),
        )
    if kind == "k8s" and topo.has_any_log_source(LogSourceType.K8S_AUDIT):
        return _make_event(
            topo, actor, LogSourceType.K8S_AUDIT, ts,
            corr_id, step_fn(), "Discovery", "T1526",
            "blind_k8s_forbidden", "list:secrets", "failure", Severity.LOW,
            "10.30.0.10", "aws_eks", "k8s_cluster",
            {"verb": "list", "resource": "secrets", "namespace": "kube-system", "response_code": 403, "error_code": "Forbidden"},
            preferred_asset_types=(AssetType.KUBERNETES,),
        )
    if kind == "iam" and topo.has_any_log_source(LogSourceType.IAM_AUDIT):
        return _make_event(
            topo, actor, LogSourceType.IAM_AUDIT, ts,
            corr_id, step_fn(), "Discovery", "T1087.004",
            "blind_iam_access_denied", "iam:ListUsers", "failure", Severity.LOW,
            "10.60.0.10", "aws_iam", "cloud_iam",
            {"error_code": "AccessDenied", "region": "ap-northeast-2"},
            preferred_asset_types=(AssetType.IAM, AssetType.ACTIVE_DIRECTORY),
        )
    if kind == "dns" and (topo.has_any_log_source(LogSourceType.DNS_QUERY) or topo.has_any_log_source(LogSourceType.EDR_DNS)):
        dns_src = LogSourceType.DNS_QUERY if topo.has_any_log_source(LogSourceType.DNS_QUERY) else LogSourceType.EDR_DNS
        return _make_event(
            topo, actor, dns_src, ts,
            corr_id, step_fn(), "Reconnaissance", "T1590",
            "blind_dns_nxdomain", "resolve", "failure", Severity.LOW,
            "10.20.0.53", "route53", "corp_dns",
            {"query_name": f"legacy-jenkins.{corp_domain}", "query_type": "A", "rcode": "NXDOMAIN"},
            preferred_asset_types=(AssetType.DNS, AssetType.WORKSTATION, AssetType.EDR),
        )
    if kind == "generic" and topo.spec.components:
        comp = (
            next(
                (c for c in topo.spec.components if str(getattr(c.exposure, "value", c.exposure)) == "public"),
                topo.spec.components[0],
            )
            if actor.category == ActorCategory.EXTERNAL_ATTACKER
            else topo.spec.components[0]
        )
        src = comp.log_sources[0] if comp.log_sources else LogSourceType.HTTP_ACCESS
        if src == LogSourceType.FIREWALL:
            ev_type, action, outcome = "blind_firewall_deny", "deny", "blocked"
            probe_details: dict[str, Any] = {
                "dst_port": 443,
                "protocol": "TCP",
                "action": "deny",
                "rule_name": "deny-untrusted-ingress",
            }
        elif src == LogSourceType.VPN_AUTH:
            ev_type, action, outcome = "blind_vpn_auth_failed", "vpn_connect", "failure"
            probe_details = {"tunnel_protocol": "IKEv2/IPSec", "error_code": "AUTH_FAILED"}
        elif src == LogSourceType.EMAIL_SECURITY:
            ev_type, action, outcome = "blind_smtp_rejected", "reject", "blocked"
            probe_details = {"smtp_code": 550, "reason": "relay_denied"}
        elif src == LogSourceType.SSH_AUTH:
            ev_type, action, outcome = "blind_ssh_auth_failed", "ssh_login", "failure"
            probe_details = {"auth_method": "publickey", "error_code": "PermissionDenied"}
        else:
            ev_type, action, outcome = "blind_generic_access_denied", "probe", "failure"
            probe_details = {"error_code": "AccessDenied", "status_code": 403}
        return _make_event(
            topo, actor, src, ts,
            corr_id, step_fn(), "Reconnaissance", "T1595",
            ev_type, action, outcome, Severity.LOW,
            comp.ip_address or "10.30.0.10", comp.vendor, comp.id,
            probe_details,
            preferred_asset_types=(comp.type,),
        )
    return None


def _emit_blind_probe(
    topo: TopologyContext,
    actor: MockActor,
    ts: datetime,
    corr_id: str,
    step_fn: Any,
    scenario: str,
    rng: random.Random,
    corp_domain: str,
    plan: TelemetryPlan,
) -> list[SecurityEvent]:
    order = (
        ("http", "waf", "dns", "generic")
        if actor.category == ActorCategory.EXTERNAL_ATTACKER
        else ("dns", "k8s", "storage", "db", "iam", "http", "waf", "generic")
    )
    for kind in order:
        ev = _build_probe_by_kind(kind, topo, actor, ts, corr_id, step_fn, rng, corp_domain, plan)
        if ev is not None:
            ev.labels["is_blind_probe"] = True
            ev.labels["attempted_scenario"] = scenario
            return [ev]
    return []


def _make_event(
    topo: TopologyContext,
    actor: MockActor,
    source: LogSourceType,
    ts: datetime,
    correlation_id: str,
    step: int,
    tactic: str,
    technique: str,
    event_type: str,
    action: str,
    outcome: Any,
    severity: Severity,
    fallback_dst_ip: str,
    fallback_vendor: str,
    fallback_comp: str,
    details: dict[str, Any],
    dst_ip_override: str | None = None,
    src_ip_override: str | None = None,
    username_override: str | None = None,
    preferred_asset_types: tuple[AssetType, ...] = (),
    target_component_override: str | None = None,
) -> SecurityEvent:
    override_comp = topo.by_id.get(target_component_override or "") if target_component_override else None
    comp: InfraComponent | None
    if override_comp is not None and source in override_comp.log_sources:
        ep_inst = topo.pick_instance(override_comp, affinity_key=actor.actor_id)
        comp = override_comp
        vendor = override_comp.vendor
        dst_comp = override_comp.id
        resolved_ip = ep_inst.ip_address
    else:
        comp, vendor, dst_comp, resolved_ip = topo.resolve_threat_target(
            source,
            fallback_vendor,
            fallback_comp,
            fallback_dst_ip,
            preferred_asset_types=preferred_asset_types,
            affinity_key=actor.actor_id,
        )
    dst_ip = dst_ip_override if dst_ip_override is not None else resolved_ip
    ep_meta = _endpoint_meta(actor) if source.value.startswith("edr_") else {}
    enriched_details = {**details, **ep_meta, **topo.component_context_details(comp, resolved_ip=dst_ip)}
    enriched_details.setdefault("session_id", f"sess-{correlation_id[-8:]}")
    eid = hashlib.sha256(f"{correlation_id}:{step}:{ts.isoformat()}".encode()).hexdigest()[:20]
    return SecurityEvent(
        event_id=eid,
        timestamp=ts,
        log_source=source,
        vendor=vendor,
        event_type=event_type,
        action=action,
        outcome=outcome,
        severity=severity,
        actor_id=actor.actor_id,
        actor_category=actor.category,
        username=username_override or actor.username,
        src_ip=src_ip_override or actor.source_ip,
        dst_ip=dst_ip,
        dst_component=dst_comp,
        hostname=actor.endpoint.hostname if actor.endpoint else None,
        edr_agent_id=actor.endpoint.edr_agent_id if (actor.endpoint and source.value.startswith("edr_")) else None,
        details=enriched_details,
        correlation_id=correlation_id,
        labels={
            "is_malicious": True,
            "scenario_id": actor.assigned_scenario or "custom_threat",
            "mitre_tactic": tactic,
            "mitre_technique": technique,
            "kill_chain_step": step,
        },
    )


def _expand_custom_value(val: Any, replacements: dict[str, str]) -> Any:
    if isinstance(val, str):
        out = val
        for placeholder, actual in replacements.items():
            out = out.replace(placeholder, actual)
        return out
    if isinstance(val, list):
        return [_expand_custom_value(item, replacements) for item in val]
    return val


