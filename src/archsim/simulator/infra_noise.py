"""Per-instance host, OS, network, and platform background telemetry (Wazuh/SIEM-scale noise)."""

from __future__ import annotations

import hashlib
import random
from collections.abc import Iterator
from datetime import datetime
from typing import TYPE_CHECKING, Any, Literal

from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    LogSourceType,
    ScaleConfig,
    SecurityEvent,
    Severity,
    VolumeProfile,
)
from archsim.simulator.context import InstanceEndpoint, TopologyContext
from archsim.simulator.gray_area import sample_diurnal_timestamp

if TYPE_CHECKING:
    from archsim.llm_content import DomainContext, TelemetryPlan

# Realistic baseline background events per hour per provisioned instance (Wazuh / SIEM scale)
_BASE_EPH_BY_ASSET: dict[AssetType, int] = {
    AssetType.FIREWALL: 180,
    AssetType.WAF: 160,
    AssetType.CDN: 140,
    AssetType.LOAD_BALANCER: 150,
    AssetType.API_GATEWAY: 140,
    AssetType.WEB_APP: 120,
    AssetType.MICROSERVICE: 110,
    AssetType.KUBERNETES: 160,
    AssetType.VM_SERVER: 110,
    AssetType.WORKSTATION: 90,
    AssetType.EDR: 130,
    AssetType.DATABASE: 100,
    AssetType.DATA_WAREHOUSE: 70,
    AssetType.CACHE: 120,
    AssetType.DNS: 150,
    AssetType.ACTIVE_DIRECTORY: 110,
    AssetType.IDP_SSO: 70,
    AssetType.VPN: 60,
    AssetType.OBJECT_STORAGE: 80,
    AssetType.IAM: 65,
    AssetType.SECRETS_MANAGER: 65,
    AssetType.SIEM: 90,
    AssetType.DLP: 75,
    AssetType.EMAIL_GATEWAY: 65,
    AssetType.BASTION: 50,
    AssetType.SERVERLESS: 85,
    AssetType.CICD: 55,
    AssetType.GIT_REPO: 45,
    AssetType.CONTAINER_REGISTRY: 50,
}

_PROFILE_MULT: dict[VolumeProfile, float] = {
    VolumeProfile.COMPACT: 0.0,
    VolumeProfile.REALISTIC: 1.0,
    VolumeProfile.HIGH_NOISE: 3.5,
}

_MAX_EVENTS_PER_COMP: dict[VolumeProfile, int] = {
    VolumeProfile.COMPACT: 0,
    VolumeProfile.REALISTIC: 600,
    VolumeProfile.HIGH_NOISE: 2400,
}

_SCANNER_PORTS: tuple[int, ...] = (22, 23, 80, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 8443)
_SCANNER_URIS: tuple[str, ...] = (
    "/robots.txt",
    "/favicon.ico",
    "/healthz",
    "/.env",
    "/wp-login.php",
    "/.git/config",
    "/sitemap.xml",
)
_LINUX_DAEMONS: tuple[tuple[str, str, str], ...] = (
    ("systemd", "wazuh-agentd", "/var/ossec/bin/wazuh-agentd -f"),
    ("systemd", "osqueryd", "/usr/bin/osqueryd --flagfile=/etc/osquery/osquery.flags"),
    ("crond", "logrotate", "/usr/sbin/logrotate /etc/logrotate.conf"),
    ("systemd", "node_exporter", "/usr/local/bin/node_exporter --web.listen-address=:9100"),
    ("crond", "chronyd", "/usr/sbin/chronyd -u chrony"),
)
_FIM_PATHS: tuple[str, ...] = (
    "/etc/passwd",
    "/etc/ssh/sshd_config",
    "/var/log/syslog",
    "/var/log/audit/audit.log",
    "/etc/crontab",
    "/var/ossec/etc/ossec.conf",
)
_K8S_SYSTEM_OPS: tuple[tuple[str, str, str], ...] = (
    ("watch:pods", "kubelet", "kube-system"),
    ("get:endpoints", "kube-proxy", "kube-system"),
    ("update:leases", "kube-controller-manager", "kube-system"),
    ("list:configmaps", "coredns", "kube-system"),
    ("get:secrets", "external-secrets", "production"),
)


def _bg_event_id(comp_id: str, seq: int, seed: int) -> str:
    return hashlib.sha256(f"bg:{seed}:{comp_id}:{seq}".encode()).hexdigest()[:20]


def _pick_bg_event(
    rng: random.Random,
    comp: InfraComponent,
    ep: InstanceEndpoint,
    src: LogSourceType,
    ts: datetime,
    seq: int,
    seed: int,
    domain: DomainContext,
    fleet_size: int,
) -> SecurityEvent:
    env = comp.tags.get("env", "production")
    base_details: dict[str, Any] = {
        "environment": env,
        "dst_fqdn": ep.fqdn,
        "dst_instance": ep.instance_id,
        "fleet_size": fleet_size,
        "telemetry_kind": "host_infra_background",
    }
    actor_cat = ActorCategory.SERVICE_ACCOUNT
    actor_id = f"sys_{comp.id}"
    username = f"svc-{comp.id}"
    src_ip = ep.ip_address
    hostname: str | None = ep.instance_id
    outcome: Literal["success", "failure", "blocked", "alert"] = "success"
    severity = Severity.INFO

    if src == LogSourceType.FIREWALL:
        if rng.random() < 0.65:
            ext_ip = f"{rng.choice((45, 91, 103, 185, 194, 212))}.{rng.randint(10, 240)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
            dst_port = rng.choice(_SCANNER_PORTS)
            actor_cat = ActorCategory.EXTERNAL_ANONYMOUS
            actor_id = "inet_scanner_noise"
            username = "anonymous"
            src_ip = ext_ip
            hostname = None
            event_type = "firewall_scan_drop"
            action = "deny"
            outcome = "blocked"
            details = {
                **base_details,
                "dst_port": dst_port,
                "protocol": "TCP",
                "rule_name": "DENY-INBOUND-UNSOLICITED-SCAN",
                "bytes_in": 60,
                "bytes_out": 0,
            }
        else:
            event_type = "firewall_session"
            action = "allow"
            details = {
                **base_details,
                "dst_port": rng.choice((53, 123, 443)),
                "protocol": rng.choice(("TCP", "UDP")),
                "rule_name": "ALLOW-INFRA-KEEPALIVE",
                "bytes_in": rng.randint(120, 2400),
                "bytes_out": rng.randint(120, 4800),
            }
    elif src in (LogSourceType.WAF, LogSourceType.HTTP_ACCESS):
        is_probe = rng.random() < 0.35
        if is_probe:
            ext_ip = f"{rng.choice((34, 52, 104, 185, 198))}.{rng.randint(10, 240)}.{rng.randint(1, 250)}.{rng.randint(2, 250)}"
            uri = rng.choice(_SCANNER_URIS)
            is_bad = uri in ("/.env", "/wp-login.php", "/.git/config")
            actor_cat = ActorCategory.EXTERNAL_ANONYMOUS
            actor_id = "inet_crawler_noise"
            username = "anonymous"
            src_ip = ext_ip
            hostname = None
            event_type = "waf_bot_inspection" if src == LogSourceType.WAF else "http_crawler_probe"
            action = "block" if (src == LogSourceType.WAF and is_bad) else "get"
            outcome = "blocked" if (src == LogSourceType.WAF and is_bad) else ("failure" if is_bad else "success")
            details = {
                **base_details,
                "http_method": "GET",
                "uri_path": uri,
                "status_code": 403 if outcome == "blocked" else (404 if is_bad else 200),
                "user_agent": rng.choice(("Mozilla/5.0 (compatible; Googlebot/2.1)", "curl/8.5.0", "python-requests/2.31")),
            }
        else:
            event_type = "lb_health_probe"
            action = "get"
            details = {
                **base_details,
                "http_method": "GET",
                "uri_path": rng.choice(("/healthz", "/readyz", "/metrics")),
                "status_code": 200,
                "user_agent": "ELB-HealthChecker/2.0",
                "response_time_ms": rng.randint(1, 12),
            }
    elif src == LogSourceType.EDR_PROCESS:
        parent, proc, cmd = rng.choice(_LINUX_DAEMONS)
        actor_cat = ActorCategory.SECURITY_AGENT
        actor_id = f"agent_{ep.instance_id}"
        username = "root"
        event_type = "host_daemon_process"
        action = "process_start"
        details = {
            **base_details,
            "os_type": "linux",
            "parent_process": parent,
            "process_name": proc,
            "command_line": cmd,
            "pid": rng.randint(1200, 32000),
            "ppid": rng.randint(1, 900),
        }
    elif src == LogSourceType.EDR_FILE:
        actor_cat = ActorCategory.SECURITY_AGENT
        actor_id = f"agent_{ep.instance_id}"
        username = "wazuh"
        if comp.type == AssetType.DLP:
            event_type = "dlp_policy_sync"
            action = "file_read"
            details = {
                **base_details,
                "policy_name": f"{domain.industry.upper()}-Periodic-Sync",
                "file_path": "/var/lib/dlp/rules/signatures.json",
                "file_size_bytes": rng.randint(8192, 65536),
            }
        else:
            event_type = "fim_syscheck_scan"
            action = "file_read"
            details = {
                **base_details,
                "os_type": "linux",
                "process_name": "wazuh-syscheckd",
                "file_path": rng.choice(_FIM_PATHS),
                "file_size_bytes": rng.randint(1024, 131072),
            }
    elif src in (LogSourceType.EDR_DNS, LogSourceType.DNS_QUERY):
        qname = rng.choice(
            (
                f"metrics.{domain.corporate_domain}",
                f"ntp.{domain.corporate_domain}",
                f"siem.{domain.corporate_domain}",
                f"api.{domain.corporate_domain}",
                "ocsp.digicert.com",
            )
        )
        event_type = "dns_background_query"
        action = "resolve"
        details = {
            **base_details,
            "query_name": qname,
            "query_type": rng.choice(("A", "AAAA", "SRV")),
            "rcode": "NOERROR",
        }
    elif src == LogSourceType.EDR_NETWORK:
        actor_cat = ActorCategory.SECURITY_AGENT
        event_type = "agent_heartbeat_connect"
        action = "tcp_connect"
        details = {
            **base_details,
            "process_name": "wazuh-agentd",
            "dst_domain": f"siem.{domain.corporate_domain}",
            "dst_port": 1514,
            "bytes_out": rng.randint(256, 2048),
            "bytes_in": rng.randint(128, 1024),
        }
    elif src == LogSourceType.K8S_AUDIT:
        verb_res, sa_name, ns = rng.choice(_K8S_SYSTEM_OPS)
        username = f"system:serviceaccount:{ns}:{sa_name}"
        event_type = "k8s_control_plane_poll"
        action = verb_res
        details = {
            **base_details,
            "verb": verb_res.split(":", 1)[0],
            "resource": verb_res.split(":", 1)[1],
            "namespace": ns,
            "response_code": 200,
        }
    elif src == LogSourceType.DB_AUDIT:
        if comp.type == AssetType.CACHE:
            event_type = "cache_keepalive"
            action = "ping"
            details = {**base_details, "cache_engine": "redis", "command": rng.choice(("PING", "INFO")), "duration_ms": 1}
        else:
            stmt = rng.choice(("SELECT 1;", "SELECT pg_is_in_recovery();", "CHECKPOINT;"))
            event_type = "db_pool_healthcheck"
            action = "select"
            details = {**base_details, "sql_statement": stmt, "rows_returned": 1, "duration_ms": rng.randint(1, 5)}
    elif src == LogSourceType.SSH_AUTH:
        event_type = "ssh_monitoring_check"
        action = "publickey_auth"
        username = "ansible-monitor"
        details = {**base_details, "auth_method": "publickey", "port": 22}
    elif src in (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH):
        event_type = "ad_machine_tgt_renew" if comp.type == AssetType.ACTIVE_DIRECTORY else "idp_token_refresh"
        action = "user_login"
        username = f"{ep.instance_id.upper()}$" if comp.type == AssetType.ACTIVE_DIRECTORY else f"svc-{comp.id}"
        details = {
            **base_details,
            "auth_protocol": "Kerberos" if comp.type == AssetType.ACTIVE_DIRECTORY else "OIDC",
            "domain": domain.corporate_domain.upper(),
            "app_name": "Directory Sync" if comp.type == AssetType.ACTIVE_DIRECTORY else "Internal SSO",
        }
    elif src == LogSourceType.STORAGE_ACCESS:
        event_type = "s3_lifecycle_sync"
        action = "ListBucket"
        details = {**base_details, "bucket": f"{comp.id.replace('_', '-')}-logs", "objects_listed": rng.randint(5, 80)}
    elif src in (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT):
        if comp.type == AssetType.SIEM:
            op = "siem:index/heartbeat"
        elif comp.type == AssetType.SECRETS_MANAGER:
            op = "vault:sys/health"
        elif comp.type == AssetType.ACTIVE_DIRECTORY:
            op = "KerberosTGTRequest"
        else:
            op = "sts:GetCallerIdentity"
        event_type = "infra_audit_heartbeat"
        action = op
        details = {**base_details, "api_operation": op, "region": "ap-northeast-2"}
    elif src == LogSourceType.CICD_AUDIT:
        event_type = "ci_runner_poll"
        action = "runner_heartbeat"
        details = {**base_details, "repository": domain.git_repos[0] if domain.git_repos else "corp/core-platform", "branch": "main"}
    else:
        event_type = "mail_dmarc_digest"
        action = "deliver"
        details = {
            **base_details,
            "sender": f"noreply@{domain.corporate_domain}",
            "recipient": f"secops@{domain.corporate_domain}",
            "subject": "Automated DMARC / System Status Digest",
            "spf": "pass",
        }

    return SecurityEvent(
        event_id=_bg_event_id(comp.id, seq, seed),
        timestamp=ts,
        log_source=src,
        vendor=comp.vendor,
        event_type=event_type,
        action=action,
        outcome=outcome,
        severity=severity,
        actor_id=actor_id,
        actor_category=actor_cat,
        username=username,
        src_ip=src_ip,
        dst_ip=ep.ip_address,
        dst_component=comp.id,
        hostname=hostname,
        details=details,
        labels={"is_malicious": False, "is_infra_noise": True},
    )


def iter_infra_background_events(
    rng: random.Random,
    spec: ArchitectureSpec,
    cfg: ScaleConfig,
    ctx: TopologyContext,
    start_dt: datetime,
    window_sec: int,
    telemetry_plan: TelemetryPlan | None = None,
) -> Iterator[SecurityEvent]:
    """Yield realistic per-instance host/OS/network/platform background telemetry in O(1) memory."""
    mult = _PROFILE_MULT.get(cfg.volume_profile, 0.0)
    if mult <= 0.0 or not spec.components:
        return

    from archsim.llm_content import DomainContext

    domain = telemetry_plan.domain if telemetry_plan is not None else DomainContext()
    hours = max(0.25, cfg.duration_minutes / 60.0)
    per_comp_cap = _MAX_EVENTS_PER_COMP.get(cfg.volume_profile, 600)

    for comp in spec.components:
        if not comp.log_sources:
            continue
        pool = ctx.instance_pools.get(comp.id)
        if not pool:
            continue
        fleet_size = len(pool)
        # Sublinear instance scaling keeps multi-host enterprise runs realistic without exploding CPU
        effective_instances = min(fleet_size, 1 + int(fleet_size ** 0.5))
        base_eph = _BASE_EPH_BY_ASSET.get(comp.type, 80)
        count = min(per_comp_cap, max(5, int(round(base_eph * effective_instances * hours * mult * 0.35))))
        for seq in range(count):
            ts = sample_diurnal_timestamp(rng, start_dt, max(1, window_sec - 1), batch_spike_prob=0.18)
            ep = pool[seq % fleet_size] if seq < fleet_size else rng.choice(pool)
            src = rng.choice(comp.log_sources)
            yield _pick_bg_event(rng, comp, ep, src, ts, seq, cfg.seed, domain, fleet_size)
