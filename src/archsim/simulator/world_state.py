"""Session fingerprinting (session_id / TLS JA3) and causal World State ripple engine.

1. Assigns consistent ``session_id`` and realistic ``tls_ja3`` fingerprints per actor/client
   profile across auth, proxy, HTTP, and network telemetry (preserved when ``strip_labels=True``).
2. Tracks confirmed impactful security incidents (ransomware encryption, account brute-force /
   takeover, CI/CD or container compromise) and emits realistic downstream operational fallout
   (HTTP 503 outages, legitimate user account-lockout failures, K8s CrashLoopBackOff restarts).
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    LogSourceType,
    MockActor,
    ScaleConfig,
    SecurityEvent,
    Severity,
)
from archsim.simulator.context import TopologyContext

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan

# Realistic JA3 MD5 fingerprints by client family
_BROWSER_JA3_POOL: tuple[str, ...] = (
    "cd08e31494f9531f560d64c695473da9",  # Chrome / Chromium
    "b32309a26951912be7dba376398abc3b",  # Firefox
    "773906b0efdefa24a7f2b8eb6985bf37",  # Safari / WebKit
    "d8f5d6b5e4c2a1b0987654321fedcba0",  # Edge
)
_AUTOMATION_JA3_POOL: tuple[str, ...] = (
    "3b5074b1b5d032e5620f69f9f700ff0e",  # python-requests
    "456523fc94726331a4d5a2e1d40b2cd7",  # curl / libcurl
    "9a3e5b2c1d4f6a8b7c9e0d1f2a3b4c5d",  # Go-http-client (internal service)
)
_OFFENSIVE_JA3_POOL: tuple[str, ...] = (
    "72a589da586844d7f0818ce684948eea",  # Cobalt Strike / C2 Beacon
    "e7d705a3286e19ea42f587b344ee6865",  # Offensive Go / Scanner
    "a0e9f5d64349fb13191bc781f81f42e1",  # Metasploit / sqlmap / exploit client
)

_TLS_LOG_SOURCES: frozenset[LogSourceType] = frozenset(
    {
        LogSourceType.WAF,
        LogSourceType.HTTP_ACCESS,
        LogSourceType.IDP_AUTH,
        LogSourceType.VPN_AUTH,
        LogSourceType.FIREWALL,
        LogSourceType.EDR_NETWORK,
    }
)

_SESSION_LOG_SOURCES: frozenset[LogSourceType] = frozenset(
    {
        LogSourceType.IDP_AUTH,
        LogSourceType.VPN_AUTH,
        LogSourceType.SSH_AUTH,
        LogSourceType.WAF,
        LogSourceType.HTTP_ACCESS,
        LogSourceType.DB_AUDIT,
        LogSourceType.STORAGE_ACCESS,
    }
)


def compute_actor_ja3(actor: MockActor, user_agent: str | None = None) -> str:
    """Return a deterministic, client-appropriate TLS JA3 MD5 hash for an actor."""
    ua_low = (user_agent or "").lower()
    if any(tok in ua_low for tok in ("sqlmap", "nikto", "masscan", "nuclei", "metasploit", "cobalt")):
        pool = _OFFENSIVE_JA3_POOL
    elif actor.category == ActorCategory.EXTERNAL_ATTACKER or actor.is_threat and actor.category in (
        ActorCategory.EXTERNAL_ATTACKER,
        ActorCategory.COMPROMISED_SERVICE,
    ):
        pool = _OFFENSIVE_JA3_POOL
    elif any(tok in ua_low for tok in ("python-requests", "curl", "go-http-client", "service-mesh", "qualys", "nessus")):
        pool = _AUTOMATION_JA3_POOL
    elif actor.category in (
        ActorCategory.SERVICE_ACCOUNT,
        ActorCategory.CICD_AUTOMATION,
        ActorCategory.SECURITY_AGENT,
    ):
        pool = _AUTOMATION_JA3_POOL
    else:
        pool = _BROWSER_JA3_POOL

    idx = int(hashlib.sha256(f"ja3:{actor.actor_id}".encode()).hexdigest()[:6], 16) % len(pool)
    return pool[idx]


def compute_session_id(actor_id: str, correlation_id: str | None = None) -> str:
    """Return a deterministic opaque session ID consistent across an actor's session/flow."""
    key = correlation_id if (correlation_id and correlation_id.startswith("sess-")) else actor_id
    digest = hashlib.sha256(f"session:{key}".encode()).hexdigest()[:12]
    return f"sess-{digest}"


def attach_session_fingerprints(events: list[SecurityEvent], actor: MockActor) -> None:
    """Attach consistent ``session_id`` and ``tls_ja3`` to an actor's events in-place."""
    for ev in events:
        if ev.log_source in _SESSION_LOG_SOURCES and "session_id" not in ev.details:
            ev.details["session_id"] = compute_session_id(actor.actor_id, ev.correlation_id)
        if ev.log_source in _TLS_LOG_SOURCES and "tls_ja3" not in ev.details:
            ua = str(ev.details.get("user_agent") or "")
            # For impossible travel / hijacked sessions, use offensive JA3 to contrast with victim browser JA3
            if ev.event_type in ("impossible_travel_login", "session_hijack"):
                idx = int(hashlib.sha256(f"hijack:{ev.event_id}".encode()).hexdigest()[:4], 16) % len(_OFFENSIVE_JA3_POOL)
                ev.details["tls_ja3"] = _OFFENSIVE_JA3_POOL[idx]
            else:
                ev.details["tls_ja3"] = compute_actor_ja3(actor, ua)


@dataclass(frozen=True)
class WorldIncident:
    """Recorded impactful incident that causes downstream operational fallout."""

    kind: str  # "ransomware_outage" | "account_lockout" | "workload_instability"
    timestamp: datetime
    component_id: str
    username: str
    hostname: str | None
    correlation_id: str | None


class WorldStateTracker:
    """Observes simulated events and records confirmed impactful incidents for causal ripple generation."""

    def __init__(self) -> None:
        self.incidents: list[WorldIncident] = []
        self._seen_keys: set[tuple[str, str]] = set()

    def observe(self, ev: SecurityEvent) -> None:
        """Record impactful incidents without retaining full event payloads (O(incidents) memory)."""
        if not ev.labels.get("is_malicious"):
            return
        sc_id = str(ev.labels.get("scenario_id") or "")
        ev_type = ev.event_type.lower()

        # 1. Ransomware encryption (only if not blocked)
        if ev.outcome != "blocked" and (
            sc_id == "ransomware_encryption_chain"
            or "encrypt" in ev_type
            or "ransom" in ev_type
        ):
            key = ("ransomware_outage", ev.dst_component)
            if key not in self._seen_keys:
                self._seen_keys.add(key)
                self.incidents.append(
                    WorldIncident(
                        kind="ransomware_outage",
                        timestamp=ev.timestamp,
                        component_id=ev.dst_component,
                        username=ev.username,
                        hostname=ev.hostname,
                        correlation_id=ev.correlation_id,
                    )
                )
            return

        # 2. Brute-force / credential stuffing / impossible travel -> account lockout ripple
        if (
            any(tok in ev_type for tok in ("brute_force", "credential_stuffing", "password_spray", "impossible_travel"))
            and ev.username
            and ev.username != "anonymous"
        ):
            key = ("account_lockout", ev.username)
            if key not in self._seen_keys:
                self._seen_keys.add(key)
                self.incidents.append(
                    WorldIncident(
                        kind="account_lockout",
                        timestamp=ev.timestamp,
                        component_id=ev.dst_component,
                        username=ev.username,
                        hostname=ev.hostname,
                        correlation_id=ev.correlation_id,
                    )
                )
            return

        # 3. CI/CD supply-chain or container escape -> K8s / service workload instability
        if ev.outcome != "blocked" and (
            sc_id in ("cicd_supply_chain_compromise", "container_escape_host_takeover")
            or any(tok in ev_type for tok in ("container_escape", "malicious_deployment", "supply_chain"))
        ):
            key = ("workload_instability", ev.dst_component)
            if key not in self._seen_keys:
                self._seen_keys.add(key)
                self.incidents.append(
                    WorldIncident(
                        kind="workload_instability",
                        timestamp=ev.timestamp,
                        component_id=ev.dst_component,
                        username=ev.username,
                        hostname=ev.hostname,
                        correlation_id=ev.correlation_id,
                    )
                )


def _ripple_event_id(kind: str, idx: int, seed: int) -> str:
    return hashlib.sha256(f"world:{seed}:{kind}:{idx}".encode()).hexdigest()[:20]


def _find_benign_actor(
    actors: list[MockActor],
    src: LogSourceType,
    rng: random.Random,
    *,
    preferred_username: str | None = None,
    preferred_categories: tuple[ActorCategory, ...] = (),
) -> MockActor | None:
    eligible = [a for a in actors if not a.is_threat and (not a.log_sources or src in a.log_sources)]
    if not eligible:
        return None
    if preferred_username:
        exact = [a for a in eligible if a.username == preferred_username]
        if exact:
            return exact[0]
    for cat in preferred_categories:
        matched = [a for a in eligible if a.category == cat]
        if matched:
            return rng.choice(matched)
    return rng.choice(eligible)


def _pick_component(
    spec: ArchitectureSpec,
    asset_types: tuple[AssetType, ...],
    sources: tuple[LogSourceType, ...],
) -> tuple[InfraComponent, LogSourceType] | None:
    for atype in asset_types:
        for comp in spec.components:
            if comp.type == atype:
                for src in sources:
                    if src in comp.log_sources:
                        return comp, src
    return None


def iter_world_state_ripple_events(
    tracker: WorldStateTracker,
    rng: random.Random,
    spec: ArchitectureSpec,
    actors: list[MockActor],
    cfg: ScaleConfig,
    ctx: TopologyContext,
    end_dt: datetime,
    telemetry_plan: TelemetryPlan | None = None,
) -> Iterator[SecurityEvent]:
    """Emit realistic downstream operational fallout events caused by observed incidents."""
    if not tracker.incidents or not spec.components or not actors:
        return

    comp_profiles = telemetry_plan.components if telemetry_plan is not None else {}
    ripple_seq = 0
    for inc in tracker.incidents[:6]:
        if inc.kind == "ransomware_outage":
            # Downstream HTTP 503 Service Unavailable cascade on Web / LB / API GW
            web_target = _pick_component(
                spec,
                (AssetType.WEB_APP, AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WAF),
                (LogSourceType.HTTP_ACCESS, LogSourceType.WAF),
            )
            if web_target is not None:
                comp, src = web_target
                actor = _find_benign_actor(
                    actors,
                    src,
                    rng,
                    preferred_categories=(ActorCategory.EXTERNAL_CUSTOMER, ActorCategory.INTERNAL_EMPLOYEE),
                )
                if actor is not None:
                    ep = ctx.pick_instance(comp, rng=rng)
                    for i in range(2):
                        ts = min(end_dt, inc.timestamp + timedelta(seconds=rng.randint(8 + i * 15, 45 + i * 25)))
                        details: dict[str, Any] = {
                            **ctx.component_context_details(comp, ep.ip_address),
                            "http_method": "GET",
                            "uri_path": "/api/v1/health" if i == 0 else "/",
                            "status_code": 503,
                            "bytes_out": 256,
                            "privilege_level": "anonymous" if actor.category == ActorCategory.EXTERNAL_ANONYMOUS else "user",
                            "session_id": compute_session_id(actor.actor_id),
                            "tls_ja3": compute_actor_ja3(actor),
                            "outage_cause": "backend_storage_io_error",
                            "affected_component": inc.component_id,
                        }
                        ripple_seq += 1
                        yield SecurityEvent(
                            event_id=_ripple_event_id("ransom_503", ripple_seq, cfg.seed),
                            timestamp=ts,
                            log_source=src,
                            vendor=comp.vendor,
                            event_type="service_outage_503",
                            action="GET",
                            outcome="failure",
                            severity=Severity.HIGH,
                            actor_id=actor.actor_id,
                            actor_category=actor.category,
                            username=actor.username,
                            src_ip=actor.source_ip,
                            dst_ip=ep.ip_address,
                            dst_component=comp.id,
                            hostname=ep.fqdn or ep.instance_id,
                            details=details,
                            labels={
                                "is_malicious": False,
                                "is_world_state_ripple": True,
                                "causal_trigger": "ransomware_outage",
                            },
                        )

        elif inc.kind == "account_lockout":
            # Original legitimate user fails login due to lockout triggered by prior brute-force/takeover
            auth_target = _pick_component(
                spec,
                (AssetType.IDP_SSO, AssetType.VPN, AssetType.ACTIVE_DIRECTORY),
                (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH),
            )
            if auth_target is not None:
                comp, src = auth_target
                actor = _find_benign_actor(
                    actors,
                    src,
                    rng,
                    preferred_username=inc.username,
                    preferred_categories=(ActorCategory.INTERNAL_EMPLOYEE, ActorCategory.PRIVILEGED_ADMIN),
                )
                if actor is not None:
                    ep = ctx.pick_instance(comp, rng=rng)
                    ts = min(end_dt, inc.timestamp + timedelta(seconds=rng.randint(15, 90)))
                    details = {
                        **ctx.component_context_details(comp, ep.ip_address),
                        "failure_reason": "account_locked_out",
                        "lockout_policy": "max_failed_attempts_exceeded",
                        "session_id": compute_session_id(actor.actor_id),
                        "tls_ja3": compute_actor_ja3(actor),
                    }
                    ripple_seq += 1
                    yield SecurityEvent(
                        event_id=_ripple_event_id("acct_lock", ripple_seq, cfg.seed),
                        timestamp=ts,
                        log_source=src,
                        vendor=comp.vendor,
                        event_type="legit_user_login_locked",
                        action="sso_login" if src == LogSourceType.IDP_AUTH else "vpn_connect",
                        outcome="failure",
                        severity=Severity.MEDIUM,
                        actor_id=actor.actor_id,
                        actor_category=actor.category,
                        username=actor.username,
                        src_ip=actor.source_ip,
                        dst_ip=ep.ip_address,
                        dst_component=comp.id,
                        hostname=ep.fqdn or ep.instance_id,
                        details=details,
                        labels={
                            "is_malicious": False,
                            "is_world_state_ripple": True,
                            "causal_trigger": "account_lockout",
                        },
                    )

        elif inc.kind == "workload_instability":
            # K8s pod CrashLoopBackOff / restart cascade after CI/CD or container compromise
            k8s_target = _pick_component(
                spec,
                (AssetType.KUBERNETES, AssetType.MICROSERVICE, AssetType.WEB_APP),
                (LogSourceType.K8S_AUDIT, LogSourceType.HTTP_ACCESS),
            )
            if k8s_target is not None:
                comp, src = k8s_target
                actor = _find_benign_actor(
                    actors,
                    src,
                    rng,
                    preferred_categories=(ActorCategory.SERVICE_ACCOUNT, ActorCategory.CICD_AUTOMATION),
                )
                if actor is not None:
                    ep = ctx.pick_instance(comp, rng=rng)
                    ts = min(end_dt, inc.timestamp + timedelta(seconds=rng.randint(10, 75)))
                    cprof = comp_profiles.get(comp.id)
                    ns = cprof.k8s_namespaces[0] if cprof and cprof.k8s_namespaces else "production"
                    details = {
                        **ctx.component_context_details(comp, ep.ip_address),
                        "namespace": ns,
                        "k8s_reason": "CrashLoopBackOff",
                        "restart_count": rng.randint(2, 5),
                        "affected_component": inc.component_id,
                    }
                    if src == LogSourceType.HTTP_ACCESS:
                        details["http_method"] = "GET"
                        details["uri_path"] = "/healthz"
                        details["status_code"] = 502
                        details["privilege_level"] = (
                            "anonymous" if actor.category == ActorCategory.EXTERNAL_ANONYMOUS else "service"
                        )
                        details["session_id"] = compute_session_id(actor.actor_id)
                        details["tls_ja3"] = compute_actor_ja3(actor)
                    ripple_seq += 1
                    yield SecurityEvent(
                        event_id=_ripple_event_id("pod_crash", ripple_seq, cfg.seed),
                        timestamp=ts,
                        log_source=src,
                        vendor=comp.vendor,
                        event_type="pod_crashloop_restart",
                        action="restart:pod" if src == LogSourceType.K8S_AUDIT else "GET",
                        outcome="failure",
                        severity=Severity.HIGH,
                        actor_id=actor.actor_id,
                        actor_category=actor.category,
                        username=actor.username,
                        src_ip=actor.source_ip,
                        dst_ip=ep.ip_address,
                        dst_component=comp.id,
                        hostname=ep.fqdn or ep.instance_id,
                        details=details,
                        labels={
                            "is_malicious": False,
                            "is_world_state_ripple": True,
                            "causal_trigger": "workload_instability",
                        },
                    )
