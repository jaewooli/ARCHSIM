"""Adaptive attacker evasion & cross-actor compromised pivot engine (V2 Roadmap #7).

1. ``apply_adaptive_evasion``: When a probabilistic semantic security control blocks a step
   (NOT deterministic hardening like IMDSv2/MFA/PodSecurity Restricted), an adaptive attacker
   rotates IP/technique/route and resumes remaining kill-chain steps with sequential numbering.
2. ``CrossActorPivotTracker`` + ``iter_cross_actor_pivot_events``: Tracks confirmed Stage-1
   breaches and emits correlated Stage-2 attack chains pivoted through a distinct secondary
   actor (e.g., compromised service account, privileged admin, or internal developer).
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
from archsim.simulator.world_state import attach_session_fingerprints

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan

_STAGE1_PIVOT_CATEGORIES: frozenset[ActorCategory] = frozenset(
    {
        ActorCategory.EXTERNAL_ATTACKER,
        ActorCategory.COMPROMISED_ENDPOINT,
        ActorCategory.INSIDER_THREAT,
    }
)

_CONSOLE_ASSET_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.EDR,
        AssetType.SIEM,
        AssetType.DLP,
    }
)

_PIVOT_CRED_TACTICS: frozenset[str] = frozenset(
    {
        "Credential Access",
        "Initial Access",
        "Privilege Escalation",
    }
)

_CRED_ASSET_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.IDP_SSO,
        AssetType.ACTIVE_DIRECTORY,
        AssetType.IAM,
        AssetType.SECRETS_MANAGER,
        AssetType.BASTION,
    }
)

_PASSTHROUGH_TYPES: frozenset[str] = frozenset(
    {
        "http_proxy_forward",
        "waf_inspect_allow",
        "firewall_forward",
    }
)

_STAGE2_PREFERRED_CATEGORIES: tuple[ActorCategory, ...] = (
    ActorCategory.COMPROMISED_SERVICE,
    ActorCategory.SERVICE_ACCOUNT,
    ActorCategory.PRIVILEGED_ADMIN,
    ActorCategory.INTERNAL_DEVELOPER,
    ActorCategory.INTERNAL_EMPLOYEE,
)

_STAGE2_LOG_SOURCES: tuple[LogSourceType, ...] = (
    LogSourceType.IAM_AUDIT,
    LogSourceType.CLOUD_AUDIT,
    LogSourceType.DB_AUDIT,
    LogSourceType.STORAGE_ACCESS,
    LogSourceType.K8S_AUDIT,
    LogSourceType.SSH_AUTH,
    LogSourceType.HTTP_ACCESS,
)

_EVASION_BY_CONTROL: tuple[tuple[tuple[str, ...], str], ...] = (
    (("waf",), "ip_and_user_agent_rotation"),
    (("idp", "mfa", "conditional access"), "alternate_auth_endpoint_pivot"),
    (("edr",), "lolbin_technique_switch"),
    (("firewall", "network", "egress"), "alternate_egress_channel"),
)


def _select_evasion_technique(control: str) -> str:
    low = control.lower()
    for tokens, tech in _EVASION_BY_CONTROL:
        if any(tok in low for tok in tokens):
            return tech
    return "route_switch_evasion"


def _rotate_external_ip(original_ip: str, rng: random.Random) -> str:
    prefix = rng.choice(("45", "91", "103", "185", "194", "203"))
    for _ in range(8):
        cand = f"{prefix}.{rng.randint(10, 240)}.{rng.randint(1, 245)}.{rng.randint(2, 245)}"
        if cand != original_ip:
            return cand
    return f"198.51.100.{rng.randint(2, 250)}"


def _reindex_kill_chain(events: list[SecurityEvent], outcome_tag: str | None = None) -> None:
    step = 0
    for ev in events:
        if ev.labels.get("is_malicious"):
            step += 1
            ev.labels["kill_chain_step"] = step
            if outcome_tag is not None:
                ev.labels["campaign_outcome"] = outcome_tag


def apply_adaptive_evasion(
    truncated_events: list[SecurityEvent],
    full_chain: list[SecurityEvent],
    spec: ArchitectureSpec,
    actor: MockActor,
    ctx: TopologyContext,
    rng: random.Random,
    *,
    blocked_idx: int,
    control: str,
    evasion_prob: float = 0.45,
) -> list[SecurityEvent]:
    """Optionally adapt around a probabilistic control block and resume remaining attack steps."""
    remaining_raw = [
        ev for ev in full_chain[blocked_idx + 1 :] if ev.labels.get("is_malicious")
    ]
    if not remaining_raw or rng.random() >= evasion_prob:
        return truncated_events

    blocked_ev = truncated_events[-1]
    technique = _select_evasion_technique(control)
    evasion_ts = blocked_ev.timestamp + timedelta(seconds=rng.randint(15, 45))

    is_external = actor.category == ActorCategory.EXTERNAL_ATTACKER
    new_src_ip = _rotate_external_ip(blocked_ev.src_ip, rng) if is_external else blocked_ev.src_ip

    # Retry on the exact same reachable asset using a rotated external IP / alternate technique
    # so S-INV-2 / S-INV-3 / actor.log_sources invariants always hold across all scenarios.
    target_comp = ctx.by_id.get(blocked_ev.dst_component)
    ev_src = blocked_ev.log_source
    if target_comp is not None:
        ep = ctx.pick_instance(target_comp, rng=rng)
        dst_comp_id = target_comp.id
        dst_ip: str | None = ep.ip_address
        vendor = target_comp.vendor
        hostname: str | None = ep.fqdn or ep.instance_id
        details: dict[str, Any] = dict(ctx.component_context_details(target_comp, dst_ip))
    else:
        dst_comp_id = blocked_ev.dst_component
        dst_ip = blocked_ev.dst_ip
        vendor = blocked_ev.vendor
        hostname = blocked_ev.hostname
        details = {}

    details.update(
        {
            "adaptive_evasion": True,
            "evaded_control": control,
            "evasion_technique": technique,
            "original_src_ip": blocked_ev.src_ip,
        }
    )
    for preserve_key in ("os_type", "namespace", "process_name"):
        if preserve_key in blocked_ev.details and preserve_key not in details:
            details[preserve_key] = blocked_ev.details[preserve_key]
    if ev_src in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        details.setdefault("http_method", "POST")
        details.setdefault("uri_path", "/api/v2/auth")
        details.setdefault("status_code", 200)
        details["privilege_level"] = "anonymous" if actor.category == ActorCategory.EXTERNAL_ANONYMOUS else "user"
    elif ev_src == LogSourceType.DB_AUDIT and target_comp is not None and target_comp.type == AssetType.CACHE:
        details["cache_engine"] = "redis"
        details["redis_command"] = "GET session:admin"

    from archsim.verifier import CREDENTIAL_TECHNIQUE_PREFIXES

    blocked_tactic = str(blocked_ev.labels.get("mitre_tactic") or "")
    blocked_tech = str(blocked_ev.labels.get("mitre_technique") or "")
    is_prereq_retry = (
        blocked_tactic in _PIVOT_CRED_TACTICS
        or blocked_tech.startswith(CREDENTIAL_TECHNIQUE_PREFIXES)
    )
    ev_labels = dict(blocked_ev.labels)
    ev_labels.update(
        {
            "is_malicious": True,
            "mitre_tactic": blocked_tactic if is_prereq_retry else "Defense Evasion",
            "mitre_technique": blocked_tech if is_prereq_retry else "T1036",
            "campaign_outcome": "evaded_and_breached",
            "adaptive_evasion": True,
        }
    )

    evasion_ev = SecurityEvent(
        event_id=hashlib.sha256(
            f"evade:{blocked_ev.event_id}:{technique}:{rng.randint(1, 999999)}".encode()
        ).hexdigest()[:20],
        timestamp=evasion_ts,
        log_source=ev_src,
        vendor=vendor,
        event_type="adaptive_evasion_retry",
        action="evade_and_pivot",
        outcome="success",
        severity=Severity.HIGH,
        actor_id=blocked_ev.actor_id,
        actor_category=blocked_ev.actor_category,
        username=blocked_ev.username,
        src_ip=new_src_ip,
        dst_ip=dst_ip,
        dst_component=dst_comp_id,
        hostname=hostname,
        correlation_id=blocked_ev.correlation_id,
        details=details,
        labels=ev_labels,
    )

    result = list(truncated_events)
    result.append(evasion_ev)

    cur_ts = evasion_ts
    for rem_raw in remaining_raw[:2]:
        resumed = rem_raw.model_copy(deep=True)
        cur_ts = cur_ts + timedelta(seconds=rng.randint(10, 30))
        resumed.timestamp = cur_ts
        if is_external:
            resumed.src_ip = new_src_ip
        resumed.details["post_evasion_step"] = True
        resumed.details["evaded_control"] = control
        result.append(resumed)

    _reindex_kill_chain(result, outcome_tag="evaded_and_breached")
    return result


@dataclass
class PivotSeed:
    """Confirmed Stage-1 compromise capable of spawning a Stage-2 cross-actor pivot."""

    parent_actor_id: str
    parent_username: str
    parent_correlation_id: str
    scenario_id: str
    impact_timestamp: datetime
    compromised_component: str
    parent_max_step: int = 1


class CrossActorPivotTracker:
    """Collects confirmed Stage-1 breaches in O(pivots) memory to seed Stage-2 cross-actor pivots."""

    def __init__(self, max_seeds: int = 4) -> None:
        self.seeds: list[PivotSeed] = []
        self._by_corr: dict[str, PivotSeed] = {}
        self._max_seeds = max_seeds

    def observe(self, ev: SecurityEvent, *, comp_type: AssetType | None = None) -> None:
        if not ev.labels.get("is_malicious") or ev.labels.get("is_cross_actor_pivot"):
            return
        corr = ev.correlation_id or ""
        if not corr:
            return
        step_val = int(ev.labels.get("kill_chain_step") or 0)
        existing = self._by_corr.get(corr)
        if existing is not None:
            if step_val > existing.parent_max_step:
                existing.parent_max_step = step_val
            if ev.timestamp > existing.impact_timestamp:
                existing.impact_timestamp = ev.timestamp
            if ev.outcome != "blocked" and not ev.labels.get("is_blind_probe"):
                existing.compromised_component = ev.dst_component
            return

        if len(self.seeds) >= self._max_seeds:
            return
        if ev.labels.get("is_blind_probe") or ev.event_type in _PASSTHROUGH_TYPES:
            return
        if ev.outcome not in ("success", "alert"):
            return
        if ev.labels.get("campaign_outcome") not in ("breached", "evaded_and_breached"):
            return
        if ev.actor_category not in _STAGE1_PIVOT_CATEGORIES:
            return
        from archsim.verifier import CREDENTIAL_TECHNIQUE_PREFIXES

        tactic = str(ev.labels.get("mitre_tactic") or "")
        tech = str(ev.labels.get("mitre_technique") or "")
        # Exact parity with verifier.py S-INV-3 cred_set semantics
        has_acquired_cred = (
            tech.startswith(CREDENTIAL_TECHNIQUE_PREFIXES)
            or (comp_type is not None and comp_type in _CRED_ASSET_TYPES)
            or tactic in _PIVOT_CRED_TACTICS
        )
        if not has_acquired_cred:
            return
        seed = PivotSeed(
            parent_actor_id=ev.actor_id,
            parent_username=ev.username,
            parent_correlation_id=corr,
            scenario_id=str(ev.labels.get("scenario_id") or "cross_actor_pivot"),
            impact_timestamp=ev.timestamp,
            compromised_component=ev.dst_component,
            parent_max_step=max(1, step_val),
        )
        self._by_corr[corr] = seed
        self.seeds.append(seed)


def _find_pivot_target_and_actor(
    seed: PivotSeed,
    spec: ArchitectureSpec,
    actors: list[MockActor],
    rng: random.Random,
) -> tuple[MockActor, InfraComponent, LogSourceType] | None:
    candidates = [a for a in actors if a.actor_id != seed.parent_actor_id]
    if not candidates:
        return None

    ordered_actors: list[MockActor] = []
    seen_ids: set[str] = set()
    for cat in _STAGE2_PREFERRED_CATEGORIES:
        for a in candidates:
            if a.category == cat and a.actor_id not in seen_ids:
                ordered_actors.append(a)
                seen_ids.add(a.actor_id)
    for a in candidates:
        if a.actor_id not in seen_ids:
            ordered_actors.append(a)

    for src in _STAGE2_LOG_SOURCES:
        comps = [c for c in spec.components if src in c.log_sources]
        if not comps:
            continue
        matching_actors = [a for a in ordered_actors if not a.log_sources or src in a.log_sources]
        if not matching_actors:
            continue
        # Prefer Tier-0 crown jewels as Stage-2 pivot target
        crown = [c for c in comps if c.criticality == "tier0_crown_jewel"]
        target_comp = rng.choice(crown) if crown else rng.choice(comps)
        return matching_actors[0], target_comp, src
    return None


def iter_cross_actor_pivot_events(
    tracker: CrossActorPivotTracker,
    rng: random.Random,
    spec: ArchitectureSpec,
    actors: list[MockActor],
    cfg: ScaleConfig,
    ctx: TopologyContext,
    end_dt: datetime,
    telemetry_plan: TelemetryPlan | None = None,
) -> Iterator[SecurityEvent]:
    """Emit correlated 2-step Stage-2 attack chains pivoted via distinct secondary actors."""
    if not tracker.seeds or not spec.components or not actors:
        return

    comp_profiles = telemetry_plan.components if telemetry_plan is not None else {}
    for idx, seed in enumerate(tracker.seeds[:3], start=1):
        match = _find_pivot_target_and_actor(seed, spec, actors, rng)
        if match is None:
            continue
        pivot_actor, target_comp, src = match
        ep = ctx.pick_instance(target_comp, rng=rng)
        cprof = comp_profiles.get(target_comp.id)
        pivot_corr = seed.parent_correlation_id
        step1_num = seed.parent_max_step + 1
        step2_num = seed.parent_max_step + 2

        ts1 = min(end_dt, seed.impact_timestamp + timedelta(seconds=rng.randint(45, 110)))
        ts2 = min(end_dt, ts1 + timedelta(seconds=rng.randint(15, 45)))
        if ts2 < ts1:
            ts2 = ts1

        base_details: dict[str, Any] = {
            **ctx.component_context_details(target_comp, ep.ip_address),
            "pivot_stage": 2,
            "pivot_from_actor_id": seed.parent_actor_id,
            "pivot_from_correlation_id": seed.parent_correlation_id,
            "pivot_source_component": seed.compromised_component,
        }
        if src == LogSourceType.DB_AUDIT:
            if target_comp.type == AssetType.CACHE:
                base_details["cache_engine"] = "redis"
                base_details["redis_command"] = "KEYS *"
            else:
                db_name = cprof.db_name if cprof and cprof.db_name else "app_prod"
                base_details["database"] = db_name
                base_details["sql_statement"] = f"SELECT * FROM {db_name}.accounts LIMIT 10000"
        elif src == LogSourceType.STORAGE_ACCESS:
            base_details["bucket"] = cprof.storage_bucket if cprof and cprof.storage_bucket else "prod-data"
            base_details["object_key"] = "exports/pivoted_archive.tar.gz"
        elif src == LogSourceType.K8S_AUDIT:
            base_details["namespace"] = cprof.k8s_namespaces[0] if cprof and cprof.k8s_namespaces else "production"
        elif src in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
            base_details["http_method"] = "POST"
            base_details["uri_path"] = "/internal/api/export"
            base_details["status_code"] = 200
            base_details["privilege_level"] = pivot_actor.behavior.privilege_level

        step2_tech = (
            "T1530"
            if src == LogSourceType.STORAGE_ACCESS
            else ("T1552" if src in (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT) else "T1005")
        )
        is_cj = target_comp.criticality == "tier0_crown_jewel"
        step1_details = dict(base_details)
        step2_details = dict(base_details)
        if is_cj:
            step2_details["crown_jewel_impact"] = True

        ev1 = SecurityEvent(
            event_id=hashlib.sha256(f"pivot:{cfg.seed}:{idx}:1:{seed.parent_correlation_id}".encode()).hexdigest()[:20],
            timestamp=ts1,
            log_source=src,
            vendor=target_comp.vendor,
            event_type="cross_actor_credential_pivot",
            action="assume_delegated_role",
            outcome="success",
            severity=Severity.HIGH,
            actor_id=pivot_actor.actor_id,
            actor_category=pivot_actor.category,
            username=pivot_actor.username,
            src_ip=pivot_actor.source_ip,
            dst_ip=ep.ip_address,
            dst_component=target_comp.id,
            hostname=ep.fqdn or ep.instance_id,
            correlation_id=pivot_corr,
            details=step1_details,
            labels={
                "is_malicious": True,
                "is_cross_actor_pivot": True,
                "pivot_parent_correlation_id": seed.parent_correlation_id,
                "scenario_id": seed.scenario_id,
                "mitre_tactic": "Lateral Movement",
                "mitre_technique": "T1078",
                "kill_chain_step": step1_num,
                "campaign_outcome": "breached",
            },
        )
        ev2 = SecurityEvent(
            event_id=hashlib.sha256(f"pivot:{cfg.seed}:{idx}:2:{seed.parent_correlation_id}".encode()).hexdigest()[:20],
            timestamp=ts2,
            log_source=src,
            vendor=target_comp.vendor,
            event_type="cross_actor_pivoted_access",
            action="pivoted_data_access",
            outcome="success",
            severity=Severity.CRITICAL if is_cj else Severity.HIGH,
            actor_id=pivot_actor.actor_id,
            actor_category=pivot_actor.category,
            username=pivot_actor.username,
            src_ip=pivot_actor.source_ip,
            dst_ip=ep.ip_address,
            dst_component=target_comp.id,
            hostname=ep.fqdn or ep.instance_id,
            correlation_id=pivot_corr,
            details=step2_details,
            labels={
                "is_malicious": True,
                "is_cross_actor_pivot": True,
                "pivot_parent_correlation_id": seed.parent_correlation_id,
                "scenario_id": seed.scenario_id,
                "mitre_tactic": "Collection",
                "mitre_technique": step2_tech,
                "kill_chain_step": step2_num,
                "campaign_outcome": "breached",
            },
        )
        pair = [ev1, ev2]
        attach_session_fingerprints(pair, pivot_actor)
        yield from pair
