"""Time-series security telemetry simulation engine."""

from __future__ import annotations

import heapq
import random
import tempfile
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from archsim.llm import LLMClient
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    LogSourceType,
    MockActor,
    PredictionResult,
    ScaleConfig,
    SecurityEvent,
    Severity,
    SimulationResult,
    SimulationSummary,
    VolumeProfile,
)
from archsim.simulator.adaptive import (
    CrossActorPivotTracker,
    apply_adaptive_evasion,
    iter_cross_actor_pivot_events,
)
from archsim.simulator.baseline import generate_baseline_event, select_weighted_log_source
from archsim.simulator.context import TopologyContext
from archsim.simulator.cross_hop import (
    expand_downstream_hops,
    expand_threat_ingress_hops,
)
from archsim.simulator.gray_area import diurnal_hour_weight, iter_gray_area_events
from archsim.simulator.infra_noise import iter_infra_background_events
from archsim.simulator.sessions import generate_baseline_session
from archsim.simulator.threats import generate_threat_chain
from archsim.simulator.world_state import (
    WorldStateTracker,
    attach_session_fingerprints,
    iter_world_state_ripple_events,
)

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan
    from archsim.simulator.dsl import CustomAttackScenario

_ACTIVITY_MULT: dict[str, float] = {"low": 0.6, "medium": 1.0, "high": 1.6, "burst": 1.2}
_MAX_MERGE_WAY = 64

_ENDPOINT_BG_SOURCES: frozenset[LogSourceType] = frozenset(
    {
        LogSourceType.EDR_PROCESS,
        LogSourceType.EDR_DNS,
        LogSourceType.EDR_FILE,
        LogSourceType.EDR_NETWORK,
        LogSourceType.EMAIL_SECURITY,
        LogSourceType.IDP_AUTH,
        LogSourceType.VPN_AUTH,
    }
)


def _is_hour_in_range(hour: int, start_hour: int, end_hour: int) -> bool:
    """Check whether a UTC hour falls inside [start_hour, end_hour], supporting midnight wrap-around."""
    if start_hour <= end_hour:
        return start_hour <= hour <= end_hour
    return hour >= start_hour or hour <= end_hour


def _sample_timestamp(
    rng: random.Random,
    start_dt: datetime,
    window_sec: int,
    active_hours_utc: tuple[int, int],
    prefer_off_hours: bool = False,
    burst_anchor_offset: int | None = None,
) -> datetime:
    """Sample a timestamp weighted by active_hours_utc, off-hours anomaly, or burst clustering."""
    if window_sec <= 0:
        return start_dt

    if burst_anchor_offset is not None:
        jitter = min(300, max(30, window_sec // 10))
        clamped_anchor = min(window_sec, max(0, burst_anchor_offset))
        lo = max(0, clamped_anchor - jitter)
        hi = min(window_sec, clamped_anchor + jitter)
        return start_dt + timedelta(seconds=rng.randint(lo, hi))

    slots: list[tuple[int, int, int]] = []
    cursor = 0
    while cursor <= window_sec:
        cur_dt = (start_dt + timedelta(seconds=cursor)).astimezone(timezone.utc)
        secs_to_next_hour = 3600 - (cur_dt.minute * 60 + cur_dt.second)
        slot_end = min(window_sec, cursor + secs_to_next_hour - 1)
        slots.append((cursor, slot_end, cur_dt.hour))
        cursor = slot_end + 1

    weights = []
    for slot_start, slot_end, slot_hour in slots:
        base_diurnal = diurnal_hour_weight(slot_hour)
        if active_hours_utc == (0, 23) and not prefer_off_hours:
            hour_mult = base_diurnal
        else:
            in_pref = (
                (not _is_hour_in_range(slot_hour, active_hours_utc[0], active_hours_utc[1]))
                if prefer_off_hours
                else _is_hour_in_range(slot_hour, active_hours_utc[0], active_hours_utc[1])
            )
            hour_mult = (8.0 * (2.4 - base_diurnal if prefer_off_hours else base_diurnal)) if in_pref else base_diurnal
        weights.append((slot_end - slot_start + 1) * max(0.1, hour_mult))
    slot_start, slot_end, _ = rng.choices(slots, weights=weights, k=1)[0]
    return start_dt + timedelta(seconds=rng.randint(slot_start, slot_end))


class StreamingSummaryTracker:
    """Incremental O(1)-memory accumulator for SimulationSummary metrics."""

    def __init__(self) -> None:
        self.total_events: int = 0
        self.malicious_events: int = 0
        self.by_source: Counter[str] = Counter()
        self.by_category: Counter[str] = Counter()
        self.by_severity: Counter[str] = Counter()
        self.mitre_counts: Counter[str] = Counter()
        self.malicious_by_component: Counter[str] = Counter()
        self.min_ts: datetime | None = None
        self.max_ts: datetime | None = None

    def record(self, ev: SecurityEvent) -> None:
        self.total_events += 1
        self.by_source[ev.log_source.value] += 1
        self.by_category[ev.actor_category.value] += 1
        self.by_severity[ev.severity.value] += 1
        if ev.labels.get("is_malicious"):
            self.malicious_events += 1
            tech = ev.labels.get("mitre_technique")
            if tech:
                self.mitre_counts[str(tech)] += 1
            if ev.dst_component:
                self.malicious_by_component[ev.dst_component] += 1
        if self.min_ts is None or ev.timestamp < self.min_ts:
            self.min_ts = ev.timestamp
        if self.max_ts is None or ev.timestamp > self.max_ts:
            self.max_ts = ev.timestamp

    def build(
        self,
        architecture_name: str,
        prediction: PredictionResult,
        fallback_start_dt: datetime,
    ) -> SimulationSummary:
        return SimulationSummary(
            architecture_name=architecture_name,
            total_actors=prediction.total_actors,
            threat_actors=prediction.threat_actors,
            total_events=self.total_events,
            malicious_events=self.malicious_events,
            benign_events=self.total_events - self.malicious_events,
            events_by_log_source=dict(sorted(self.by_source.items())),
            events_by_actor_category=dict(sorted(self.by_category.items())),
            events_by_severity=dict(sorted(self.by_severity.items())),
            mitre_technique_counts=dict(sorted(self.mitre_counts.items())),
            malicious_hits_by_component=dict(sorted(self.malicious_by_component.items())),
            time_range_start=self.min_ts or fallback_start_dt,
            time_range_end=self.max_ts or fallback_start_dt,
        )


def _prepare_simulation_context(
    spec: ArchitectureSpec,
    scale: ScaleConfig | None,
    prediction: PredictionResult | None,
    telemetry_plan: TelemetryPlan | None,
    llm_client: LLMClient | None,
    use_llm: bool,
    allow_fallback: bool,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None,
) -> tuple[ScaleConfig, TelemetryPlan, PredictionResult, random.Random, TopologyContext, datetime, int, datetime]:
    from archsim.llm_content import generate_telemetry_plan
    from archsim.predictor import predict_actors

    cfg = scale or (prediction.scale_config if prediction else ScaleConfig())
    plan = telemetry_plan or generate_telemetry_plan(
        spec,
        llm_client=llm_client,
        use_llm=use_llm,
        allow_fallback=allow_fallback,
    )
    pred = prediction or predict_actors(
        spec,
        cfg,
        domain_context=plan.domain,
        custom_scenarios=custom_scenarios,
    )
    rng = random.Random(cfg.seed + 1000)
    human_ep = sum(
        c.count
        for c in pred.cohorts
        if c.category
        in (
            ActorCategory.INTERNAL_EMPLOYEE,
            ActorCategory.INTERNAL_DEVELOPER,
            ActorCategory.PRIVILEGED_ADMIN,
            ActorCategory.COMPROMISED_ENDPOINT,
            ActorCategory.INSIDER_THREAT,
        )
    )
    ctx = TopologyContext(
        spec,
        corporate_domain=plan.domain.corporate_domain,
        total_actors=pred.total_actors,
        human_endpoints=human_ep,
    )

    start_dt = cfg.start_time or datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=cfg.duration_minutes)
    if start_dt.tzinfo is None:
        start_dt = start_dt.replace(tzinfo=timezone.utc)
    window_sec = max(60, cfg.duration_minutes * 60)
    end_dt = start_dt + timedelta(seconds=window_sec)
    return cfg, plan, pred, rng, ctx, start_dt, window_sec, end_dt


def _match_semantic_defense(
    ev: SecurityEvent,
    spec: ArchitectureSpec,
) -> tuple[float, str, str, str] | None:
    """Return (intercept_weight, defense_control, defense_rule, defense_reason) if a real control covers this step."""
    comp = next((c for c in spec.components if c.id == ev.dst_component), None)
    ctype = comp.type if comp is not None else None
    tech = str(ev.labels.get("mitre_technique") or "")
    tactic = str(ev.labels.get("mitre_tactic") or "")
    src = ev.log_source

    if src == LogSourceType.WAF or ctype == AssetType.WAF:
        return (
            0.55,
            "WAF",
            str(ev.details.get("waf_rule_matched") or "OWASP-CRS-942100-ManagedRule"),
            f"WAF blocked web exploit/probe ({tech or ev.event_type}) at perimeter",
        )
    if src == LogSourceType.EMAIL_SECURITY or ctype == AssetType.EMAIL_GATEWAY:
        return (
            0.50,
            "Email Gateway",
            "SEG-Malicious-Attachment-Quarantine",
            f"Secure Email Gateway quarantined phishing lure ({ev.details.get('attachment') or tech})",
        )
    if src in (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH) or ctype in (AssetType.IDP_SSO, AssetType.VPN):
        if "impossible" in ev.event_type or tech == "T1078.004":
            return (
                0.52,
                "IdP Conditional Access",
                "CA-Impossible-Travel-Deny",
                "Conditional Access blocked impossible-travel sign-on and enforced step-up MFA",
            )
        return (
            0.48,
            "IdP MFA / Lockout",
            "IDP-BruteForce-MFA-Lockout",
            f"Identity provider rejected suspicious authentication ({tech or ev.event_type})",
        )
    if ctype == AssetType.DLP or "dlp" in ev.event_type:
        return (
            0.60,
            "DLP",
            str(ev.details.get("policy_name") or "DLP-Sensitive-Export-Block"),
            "DLP policy blocked sensitive data exfiltration transfer",
        )
    if src in (LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE) or ctype == AssetType.EDR:
        if tactic in ("Impact", "Privilege Escalation") or tech.startswith(("T1486", "T1490", "T1611")):
            return (
                0.55,
                "EDR Behavioral Prevention",
                "EDR-Ransomware-Privilege-Kill",
                f"EDR sensor terminated high-risk process/encryption ({ev.details.get('process_name') or tech})",
            )
        return (
            0.42,
            "EDR Sensor",
            "EDR-Suspicious-Execution-Block",
            f"EDR sensor blocked suspicious execution/file activity ({ev.details.get('process_name') or ev.event_type})",
        )
    if src in (LogSourceType.EDR_NETWORK, LogSourceType.EDR_DNS, LogSourceType.FIREWALL) or ctype == AssetType.FIREWALL:
        if tactic in ("Command and Control", "Exfiltration", "Lateral Movement"):
            return (
                0.45,
                "Network Egress Firewall",
                "FW-Deny-Untrusted-Egress",
                f"Network policy blocked untrusted egress/C2 ({ev.details.get('dst_domain') or ev.details.get('query_name') or tech})",
            )
    if src == LogSourceType.K8S_AUDIT or ctype == AssetType.KUBERNETES:
        if ev.details.get("privileged") or tech in ("T1610", "T1552.007", "T1609"):
            return (
                0.48,
                "K8s PodSecurity / RBAC",
                "K8S-Admission-Deny-Privileged",
                f"Kubernetes admission/RBAC denied {ev.action} in namespace {ev.details.get('namespace') or 'default'}",
            )
    if src in (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT) or ctype in (AssetType.IAM, AssetType.SECRETS_MANAGER):
        return (
            0.46,
            "IAM Least-Privilege / SCP",
            "IAM-Deny-Anomalous-Escalation",
            f"IAM policy denied unauthorized API call ({ev.details.get('api_operation') or ev.action})",
        )
    if src == LogSourceType.DB_AUDIT or ctype in (AssetType.DATABASE, AssetType.DATA_WAREHOUSE):
        if tactic == "Collection" or "bulk" in ev.event_type:
            return (
                0.35,
                "DB Access Guard",
                "DB-Query-RowLimit-Policy",
                f"Database guardrail denied anomalous bulk query on {ev.details.get('table') or 'sensitive table'}",
            )
    if src == LogSourceType.STORAGE_ACCESS or ctype == AssetType.OBJECT_STORAGE:
        return (
            0.38,
            "Storage Bucket Policy",
            "S3-Deny-Bulk-Exfil",
            f"Object storage policy blocked unauthorized access to {ev.details.get('bucket') or 'bucket'}",
        )
    return None


def _check_hardening_or_vuln(
    ev: SecurityEvent,
    spec: ArchitectureSpec,
) -> tuple[str, str | None, str | None, str | None]:
    """Evaluate explicit component misconfigurations/vulnerabilities vs hardening controls.

    Returns ``(mode, control_or_vuln, rule_name, reason)`` where mode is:
    - ``"hardened_block"``: explicit hardening flag deterministically blocks this attack step
    - ``"vuln_bypass"``: explicit component vulnerability allows this step to succeed
    - ``"normal"``: fall through to standard semantic defense evaluation
    """
    comp = next((c for c in spec.components if c.id == ev.dst_component), None)
    if comp is None:
        return ("normal", None, None, None)

    vulns = {v.lower() for v in comp.vulnerabilities}
    meta = comp.metadata or {}
    sc_id = str(ev.labels.get("scenario_id") or "")
    tech = str(ev.labels.get("mitre_technique") or "")
    ev_type = ev.event_type.lower()

    # 1. Cloud IMDSv1 vs IMDSv2 enforcement
    if sc_id == "cloud_imds_ssrf" or "imds" in ev_type or "ssrf" in ev_type:
        if "imds_v1" in vulns:
            return ("vuln_bypass", "imds_v1", None, None)
        if meta.get("imds_v2_required") is True or meta.get("imds_v2_enforced") is True:
            return (
                "hardened_block",
                "IMDSv2 Hop Limit / Token Enforcement",
                "AWS-IMDSv2-Token-Required",
                "Instance enforces IMDSv2 session tokens; IMDSv1 SSRF metadata fetch rejected",
            )

    # 2. IdP MFA enforcement vs mfa_disabled
    if ev.log_source in (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH) or comp.type in (AssetType.IDP_SSO, AssetType.VPN):
        if "mfa_disabled" in vulns or meta.get("mfa_enforced") is False:
            return ("vuln_bypass", "mfa_disabled", None, None)
        if meta.get("mfa_enforced") is True and ("impossible" in ev_type or "brute" in ev_type or "stuffing" in ev_type):
            return (
                "hardened_block",
                "IdP Enforced MFA Policy",
                "IDP-MFA-Mandatory-Deny",
                "Mandatory hardware/FIDO2 MFA policy blocked unauthorized sign-in attempt",
            )

    # 3. K8s PodSecurity restricted vs privileged_container
    if ev.log_source == LogSourceType.K8S_AUDIT or comp.type == AssetType.KUBERNETES:
        if "privileged_container" in vulns or "docker_sock_mount" in vulns:
            chosen = "privileged_container" if "privileged_container" in vulns else "docker_sock_mount"
            return ("vuln_bypass", chosen, None, None)
        if meta.get("pod_security_restricted") is True and (ev.details.get("privileged") or tech in ("T1610", "T1611")):
            return (
                "hardened_block",
                "K8s PodSecurity Restricted Admission",
                "K8S-PSS-Restricted-Deny",
                "PodSecurity restricted profile rejected privileged/hostPath container deployment",
            )

    # 4. Explicit CVE on target asset
    cve = next((v for v in comp.vulnerabilities if v.upper().startswith("CVE-")), None)
    if cve and ev.log_source in (LogSourceType.WAF, LogSourceType.HTTP_ACCESS, LogSourceType.EDR_PROCESS):
        return ("vuln_bypass", cve, None, None)

    return ("normal", None, None, None)


def _apply_crown_jewel_impact(chain_events: list[SecurityEvent], spec: ArchitectureSpec) -> None:
    """Elevate severity and annotate Crown Jewel breach impact on non-blocked Tier-0 compromises."""
    comp_map = {c.id: c for c in spec.components}
    for ev in chain_events:
        if not ev.labels.get("is_malicious") or ev.outcome == "blocked":
            continue
        comp = comp_map.get(ev.dst_component)
        if comp is not None and comp.criticality == "tier0_crown_jewel":
            ev.severity = Severity.CRITICAL
            ev.details["asset_criticality"] = "tier0_crown_jewel"
            ev.details["is_crown_jewel"] = True
            ev.details["crown_jewel_impact"] = True


def _apply_defense_outcome(
    chain_events: list[SecurityEvent],
    spec: ArchitectureSpec,
    rng: random.Random,
    scenario_run_idx: int,
    *,
    actor: MockActor | None = None,
    ctx: TopologyContext | None = None,
) -> list[SecurityEvent]:
    """Evaluate real topology security controls, explicit misconfigurations/hardening, and Crown Jewel impact."""
    if not chain_events:
        return chain_events
    mal_indices = [i for i, ev in enumerate(chain_events) if ev.labels.get("is_malicious")]

    # First pass: evaluate explicit hardening blocks & vulnerability bypasses even on Run #0
    bypassed_indices: set[int] = set()
    for step_rank, idx in enumerate(mal_indices):
        ev = chain_events[idx]
        mode, item, rule_name, reason = _check_hardening_or_vuln(ev, spec)
        if mode == "vuln_bypass" and item:
            ev.details["exploited_vulnerability"] = item
            bypassed_indices.add(idx)
        elif mode == "hardened_block" and item and rule_name and reason:
            outcome_tag = "blocked" if step_rank == 0 else "contained"
            truncated = chain_events[: idx + 1]
            stop_ev = truncated[-1]
            if stop_ev.log_source in (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH, LogSourceType.SSH_AUTH):
                stop_ev.outcome = "failure"
                stop_ev.details["failure_reason"] = rule_name
            else:
                stop_ev.outcome = "blocked"
                if stop_ev.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
                    stop_ev.details["status_code"] = 403
            stop_ev.details["defense_control"] = item
            stop_ev.details["defense_rule"] = rule_name
            stop_ev.details["defense_reason"] = reason
            stop_ev.details["defense_action"] = "blocked_at_perimeter" if outcome_tag == "blocked" else "contained_mid_chain"
            for tev in truncated:
                if tev.labels.get("is_malicious"):
                    tev.labels["campaign_outcome"] = outcome_tag
                    tev.labels["defense_control"] = item
                    tev.labels["defense_reason"] = reason
            _apply_crown_jewel_impact(truncated, spec)
            return truncated

    if scenario_run_idx == 0 or len(mal_indices) < 2:
        for ev in chain_events:
            if ev.labels.get("is_malicious"):
                ev.labels["campaign_outcome"] = "breached"
        _apply_crown_jewel_impact(chain_events, spec)
        return chain_events

    # Walk the kill-chain chronologically; each deployed control has a semantic chance to intercept its matching step
    for step_rank, idx in enumerate(mal_indices):
        if idx in bypassed_indices:
            continue
        ev = chain_events[idx]
        match = _match_semantic_defense(ev, spec)
        if match is None:
            continue
        weight, control, rule_name, reason = match
        step_prob = min(0.55, weight * (0.65 if step_rank == 0 else 0.55))
        if rng.random() < step_prob:
            outcome_tag = "blocked" if step_rank == 0 else "contained"
            truncated = chain_events[: idx + 1]
            stop_ev = truncated[-1]
            if stop_ev.log_source in (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH, LogSourceType.SSH_AUTH):
                stop_ev.outcome = "failure"
                stop_ev.details["failure_reason"] = rule_name
            else:
                stop_ev.outcome = "blocked"
                if stop_ev.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
                    stop_ev.details["status_code"] = 403
            stop_ev.details["defense_control"] = control
            stop_ev.details["defense_rule"] = rule_name
            stop_ev.details["defense_reason"] = reason
            stop_ev.details["defense_action"] = "blocked_at_perimeter" if outcome_tag == "blocked" else "contained_mid_chain"
            if outcome_tag == "blocked" and stop_ev.severity in (Severity.CRITICAL, Severity.HIGH):
                stop_ev.severity = Severity.MEDIUM
            for tev in truncated:
                if tev.labels.get("is_malicious"):
                    tev.labels["campaign_outcome"] = outcome_tag
                    tev.labels["defense_control"] = control
                    tev.labels["defense_reason"] = reason
            if actor is not None and ctx is not None:
                truncated = apply_adaptive_evasion(
                    truncated,
                    chain_events,
                    spec,
                    actor,
                    ctx,
                    rng,
                    blocked_idx=idx,
                    control=control,
                )
            _apply_crown_jewel_impact(truncated, spec)
            return truncated

    for ev in chain_events:
        if ev.labels.get("is_malicious"):
            ev.labels["campaign_outcome"] = "breached"
    _apply_crown_jewel_impact(chain_events, spec)
    return chain_events


def _generate_actor_events(
    rng: random.Random,
    spec: ArchitectureSpec,
    actor: MockActor,
    cfg: ScaleConfig,
    ctx: TopologyContext,
    plan: TelemetryPlan,
    start_dt: datetime,
    window_sec: int,
    end_dt: datetime,
    fallback_sources: list[LogSourceType],
    custom_scenarios: Mapping[str, CustomAttackScenario] | None,
    scenario_run_counts: dict[str, int] | None = None,
) -> list[SecurityEvent]:
    """Generate baseline or threat events for a single MockActor in memory."""
    actor_events: list[SecurityEvent] = []
    sources = actor.log_sources or fallback_sources
    actor_source_set = set(sources)

    if actor.is_threat:
        chain_window = max(1, window_sec - min(360, window_sec // 2))
        prefer_off_hours = actor.category == ActorCategory.INSIDER_THREAT
        chain_ts = _sample_timestamp(
            rng,
            start_dt,
            chain_window,
            actor.behavior.active_hours_utc,
            prefer_off_hours=prefer_off_hours,
        )
        chain_events = generate_threat_chain(
            rng,
            spec,
            actor,
            chain_ts,
            ctx=ctx,
            telemetry_plan=plan,
            custom_scenarios=custom_scenarios,
        )
        sc_key = actor.assigned_scenario or "web_exploit_and_bruteforce"
        run_idx = 0
        if scenario_run_counts is not None:
            run_idx = scenario_run_counts.get(sc_key, 0)
            scenario_run_counts[sc_key] = run_idx + 1
        chain_events = _apply_defense_outcome(
            chain_events,
            spec,
            rng,
            run_idx,
            actor=actor,
            ctx=ctx,
        )
        if chain_events and chain_events[-1].timestamp > end_dt:
            orig_timestamps = [cev.timestamp for cev in chain_events]
            anchor = start_dt if chain_ts >= end_dt else chain_ts
            available_sec = max(1, int((end_dt - anchor).total_seconds()))
            span_sec = max(1.0, (chain_events[-1].timestamp - chain_events[0].timestamp).total_seconds())
            base_ts = chain_events[0].timestamp
            for cev in chain_events:
                rel = (cev.timestamp - base_ts).total_seconds()
                scaled_sec = min(available_sec, int(round((rel / span_sec) * available_sec)))
                cev.timestamp = anchor + timedelta(seconds=scaled_sec)
            if any(cev.timestamp != orig for cev, orig in zip(chain_events, orig_timestamps, strict=True)):
                origin_ts = next(
                    (cev.timestamp for cev in chain_events if cev.event_type == "origin_session_auth"),
                    None,
                )
                if origin_ts is not None:
                    for cev in chain_events:
                        if cev.event_type == "impossible_travel_login":
                            delta_sec = max(1, int(round((cev.timestamp - origin_ts).total_seconds())))
                            cev.details["time_delta_sec"] = delta_sec
                            dist_km = cev.details.get("distance_km")
                            if isinstance(dist_km, (int, float)):
                                cev.details["implied_speed_kmh"] = round(float(dist_km) / (delta_sec / 3600.0), 1)

        if actor.endpoint is not None:
            bg_sources = [s for s in sources if s in _ENDPOINT_BG_SOURCES]
            if not bg_sources:
                bg_sources = [s for s in spec.detected_log_sources if s in _ENDPOINT_BG_SOURCES] or sources
            limit_ts = chain_events[0].timestamp if chain_events else chain_ts
            bg_span = int((limit_ts - start_dt).total_seconds())
            if bg_span >= 2:
                for seq in range(2):
                    ts = _sample_timestamp(rng, start_dt, bg_span - 1, actor.behavior.active_hours_utc)
                    actor_events.append(
                        generate_baseline_event(
                            rng, spec, actor, rng.choice(bg_sources), ts, seq, ctx=ctx, telemetry_plan=plan
                        )
                    )

        chain_events = expand_threat_ingress_hops(
            chain_events,
            rng=rng,
            ctx=ctx,
            start_dt=start_dt,
        )
        actor_events.extend(chain_events)
        attach_session_fingerprints(actor_events, actor)
        return actor_events

    mult = _ACTIVITY_MULT.get(actor.behavior.activity_level, 1.0)
    if cfg.volume_profile != VolumeProfile.COMPACT:
        dur_factor = max(0.25, cfg.duration_minutes / 60.0)
        prof_actor_mult = 2.0 if cfg.volume_profile == VolumeProfile.REALISTIC else 5.0
        cap_actor = 60.0 if cfg.volume_profile == VolumeProfile.REALISTIC else 180.0
        mean_count = min(cap_actor, max(1.0, cfg.events_per_actor * mult * dur_factor * prof_actor_mult))
    else:
        mean_count = max(1.0, cfg.events_per_actor * mult)
    low = max(1, int(mean_count * 0.5))
    high = max(low + 1, int(mean_count * 1.5))
    num_events = rng.randint(low, high)
    burst_anchor: int | None = None
    if actor.behavior.activity_level == "burst":
        anchor_dt = _sample_timestamp(rng, start_dt, window_sec, actor.behavior.active_hours_utc)
        burst_anchor = int((anchor_dt - start_dt).total_seconds())

    remaining_events = num_events
    if num_events >= 2:
        sess_budget = max(2, num_events - 1) if num_events >= 3 else num_events
        sess_start = _sample_timestamp(
            rng,
            start_dt,
            max(1, window_sec - 120),
            actor.behavior.active_hours_utc,
            burst_anchor_offset=burst_anchor,
        )
        sess_events = generate_baseline_session(
            rng,
            spec,
            actor,
            sess_start,
            end_dt,
            ctx=ctx,
            max_steps=sess_budget,
            session_idx=1,
            telemetry_plan=plan,
        )
        actor_events.extend(sess_events)
        remaining_events = max(0, num_events - len(sess_events))

    is_ext_cust_with_idp = (
        actor.category == ActorCategory.EXTERNAL_CUSTOMER and LogSourceType.IDP_AUTH in actor_source_set
    )
    first_login_ts: datetime | None = next(
        (
            sev.timestamp
            for sev in actor_events
            if sev.log_source == LogSourceType.IDP_AUTH and str(sev.outcome) == "success"
        ),
        None,
    )

    sampled_pairs = [
        (
            _sample_timestamp(
                rng,
                start_dt,
                window_sec,
                actor.behavior.active_hours_utc,
                burst_anchor_offset=burst_anchor,
            ),
            select_weighted_log_source(rng, actor, sources),
        )
        for _ in range(remaining_events)
    ]
    sampled_pairs.sort(key=lambda pair: pair[0])

    for seq, (ts, src) in enumerate(sampled_pairs):
        allow_auth = (not is_ext_cust_with_idp) or (first_login_ts is not None and ts >= first_login_ts)
        ev = generate_baseline_event(
            rng, spec, actor, src, ts, seq, ctx=ctx, telemetry_plan=plan, allow_auth_paths=allow_auth
        )
        if src == LogSourceType.IDP_AUTH and str(ev.outcome) == "success":
            if first_login_ts is None or ts < first_login_ts:
                first_login_ts = ts
        actor_events.append(ev)

        if seq % 2 == 0 and ev.dst_component in ctx.by_id:
            hop_events = expand_downstream_hops(
                ev,
                rng=rng,
                spec=spec,
                actor=actor,
                ctx=ctx,
                plan=plan,
                end_dt=end_dt,
                seq_base=seq * 100,
                actor_source_set=actor_source_set,
                allow_auth_paths=allow_auth,
                max_hops=3,
            )
            actor_events.extend(hop_events)

    attach_session_fingerprints(actor_events, actor)
    return actor_events


def _write_spill_chunk(spill_path: Path, items: list[tuple[datetime, int, SecurityEvent]]) -> None:
    items.sort(key=lambda item: (item[0], item[1]))
    with spill_path.open("w", encoding="utf-8") as fh:
        for _, seq_idx, ev in items:
            fh.write(f"{seq_idx}\t{ev.model_dump_json()}\n")


def _iter_spill_file(fh: Iterable[str]) -> Iterator[tuple[datetime, int, SecurityEvent]]:
    for line in fh:
        seq_str, payload = line.rstrip("\n").split("\t", 1)
        ev = SecurityEvent.model_validate_json(payload)
        yield (ev.timestamp, int(seq_str), ev)


def _merge_spill_paths(spill_paths: list[Path], tmp_root: Path) -> Iterator[SecurityEvent]:
    """Bounded fan-in K-way merge over sorted spill files with guaranteed handle/file cleanup."""
    active_paths = list(spill_paths)
    pass_idx = 0
    while len(active_paths) > _MAX_MERGE_WAY:
        pass_idx += 1
        next_paths: list[Path] = []
        for group_idx in range(0, len(active_paths), _MAX_MERGE_WAY):
            group = active_paths[group_idx : group_idx + _MAX_MERGE_WAY]
            if len(group) == 1:
                next_paths.append(group[0])
                continue
            merged_path = tmp_root / f"merge_p{pass_idx}_{group_idx}.ndjson"
            with ExitStack() as stack:
                readers = [_iter_spill_file(stack.enter_context(p.open("r", encoding="utf-8"))) for p in group]
                with merged_path.open("w", encoding="utf-8") as out_fh:
                    for _, seq_idx, ev in heapq.merge(*readers, key=lambda item: (item[0], item[1])):
                        out_fh.write(f"{seq_idx}\t{ev.model_dump_json()}\n")
            for p in group:
                p.unlink(missing_ok=True)
            next_paths.append(merged_path)
        active_paths = next_paths

    with ExitStack() as stack:
        readers = [_iter_spill_file(stack.enter_context(p.open("r", encoding="utf-8"))) for p in active_paths]
        for _, _, ev in heapq.merge(*readers, key=lambda item: (item[0], item[1])):
            yield ev


class TelemetryStream(Iterable[SecurityEvent]):
    """Single-pass streaming telemetry iterator with bounded-memory external chronological merge."""

    def __init__(
        self,
        spec: ArchitectureSpec,
        cfg: ScaleConfig,
        plan: TelemetryPlan,
        prediction: PredictionResult,
        rng: random.Random,
        ctx: TopologyContext,
        start_dt: datetime,
        window_sec: int,
        end_dt: datetime,
        custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
        *,
        sort_events: bool = True,
        chunk_size: int = 10_000,
    ) -> None:
        if chunk_size < 1:
            raise ValueError("chunk_size must be >= 1.")
        self.spec = spec
        self.cfg = cfg
        self.telemetry_plan = plan
        self.prediction = prediction
        self._rng = rng
        self._ctx = ctx
        self._start_dt = start_dt
        self._window_sec = window_sec
        self._end_dt = end_dt
        self._custom_scenarios = custom_scenarios
        self.sort_events = sort_events
        self.chunk_size = chunk_size
        self._tracker = StreamingSummaryTracker()
        self._consumed = False
        self._active_iter: Iterator[SecurityEvent] | None = None
        self.summary: SimulationSummary | None = None

    def current_summary(self) -> SimulationSummary:
        """Return incremental SimulationSummary for events yielded so far."""
        return self._tracker.build(self.spec.name, self.prediction, self._start_dt)

    def _finalize_summary(self) -> SimulationSummary:
        self.summary = self._tracker.build(self.spec.name, self.prediction, self._start_dt)
        return self.summary

    def close(self) -> None:
        """Close the active underlying stream iterator and release any temp spill files."""
        it = self._active_iter
        self._active_iter = None
        if it is not None:
            close_fn = getattr(it, "close", None)
            if callable(close_fn):
                close_fn()
        if self.summary is None and self._consumed:
            self._finalize_summary()

    def __enter__(self) -> TelemetryStream:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def __iter__(self) -> Iterator[SecurityEvent]:
        if self._consumed:
            raise RuntimeError("TelemetryStream is single-pass and has already been consumed.")
        self._consumed = True
        gen = self._iter_impl()
        self._active_iter = gen
        return gen

    def _iter_impl(self) -> Iterator[SecurityEvent]:
        fallback_sources = self.spec.detected_log_sources or [LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH]
        scenario_run_counts: dict[str, int] = {}

        if not self.sort_events:
            world_state = WorldStateTracker()
            pivot_tracker = CrossActorPivotTracker()
            try:
                for actor in self.prediction.actors:
                    batch = _generate_actor_events(
                        self._rng,
                        self.spec,
                        actor,
                        self.cfg,
                        self._ctx,
                        self.telemetry_plan,
                        self._start_dt,
                        self._window_sec,
                        self._end_dt,
                        fallback_sources,
                        self._custom_scenarios,
                        scenario_run_counts,
                    )
                    for ev in batch:
                        world_state.observe(ev)
                        comp_obj = self._ctx.by_id.get(ev.dst_component)
                        pivot_tracker.observe(ev, comp_type=comp_obj.type if comp_obj else None)
                        self._tracker.record(ev)
                        yield ev
                for bg_ev in iter_infra_background_events(
                    self._rng,
                    self.spec,
                    self.cfg,
                    self._ctx,
                    self._start_dt,
                    self._window_sec,
                    self.telemetry_plan,
                ):
                    self._tracker.record(bg_ev)
                    yield bg_ev
                for gray_ev in iter_gray_area_events(
                    self._rng,
                    self.spec,
                    self.prediction.actors,
                    self.cfg,
                    self._ctx,
                    self._start_dt,
                    self._window_sec,
                    self.telemetry_plan,
                ):
                    self._tracker.record(gray_ev)
                    yield gray_ev
                for rip_ev in iter_world_state_ripple_events(
                    world_state,
                    self._rng,
                    self.spec,
                    self.prediction.actors,
                    self.cfg,
                    self._ctx,
                    self._end_dt,
                    self.telemetry_plan,
                ):
                    self._tracker.record(rip_ev)
                    yield rip_ev
                for piv_ev in iter_cross_actor_pivot_events(
                    pivot_tracker,
                    self._rng,
                    self.spec,
                    self.prediction.actors,
                    self.cfg,
                    self._ctx,
                    self._end_dt,
                    self.telemetry_plan,
                ):
                    self._tracker.record(piv_ev)
                    yield piv_ev
            finally:
                self._active_iter = None
                self._finalize_summary()
            return

        spill_dir: tempfile.TemporaryDirectory[str] | None = None
        tmp_root: Path | None = None
        spill_paths: list[Path] = []
        buffer: list[tuple[datetime, int, SecurityEvent]] = []
        seq_idx = 0
        world_state = WorldStateTracker()
        pivot_tracker = CrossActorPivotTracker()

        try:
            for actor in self.prediction.actors:
                batch = _generate_actor_events(
                    self._rng,
                    self.spec,
                    actor,
                    self.cfg,
                    self._ctx,
                    self.telemetry_plan,
                    self._start_dt,
                    self._window_sec,
                    self._end_dt,
                    fallback_sources,
                    self._custom_scenarios,
                    scenario_run_counts,
                )
                for ev in batch:
                    world_state.observe(ev)
                    comp_obj = self._ctx.by_id.get(ev.dst_component)
                    pivot_tracker.observe(ev, comp_type=comp_obj.type if comp_obj else None)
                    buffer.append((ev.timestamp, seq_idx, ev))
                    seq_idx += 1
                    if len(buffer) >= self.chunk_size:
                        if spill_dir is None:
                            spill_dir = tempfile.TemporaryDirectory(prefix="archsim_stream_")
                            tmp_root = Path(spill_dir.name)
                        assert tmp_root is not None
                        spill_path = tmp_root / f"chunk_{len(spill_paths):05d}.ndjson"
                        _write_spill_chunk(spill_path, buffer)
                        spill_paths.append(spill_path)
                        buffer.clear()

            for bg_ev in iter_infra_background_events(
                self._rng,
                self.spec,
                self.cfg,
                self._ctx,
                self._start_dt,
                self._window_sec,
                self.telemetry_plan,
            ):
                buffer.append((bg_ev.timestamp, seq_idx, bg_ev))
                seq_idx += 1
                if len(buffer) >= self.chunk_size:
                    if spill_dir is None:
                        spill_dir = tempfile.TemporaryDirectory(prefix="archsim_stream_")
                        tmp_root = Path(spill_dir.name)
                    assert tmp_root is not None
                    spill_path = tmp_root / f"chunk_{len(spill_paths):05d}.ndjson"
                    _write_spill_chunk(spill_path, buffer)
                    spill_paths.append(spill_path)
                    buffer.clear()

            for gray_ev in iter_gray_area_events(
                self._rng,
                self.spec,
                self.prediction.actors,
                self.cfg,
                self._ctx,
                self._start_dt,
                self._window_sec,
                self.telemetry_plan,
            ):
                buffer.append((gray_ev.timestamp, seq_idx, gray_ev))
                seq_idx += 1
                if len(buffer) >= self.chunk_size:
                    if spill_dir is None:
                        spill_dir = tempfile.TemporaryDirectory(prefix="archsim_stream_")
                        tmp_root = Path(spill_dir.name)
                    assert tmp_root is not None
                    spill_path = tmp_root / f"chunk_{len(spill_paths):05d}.ndjson"
                    _write_spill_chunk(spill_path, buffer)
                    spill_paths.append(spill_path)
                    buffer.clear()

            for rip_ev in iter_world_state_ripple_events(
                world_state,
                self._rng,
                self.spec,
                self.prediction.actors,
                self.cfg,
                self._ctx,
                self._end_dt,
                self.telemetry_plan,
            ):
                buffer.append((rip_ev.timestamp, seq_idx, rip_ev))
                seq_idx += 1
                if len(buffer) >= self.chunk_size:
                    if spill_dir is None:
                        spill_dir = tempfile.TemporaryDirectory(prefix="archsim_stream_")
                        tmp_root = Path(spill_dir.name)
                    assert tmp_root is not None
                    spill_path = tmp_root / f"chunk_{len(spill_paths):05d}.ndjson"
                    _write_spill_chunk(spill_path, buffer)
                    spill_paths.append(spill_path)
                    buffer.clear()

            for piv_ev in iter_cross_actor_pivot_events(
                pivot_tracker,
                self._rng,
                self.spec,
                self.prediction.actors,
                self.cfg,
                self._ctx,
                self._end_dt,
                self.telemetry_plan,
            ):
                buffer.append((piv_ev.timestamp, seq_idx, piv_ev))
                seq_idx += 1
                if len(buffer) >= self.chunk_size:
                    if spill_dir is None:
                        spill_dir = tempfile.TemporaryDirectory(prefix="archsim_stream_")
                        tmp_root = Path(spill_dir.name)
                    assert tmp_root is not None
                    spill_path = tmp_root / f"chunk_{len(spill_paths):05d}.ndjson"
                    _write_spill_chunk(spill_path, buffer)
                    spill_paths.append(spill_path)
                    buffer.clear()

            if not spill_paths:
                buffer.sort(key=lambda item: (item[0], item[1]))
                for _, _, ev in buffer:
                    self._tracker.record(ev)
                    yield ev
                buffer.clear()
            else:
                assert tmp_root is not None
                if buffer:
                    spill_path = tmp_root / f"chunk_{len(spill_paths):05d}.ndjson"
                    _write_spill_chunk(spill_path, buffer)
                    spill_paths.append(spill_path)
                    buffer.clear()

                for ev in _merge_spill_paths(spill_paths, tmp_root):
                    self._tracker.record(ev)
                    yield ev
        finally:
            self._active_iter = None
            self._finalize_summary()
            if spill_dir is not None:
                spill_dir.cleanup()


def stream_telemetry(
    spec: ArchitectureSpec,
    scale: ScaleConfig | None = None,
    prediction: PredictionResult | None = None,
    telemetry_plan: TelemetryPlan | None = None,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
    *,
    sort_events: bool = True,
    chunk_size: int = 10_000,
) -> TelemetryStream:
    """Create a bounded-memory streaming telemetry generator (O(chunk_size) RAM)."""
    if chunk_size < 1:
        raise ValueError("chunk_size must be >= 1.")
    cfg, plan, pred, rng, ctx, start_dt, window_sec, end_dt = _prepare_simulation_context(
        spec, scale, prediction, telemetry_plan, llm_client, use_llm, allow_fallback, custom_scenarios
    )
    return TelemetryStream(
        spec=spec,
        cfg=cfg,
        plan=plan,
        prediction=pred,
        rng=rng,
        ctx=ctx,
        start_dt=start_dt,
        window_sec=window_sec,
        end_dt=end_dt,
        custom_scenarios=custom_scenarios,
        sort_events=sort_events,
        chunk_size=chunk_size,
    )


def simulate_telemetry(
    spec: ArchitectureSpec,
    scale: ScaleConfig | None = None,
    prediction: PredictionResult | None = None,
    telemetry_plan: TelemetryPlan | None = None,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
) -> SimulationResult:
    """Run telemetry simulation and return all events materialized in memory."""
    cfg, plan, pred, rng, ctx, start_dt, window_sec, end_dt = _prepare_simulation_context(
        spec, scale, prediction, telemetry_plan, llm_client, use_llm, allow_fallback, custom_scenarios
    )
    fallback_sources = spec.detected_log_sources or [LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH]
    scenario_run_counts: dict[str, int] = {}
    world_state = WorldStateTracker()
    pivot_tracker = CrossActorPivotTracker()
    events: list[SecurityEvent] = []
    for actor in pred.actors:
        batch = _generate_actor_events(
            rng,
            spec,
            actor,
            cfg,
            ctx,
            plan,
            start_dt,
            window_sec,
            end_dt,
            fallback_sources,
            custom_scenarios,
            scenario_run_counts,
        )
        for ev in batch:
            world_state.observe(ev)
            comp_obj = ctx.by_id.get(ev.dst_component)
            pivot_tracker.observe(ev, comp_type=comp_obj.type if comp_obj else None)
        events.extend(batch)

    events.extend(
        iter_infra_background_events(rng, spec, cfg, ctx, start_dt, window_sec, plan)
    )
    events.extend(
        iter_gray_area_events(rng, spec, pred.actors, cfg, ctx, start_dt, window_sec, plan)
    )
    events.extend(
        iter_world_state_ripple_events(world_state, rng, spec, pred.actors, cfg, ctx, end_dt, plan)
    )
    events.extend(
        iter_cross_actor_pivot_events(pivot_tracker, rng, spec, pred.actors, cfg, ctx, end_dt, plan)
    )
    events.sort(key=lambda e: e.timestamp)
    tracker = StreamingSummaryTracker()
    for ev in events:
        tracker.record(ev)
    summary = tracker.build(spec.name, pred, start_dt)
    return SimulationResult(prediction=pred, summary=summary, events=events)
