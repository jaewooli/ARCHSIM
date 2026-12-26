"""Diurnal time-curve sampling and false-positive-inducing benign (gray-area) telemetry.

Produces realistic SOC triage scenarios that look suspicious on the surface
(authorized vulnerability scans, nightly bulk backups, developer Shadow IT,
approved business travel logins, scheduled secret rotations) while remaining
strictly benign (``labels.is_malicious = False``) and grounded in real actors
and topology assets.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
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
    VolumeProfile,
)
from archsim.simulator.context import TopologyContext

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan

# 24-hour enterprise traffic weight curve (UTC hour 0..23):
# Night trough (00-05), morning ramp (06-08), double-peaked business hours (09-17)
# with slight lunch dip at 12h, evening wind-down (18-23).
_DIURNAL_WEIGHTS: tuple[float, ...] = (
    0.30, 0.25, 0.22, 0.22, 0.25, 0.35,  # 00..05 (night trough)
    0.65, 1.05, 1.45, 1.95, 2.20, 2.05,  # 06..11 (morning ramp -> peak)
    1.65, 1.90, 2.15, 2.10, 1.85, 1.40,  # 12..17 (lunch dip -> afternoon peak)
    0.95, 0.75, 0.60, 0.50, 0.40, 0.35,  # 18..23 (evening wind-down)
)

_SCANNER_PROBES: tuple[tuple[str, int], ...] = (
    ("/.git/config", 403),
    ("/actuator/env", 404),
    ("/admin/login", 403),
    ("/wp-login.php", 404),
    ("/api/v1/debug", 403),
    ("/.env", 403),
)

_TRAVEL_DESTS: tuple[tuple[str, str, str], ...] = (
    ("SG", "Singapore", "103.21.244.42"),
    ("DE", "Frankfurt", "185.199.108.42"),
    ("JP", "Tokyo", "133.242.18.42"),
    ("GB", "London", "185.86.151.42"),
)


def diurnal_hour_weight(hour_utc: int) -> float:
    """Return the smooth enterprise diurnal traffic multiplier for a UTC hour (0..23)."""
    return _DIURNAL_WEIGHTS[hour_utc % 24]


def sample_diurnal_timestamp(
    rng: random.Random,
    start_dt: datetime,
    window_sec: int,
    *,
    prefer_off_hours: bool = False,
    batch_spike_prob: float = 0.0,
) -> datetime:
    """Sample a timestamp weighted by the 24h diurnal curve with optional top-of-hour batch spikes."""
    if window_sec <= 0:
        return start_dt

    # Collect hourly slots inside [start_dt, start_dt + window_sec]
    slots: list[tuple[int, int, int]] = []
    hour_boundaries: list[int] = []
    cursor = 0
    while cursor <= window_sec:
        cur_dt = (start_dt + timedelta(seconds=cursor)).astimezone(timezone.utc)
        if cur_dt.minute == 0 and cur_dt.second == 0 and cursor > 0:
            hour_boundaries.append(cursor)
        secs_to_next_hour = 3600 - (cur_dt.minute * 60 + cur_dt.second)
        slot_end = min(window_sec, cursor + secs_to_next_hour - 1)
        slots.append((cursor, slot_end, cur_dt.hour))
        cursor = slot_end + 1

    # Top-of-the-hour cron / backup / ETL batch spike (:00..:03)
    if batch_spike_prob > 0.0 and hour_boundaries and rng.random() < batch_spike_prob:
        anchor = rng.choice(hour_boundaries)
        spike_end = min(window_sec, anchor + 210)
        return start_dt + timedelta(seconds=rng.randint(anchor, spike_end))

    weights = []
    for slot_start, slot_end, slot_hour in slots:
        w = diurnal_hour_weight(slot_hour)
        if prefer_off_hours:
            w = max(0.15, 2.4 - w)
        weights.append((slot_end - slot_start + 1) * w)

    slot_start, slot_end, _ = rng.choices(slots, weights=weights, k=1)[0]
    return start_dt + timedelta(seconds=rng.randint(slot_start, slot_end))


def _gray_event_id(tag: str, seq: int, seed: int) -> str:
    return hashlib.sha256(f"gray:{seed}:{tag}:{seq}".encode()).hexdigest()[:20]


def _pick_actor_for_source(
    actors: list[MockActor],
    src: LogSourceType,
    preferred_categories: tuple[ActorCategory, ...],
    rng: random.Random,
    *,
    require_endpoint: bool = False,
) -> MockActor | None:
    eligible = [
        a
        for a in actors
        if not a.is_threat
        and (not a.log_sources or src in a.log_sources)
        and (not require_endpoint or a.endpoint is not None)
    ]
    if not eligible:
        return None
    for cat in preferred_categories:
        matched = [a for a in eligible if a.category == cat]
        if matched:
            return rng.choice(matched)
    return rng.choice(eligible)


def _pick_comp_for_types(
    spec: ArchitectureSpec,
    asset_types: tuple[AssetType, ...],
    required_sources: tuple[LogSourceType, ...],
    *,
    strict_types: bool = False,
) -> tuple[InfraComponent, LogSourceType] | None:
    for atype in asset_types:
        for comp in spec.components:
            if comp.type == atype:
                for src in required_sources:
                    if src in comp.log_sources:
                        return comp, src
    if strict_types:
        return None
    for comp in spec.components:
        for src in required_sources:
            if src in comp.log_sources:
                return comp, src
    return None


def iter_gray_area_events(
    rng: random.Random,
    spec: ArchitectureSpec,
    actors: list[MockActor],
    cfg: ScaleConfig,
    ctx: TopologyContext,
    start_dt: datetime,
    window_sec: int,
    telemetry_plan: TelemetryPlan | None = None,
) -> Iterator[SecurityEvent]:
    """Yield realistic false-positive-inducing benign (gray-area) SOC triage episodes."""
    if cfg.volume_profile == VolumeProfile.COMPACT or not spec.components or not actors or window_sec < 30:
        return

    comp_profiles = telemetry_plan.components if telemetry_plan is not None else {}
    end_dt = start_dt + timedelta(seconds=window_sec)
    is_high = cfg.volume_profile == VolumeProfile.HIGH_NOISE
    ticket_num = 4100 + (cfg.seed % 800)

    # 1. Authorized Vulnerability Scanner (Qualys / Nessus burst on WAF / Web / LB)
    scan_target = _pick_comp_for_types(
        spec,
        (AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP),
        (LogSourceType.WAF, LogSourceType.HTTP_ACCESS),
    )
    if scan_target is not None:
        comp, src = scan_target
        actor = _pick_actor_for_source(
            actors,
            src,
            (ActorCategory.SECURITY_AGENT, ActorCategory.SERVICE_ACCOUNT, ActorCategory.EXTERNAL_ANONYMOUS),
            rng,
        )
        if actor is not None:
            ep = ctx.pick_instance(comp, rng=rng)
            base_ts = sample_diurnal_timestamp(rng, start_dt, max(1, window_sec - 15), batch_spike_prob=0.5)
            probe_count = 6 if is_high else 4
            scanner_ua = rng.choice(("QualysGuard/3.2 (Authorized-SecOps)", "Tenable-Nessus/10.6.1"))
            for i in range(probe_count):
                uri, status = _SCANNER_PROBES[i % len(_SCANNER_PROBES)]
                ts = min(end_dt, base_ts + timedelta(seconds=i * 2))
                details: dict[str, Any] = {
                    **ctx.component_context_details(comp, ep.ip_address),
                    "http_method": "GET",
                    "uri_path": uri,
                    "status_code": status,
                    "bytes_out": rng.randint(256, 1024),
                    "user_agent": scanner_ua,
                    "privilege_level": "anonymous" if actor.category == ActorCategory.EXTERNAL_ANONYMOUS else "service",
                    "change_ticket": f"CHG-SCAN-{ticket_num}",
                    "authorized_scanner": True,
                }
                yield SecurityEvent(
                    event_id=_gray_event_id("vuln_scan", i, cfg.seed),
                    timestamp=ts,
                    log_source=src,
                    vendor=comp.vendor,
                    event_type="authorized_vuln_scan_probe",
                    action="GET",
                    outcome="blocked" if status == 403 else "failure",
                    severity=Severity.MEDIUM,
                    actor_id=actor.actor_id,
                    actor_category=actor.category,
                    username=actor.username,
                    src_ip=actor.source_ip,
                    dst_ip=ep.ip_address,
                    dst_component=comp.id,
                    hostname=ep.fqdn or ep.instance_id,
                    correlation_id=f"chg-scan-{ticket_num}",
                    details=details,
                    labels={"is_malicious": False, "is_gray_area": True, "gray_area_type": "authorized_vuln_scan"},
                )

    # 2. Scheduled Nightly Bulk Database / Object Storage Backup (high-volume benign transfer)
    backup_target = _pick_comp_for_types(
        spec,
        (AssetType.DATABASE, AssetType.DATA_WAREHOUSE, AssetType.OBJECT_STORAGE),
        (LogSourceType.DB_AUDIT, LogSourceType.STORAGE_ACCESS),
        strict_types=True,
    )
    if backup_target is not None:
        comp, src = backup_target
        actor = _pick_actor_for_source(
            actors,
            src,
            (ActorCategory.SERVICE_ACCOUNT, ActorCategory.PRIVILEGED_ADMIN, ActorCategory.INTERNAL_DEVELOPER),
            rng,
        )
        if actor is not None:
            ep = ctx.pick_instance(comp, rng=rng)
            ts = sample_diurnal_timestamp(rng, start_dt, window_sec, prefer_off_hours=True, batch_spike_prob=0.6)
            bytes_out = rng.randint(480_000_000, 2_400_000_000)
            details = {
                **ctx.component_context_details(comp, ep.ip_address),
                "bytes_out": bytes_out,
                "backup_job": "nightly-dr-snapshot",
                "change_ticket": f"CHG-BKP-{ticket_num}",
            }
            cprof = comp_profiles.get(comp.id)
            if src == LogSourceType.DB_AUDIT:
                db_name = (cprof.db_name if cprof and cprof.db_name else "app_prod")
                table_name = (
                    cprof.db_read_queries[0][1]
                    if cprof and cprof.db_read_queries and len(cprof.db_read_queries[0]) >= 2
                    else "orders"
                )
                sql = f"COPY (SELECT * FROM {table_name}) TO '/backups/{db_name}_nightly.dump'"
                details["database"] = db_name
                details["sql_statement"] = sql
                details["query"] = sql
                details["rows_returned"] = rng.randint(180_000, 950_000)
                ev_type, action = "scheduled_db_backup_dump", "SELECT_BULK_BACKUP"
            else:
                bucket = (cprof.storage_bucket if cprof and cprof.storage_bucket else "prod-dr-backups")
                details["bucket"] = bucket
                details["object_key"] = f"snapshots/{ts.strftime('%Y-%m-%d')}/full_backup.tar.gz"
                ev_type, action = "scheduled_storage_backup_sync", "PutObject"
            yield SecurityEvent(
                event_id=_gray_event_id("bulk_backup", 0, cfg.seed),
                timestamp=ts,
                log_source=src,
                vendor=comp.vendor,
                event_type=ev_type,
                action=action,
                outcome="success",
                severity=Severity.MEDIUM,
                actor_id=actor.actor_id,
                actor_category=actor.category,
                username=actor.username,
                src_ip=actor.source_ip,
                dst_ip=ep.ip_address,
                dst_component=comp.id,
                hostname=ep.fqdn or ep.instance_id,
                correlation_id=f"chg-bkp-{ticket_num}",
                details=details,
                labels={"is_malicious": False, "is_gray_area": True, "gray_area_type": "scheduled_bulk_backup"},
            )

    # 3. Developer Shadow IT (curl | sh on Unix/macOS or winget/irm on Windows — OS-consistent!)
    edr_target = _pick_comp_for_types(
        spec,
        (AssetType.WORKSTATION, AssetType.EDR),
        (LogSourceType.EDR_PROCESS,),
    )
    if edr_target is not None:
        comp, src = edr_target
        actor = _pick_actor_for_source(
            actors,
            src,
            (ActorCategory.INTERNAL_DEVELOPER, ActorCategory.INTERNAL_EMPLOYEE),
            rng,
            require_endpoint=True,
        )
        if actor is not None and actor.endpoint is not None:
            ep = ctx.pick_instance(comp, rng=rng)
            ts = sample_diurnal_timestamp(rng, start_dt, window_sec)
            os_fam = actor.endpoint.os_type.lower()
            if os_fam == "windows":
                proc, parent = "winget.exe", "WindowsTerminal.exe"
                cmdline = "winget install --id Docker.DockerDesktop --accept-source-agreements"
            elif os_fam == "macos":
                proc, parent = "curl", "zsh"
                cmdline = "curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh | bash"
            else:
                proc, parent = "curl", "bash"
                cmdline = "curl -fsSL https://get.docker.com | sh"
            details = {
                **ctx.component_context_details(comp, ep.ip_address),
                "process_name": proc,
                "parent_process": parent,
                "command_line": cmdline,
                "pid": rng.randint(4000, 32000),
                "ppid": rng.randint(1000, 3999),
                "os_type": actor.endpoint.os_type,
                "device_managed": True,
            }
            yield SecurityEvent(
                event_id=_gray_event_id("shadow_it", 0, cfg.seed),
                timestamp=ts,
                log_source=src,
                vendor=actor.endpoint.edr_vendor or comp.vendor,
                event_type="developer_shadow_it_install",
                action="process_start",
                outcome="alert",
                severity=Severity.MEDIUM,
                actor_id=actor.actor_id,
                actor_category=actor.category,
                username=actor.username,
                src_ip=actor.endpoint.local_ip,
                dst_ip=ep.ip_address,
                dst_component=comp.id,
                hostname=actor.endpoint.hostname,
                details=details,
                labels={"is_malicious": False, "is_gray_area": True, "gray_area_type": "developer_shadow_it"},
            )

    # 4. Approved Business Travel Login (unusual geo, but MFA passed + managed device + travel ticket)
    auth_target = _pick_comp_for_types(
        spec,
        (AssetType.IDP_SSO, AssetType.VPN),
        (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH),
    )
    if auth_target is not None:
        comp, src = auth_target
        actor = _pick_actor_for_source(
            actors,
            src,
            (ActorCategory.INTERNAL_EMPLOYEE, ActorCategory.PRIVILEGED_ADMIN, ActorCategory.INTERNAL_DEVELOPER),
            rng,
        )
        if actor is not None:
            ep = ctx.pick_instance(comp, rng=rng)
            ts = sample_diurnal_timestamp(rng, start_dt, window_sec)
            dest_cc, dest_city, travel_ip = rng.choice(_TRAVEL_DESTS)
            details = {
                **ctx.component_context_details(comp, ep.ip_address),
                "geo_country": dest_cc,
                "geo_city": dest_city,
                "mfa_verified": True,
                "mfa_method": "fido2_webauthn",
                "device_managed": True,
                "travel_ticket": f"TRV-{ticket_num}",
            }
            yield SecurityEvent(
                event_id=_gray_event_id("biz_travel", 0, cfg.seed),
                timestamp=ts,
                log_source=src,
                vendor=comp.vendor,
                event_type="approved_business_travel_login",
                action="sso_login" if src == LogSourceType.IDP_AUTH else "vpn_connect",
                outcome="success",
                severity=Severity.MEDIUM,
                actor_id=actor.actor_id,
                actor_category=actor.category,
                username=actor.username,
                src_ip=travel_ip,
                dst_ip=ep.ip_address,
                dst_component=comp.id,
                hostname=ep.fqdn or ep.instance_id,
                details=details,
                labels={"is_malicious": False, "is_gray_area": True, "gray_area_type": "approved_business_travel"},
            )

    # 5. Scheduled Admin / Automation Secret & Key Rotation
    iam_target = _pick_comp_for_types(
        spec,
        (AssetType.SECRETS_MANAGER, AssetType.IAM, AssetType.ACTIVE_DIRECTORY),
        (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT),
    )
    if iam_target is not None:
        comp, src = iam_target
        actor = _pick_actor_for_source(
            actors,
            src,
            (ActorCategory.PRIVILEGED_ADMIN, ActorCategory.INTERNAL_DEVELOPER, ActorCategory.SERVICE_ACCOUNT),
            rng,
        )
        if actor is not None:
            ep = ctx.pick_instance(comp, rng=rng)
            ts = sample_diurnal_timestamp(rng, start_dt, window_sec, batch_spike_prob=0.5)
            details = {
                **ctx.component_context_details(comp, ep.ip_address),
                "api_operation": "RotateSecret",
                "change_ticket": f"CHG-ROT-{ticket_num}",
                "target_resource": "prod/app/db-credentials",
            }
            yield SecurityEvent(
                event_id=_gray_event_id("secret_rot", 0, cfg.seed),
                timestamp=ts,
                log_source=src,
                vendor=comp.vendor,
                event_type="scheduled_secret_rotation",
                action="RotateSecret",
                outcome="success",
                severity=Severity.MEDIUM,
                actor_id=actor.actor_id,
                actor_category=actor.category,
                username=actor.username,
                src_ip=actor.source_ip,
                dst_ip=ep.ip_address,
                dst_component=comp.id,
                hostname=ep.fqdn or ep.instance_id,
                correlation_id=f"chg-rot-{ticket_num}",
                details=details,
                labels={"is_malicious": False, "is_gray_area": True, "gray_area_type": "scheduled_secret_rotation"},
            )
