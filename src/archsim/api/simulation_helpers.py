"""Fleet sizing and campaign storyboard builders for the ArchSim API."""

from __future__ import annotations

from typing import Any

from archsim.catalog import ATTACK_SCENARIOS
from archsim.models import ActorCategory, ArchitectureSpec, AssetType, PredictionResult, ScaleConfig, SecurityEvent
from archsim.simulator.context import _build_instance_pools, compute_component_fleet_counts

ASSET_ROLE_BY_TYPE: dict[AssetType, str] = {
    AssetType.WAF: "network",
    AssetType.CDN: "network",
    AssetType.LOAD_BALANCER: "network",
    AssetType.API_GATEWAY: "network",
    AssetType.FIREWALL: "network",
    AssetType.VPN: "network",
    AssetType.DNS: "network",
    AssetType.EMAIL_GATEWAY: "network",
    AssetType.WORKSTATION: "endpoint",
    AssetType.WEB_APP: "workload",
    AssetType.KUBERNETES: "workload",
    AssetType.VM_SERVER: "workload",
    AssetType.SERVERLESS: "workload",
    AssetType.MICROSERVICE: "workload",
    AssetType.BASTION: "workload",
    AssetType.DATABASE: "data",
    AssetType.OBJECT_STORAGE: "data",
    AssetType.DATA_WAREHOUSE: "data",
    AssetType.CACHE: "data",
    AssetType.SECRETS_MANAGER: "data",
    AssetType.IDP_SSO: "security_identity",
    AssetType.IAM: "security_identity",
    AssetType.ACTIVE_DIRECTORY: "security_identity",
    AssetType.EDR: "security_identity",
    AssetType.SIEM: "security_identity",
    AssetType.DLP: "security_identity",
    AssetType.CICD: "security_identity",
    AssetType.GIT_REPO: "security_identity",
    AssetType.CONTAINER_REGISTRY: "security_identity",
}

_ENDPOINT_COHORT_CATS = {
    ActorCategory.INTERNAL_EMPLOYEE,
    ActorCategory.INTERNAL_DEVELOPER,
    ActorCategory.PRIVILEGED_ADMIN,
    ActorCategory.COMPROMISED_ENDPOINT,
    ActorCategory.INSIDER_THREAT,
}


def compute_fleet_sizing(spec: ArchitectureSpec, prediction: PredictionResult) -> dict[str, Any]:
    """Compute realistic provisioned instance counts per logical component from scale & actors."""
    total_actors = max(1, prediction.total_actors)
    preset = prediction.scale_config.preset.value

    human_endpoints = sum(c.count for c in prediction.cohorts if c.category in _ENDPOINT_COHORT_CATS)
    counts = compute_component_fleet_counts(spec, total_actors, human_endpoints=human_endpoints)
    pools, _ = _build_instance_pools(spec, counts, corporate_domain=None)

    by_component: dict[str, dict[str, Any]] = {}
    by_role: dict[str, int] = {
        "network": 0,
        "workload": 0,
        "endpoint": 0,
        "data": 0,
        "security_identity": 0,
    }

    for comp in spec.components:
        role = ASSET_ROLE_BY_TYPE.get(comp.type, "workload")
        count = counts.get(comp.id, 1)
        rarity = "singleton" if count == 1 else ("ha_pair" if count == 2 else "scaled_fleet")
        comp_pool = pools.get(comp.id, [])
        instances = [
            {
                "instance_id": ep.instance_id,
                "ip_address": ep.ip_address,
                "fqdn": ep.fqdn,
            }
            for ep in comp_pool[:24]
        ]
        by_component[comp.id] = {
            "count": count,
            "role": role,
            "rarity": rarity,
            "type": comp.type.value,
            "zone": comp.zone.value,
            "subnet_cidr": (comp.metadata or {}).get("subnet_cidr"),
            "instances": instances,
            "instances_truncated": count > len(instances),
        }
        by_role[role] = by_role.get(role, 0) + count

    return {
        "preset": preset,
        "total_actors": total_actors,
        "logical_components": len(spec.components),
        "total_instances": sum(v["count"] for v in by_component.values()),
        "by_role": by_role,
        "by_component": by_component,
    }


def _extract_step_snippet(ev: SecurityEvent) -> str:
    d = ev.details or {}
    for key in (
        "command_line",
        "command",
        "injected_command",
        "payload_sample",
        "uri_path",
        "http_path",
        "uri",
        "url",
        "sql_statement",
        "sql_query",
        "query_name",
        "query",
        "dst_domain",
        "target_username",
        "target_user",
        "subject",
        "attachment",
        "file_path",
        "policy_arn",
        "group_name",
        "secret_ids_accessed",
        "bucket",
        "repository",
        "repository_name",
        "image_tag",
        "image",
        "app_name",
        "role_arn",
        "assumed_role",
        "target_role",
        "api_operation",
        "resource_arn",
        "pod",
        "deployment",
        "host_path",
        "policy_name",
        "key_id",
        "domain",
        "summary",
        "target_resource",
        "waf_rule_matched",
        "rule_name",
        "reason",
    ):
        val = d.get(key)
        if val:
            if isinstance(val, list):
                return ", ".join(str(x) for x in val[:3])[:180]
            return str(val)[:180]
    if d.get("verb") and d.get("resource"):
        ns = d.get("namespace")
        return f"{d['verb']} {d['resource']}" + (f" (ns={ns})" if ns else "")
    return ""


def build_simulation_campaigns(
    spec: ArchitectureSpec,
    malicious_events: list[SecurityEvent],
    *,
    strip_labels: bool = False,
) -> list[dict[str, Any]]:
    """Build ordered, campaign-grouped kill-chain storyboards for the Simulation view."""
    if strip_labels or not malicious_events:
        return []

    comp_map = {c.id: c for c in spec.components}
    grouped: dict[str, list[SecurityEvent]] = {}
    for ev in malicious_events:
        sc_id = str(ev.labels.get("scenario_id") or "custom_threat")
        key = ev.correlation_id or f"{sc_id}:{ev.actor_id}"
        grouped.setdefault(key, []).append(ev)

    campaigns: list[dict[str, Any]] = []
    for cid, evs in grouped.items():
        evs_sorted = sorted(
            evs,
            key=lambda e: (e.timestamp, int(e.labels.get("kill_chain_step") or 0)),
        )
        first = evs_sorted[0]
        sc_id = str(first.labels.get("scenario_id") or "custom_threat")
        sc_meta = ATTACK_SCENARIOS.get(sc_id)
        sc_name = str(getattr(sc_meta, "name", None) or sc_id.replace("_", " ").title())
        tactics: list[str] = []
        techniques: list[str] = []
        targets: list[str] = []
        steps: list[dict[str, Any]] = []

        prev_comp: str | None = None
        for idx, ev in enumerate(evs_sorted, start=1):
            tactic = str(ev.labels.get("mitre_tactic") or "")
            tech = str(ev.labels.get("mitre_technique") or "")
            if tactic and tactic not in tactics:
                tactics.append(tactic)
            if tech and tech not in techniques:
                techniques.append(tech)
            if ev.dst_component and ev.dst_component not in targets:
                targets.append(ev.dst_component)

            dst_comp_obj = comp_map.get(ev.dst_component)
            src_comp = prev_comp or (
                "external" if ev.actor_category == ActorCategory.EXTERNAL_ATTACKER else (ev.hostname or "endpoint")
            )
            steps.append(
                {
                    "step": idx,
                    "event_id": ev.event_id,
                    "timestamp": ev.timestamp.isoformat(),
                    "src_component": src_comp,
                    "dst_component": ev.dst_component,
                    "dst_role": ASSET_ROLE_BY_TYPE.get(dst_comp_obj.type, "workload") if dst_comp_obj else "workload",
                    "dst_type": dst_comp_obj.type.value if dst_comp_obj else "",
                    "src_ip": ev.src_ip,
                    "dst_ip": ev.dst_ip or "",
                    "log_source": ev.log_source.value,
                    "vendor": ev.vendor,
                    "action": ev.action,
                    "event_type": ev.event_type,
                    "outcome": ev.outcome,
                    "severity": ev.severity.value,
                    "mitre_tactic": tactic,
                    "mitre_technique": tech,
                    "snippet": _extract_step_snippet(ev),
                    "is_blind_probe": bool(ev.labels.get("is_blind_probe")),
                    "details": ev.details,
                }
            )
            if ev.dst_component:
                prev_comp = ev.dst_component

        last_ev = evs_sorted[-1]
        raw_outcome = str(last_ev.labels.get("campaign_outcome") or "")
        if raw_outcome in ("breached", "contained", "blocked"):
            camp_outcome = raw_outcome
        elif last_ev.outcome in ("blocked", "failure"):
            camp_outcome = "blocked" if len(steps) <= 1 else "contained"
        else:
            camp_outcome = "breached"
        defense_control = str(last_ev.details.get("defense_control") or last_ev.labels.get("defense_control") or "")
        defense_reason = str(last_ev.details.get("defense_reason") or last_ev.labels.get("defense_reason") or "")

        campaigns.append(
            {
                "campaign_id": cid,
                "scenario_id": sc_id,
                "scenario_name": sc_name,
                "campaign_outcome": camp_outcome,
                "defense_control": defense_control,
                "defense_reason": defense_reason,
                "actor_id": first.actor_id,
                "username": first.username,
                "actor_category": first.actor_category.value,
                "src_ip": first.src_ip,
                "start_time": evs_sorted[0].timestamp.isoformat(),
                "end_time": evs_sorted[-1].timestamp.isoformat(),
                "step_count": len(steps),
                "tactics": tactics,
                "techniques": techniques,
                "target_components": targets,
                "steps": steps,
            }
        )

    _outcome_rank = {"breached": 0, "contained": 1, "blocked": 2}
    campaigns.sort(key=lambda c: (_outcome_rank.get(c["campaign_outcome"], 3), c["start_time"]))
    return campaigns


_STRATEGY_PROFILES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    (
        "balanced_multi",
        "Balanced Multi-Vector",
        "종합 위협 믹스",
        (),
    ),
    (
        "perimeter_cloud",
        "Perimeter & Cloud Intrusion",
        "외부·클라우드 침투",
        (
            "web_exploit_and_bruteforce",
            "cloud_imds_ssrf",
            "cicd_supply_chain_compromise",
            "compromised_workload_k8s_secrets",
            "container_escape_host_takeover",
        ),
    ),
    (
        "endpoint_identity",
        "Endpoint & Identity Lateral",
        "단말·계정·내부확산",
        (
            "phishing_edr_c2",
            "impossible_travel_account_takeover",
            "ransomware_encryption_chain",
            "insider_data_exfiltration",
            "dns_tunneling_exfiltration",
        ),
    ),
    (
        "stealth_exfil",
        "Stealth Credential & Exfil",
        "은밀 자격탈취·유출",
        (
            "impossible_travel_account_takeover",
            "cloud_imds_ssrf",
            "insider_data_exfiltration",
            "dns_tunneling_exfiltration",
        ),
    ),
    (
        "high_impact",
        "High-Impact Intrusion",
        "고충격 침해·랜섬웨어",
        (
            "ransomware_encryption_chain",
            "container_escape_host_takeover",
            "cicd_supply_chain_compromise",
            "web_exploit_and_bruteforce",
        ),
    ),
)


def build_candidate_strategies(
    spec: ArchitectureSpec,
    base_scale: ScaleConfig,
    num_runs: int,
    *,
    has_custom_scenarios: bool = False,
) -> list[dict[str, Any]]:
    """Build distinct Best-of-N simulation hypotheses (scenario mix + seed) for the given topology."""
    present_types = {c.type for c in spec.components}
    eligible_ids = [
        sc_id
        for sc_id, sc in ATTACK_SCENARIOS.items()
        if not sc.required_any_assets or any(a in present_types for a in sc.required_any_assets)
    ]

    pinned = bool(base_scale.attack_scenarios) or has_custom_scenarios
    out: list[dict[str, Any]] = []
    for idx in range(max(1, num_runs)):
        run_seed = base_scale.seed + idx
        if pinned or num_runs == 1:
            strat_id = "pinned_variant" if pinned else "default"
            label_en = f"Pinned Variant #{idx + 1}" if pinned else "Default Run"
            label_ko = f"지정 시나리오 변형 #{idx + 1}" if pinned else "기본 실행"
            run_scale = base_scale.model_copy(update={"seed": run_seed}) if idx > 0 else base_scale
            out.append(
                {
                    "strategy_id": strat_id,
                    "label_en": label_en,
                    "label_ko": label_ko,
                    "seed": run_seed,
                    "scale": run_scale,
                }
            )
            continue

        strat_id, label_en, label_ko, preferred = _STRATEGY_PROFILES[idx % len(_STRATEGY_PROFILES)]
        if preferred:
            matched = [sid for sid in preferred if sid in eligible_ids]
            # Fall back to a distinct slice of eligible scenarios if this topology lacks the subgroup
            chosen = matched if matched else eligible_ids[idx % max(1, len(eligible_ids)) :]
        else:
            chosen = []  # auto-assign full topology mix

        run_scale = base_scale.model_copy(
            update={"seed": run_seed, "attack_scenarios": chosen}
        )
        out.append(
            {
                "strategy_id": strat_id,
                "label_en": label_en,
                "label_ko": label_ko,
                "seed": run_seed,
                "scale": run_scale,
            }
        )
    return out
