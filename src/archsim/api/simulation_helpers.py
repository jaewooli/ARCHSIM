from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from archsim.catalog import ATTACK_SCENARIOS
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    MockActor,
    NetworkZone,
    PredictionResult,
    ScaleConfig,
    SecurityEvent,
)
from archsim.parsers.base import ZONE_SUBNET_PREFIX
from archsim.siem.wazuh_agent import classify_wazuh_collection_role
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


_OS_DISPLAY: dict[str, str] = {
    "windows": "Windows",
    "macos": "macOS",
    "linux": "Linux",
}

_CAT_ROLE_LABEL: dict[ActorCategory, str] = {
    ActorCategory.INTERNAL_EMPLOYEE: "Employee PC",
    ActorCategory.INTERNAL_DEVELOPER: "Developer PC",
    ActorCategory.PRIVILEGED_ADMIN: "Admin PC",
    ActorCategory.COMPROMISED_ENDPOINT: "Compromised Endpoint",
    ActorCategory.INSIDER_THREAT: "Insider Endpoint",
}


def _subnet_24(ip: str | None) -> str | None:
    if not ip:
        return None
    parts = ip.strip().split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    return None


def _zone_cidr(zone: NetworkZone) -> str:
    prefix = ZONE_SUBNET_PREFIX.get(zone, "10.30")
    if prefix.count(".") == 2:
        return f"{prefix}.0/24"
    return f"{prefix}.0.0/16"


def _non_ws_sub_role(comp_type: AssetType, idx: int, total: int) -> str:
    if comp_type == AssetType.KUBERNETES:
        if total <= 1:
            return "Primary Node"
        if idx == 0:
            return "Ingress Worker"
        if idx == total - 1 and total >= 3:
            return "Batch / Jobs Worker"
        return "App Worker Pool"
    if comp_type in (AssetType.DATABASE, AssetType.DATA_WAREHOUSE, AssetType.CACHE):
        return "Primary (RW)" if idx == 0 else "Read Replica"
    if comp_type in (
        AssetType.WAF,
        AssetType.LOAD_BALANCER,
        AssetType.API_GATEWAY,
        AssetType.FIREWALL,
        AssetType.VPN,
        AssetType.DNS,
        AssetType.BASTION,
        AssetType.CICD,
        AssetType.SECRETS_MANAGER,
        AssetType.ACTIVE_DIRECTORY,
    ):
        if total <= 1:
            return "Primary Instance"
        return "Active Primary" if idx == 0 else ("HA Secondary" if idx == 1 else "Standby Node")
    if comp_type in (AssetType.WEB_APP, AssetType.VM_SERVER, AssetType.MICROSERVICE):
        if total <= 1:
            return "Primary Workload"
        return "AZ-A Pool" if idx % 2 == 0 else "AZ-B Pool"
    return "Primary Service" if total <= 1 else f"Replica Pool {chr(65 + (idx % 2))}"


def _format_os_mix(os_counter: Counter[str]) -> str:
    return " · ".join(
        f"{_OS_DISPLAY.get(k, k)} {v}"
        for k, v in os_counter.most_common()
    )


def _assign_workstation_actors(
    ws_comps: list[InfraComponent],
    endpoint_actors: list[MockActor],
) -> dict[str, list[MockActor]]:
    assigned: dict[str, list[MockActor]] = {c.id: [] for c in ws_comps}
    if not ws_comps or not endpoint_actors:
        return assigned
    if len(ws_comps) == 1:
        assigned[ws_comps[0].id] = list(endpoint_actors)
        return assigned

    def _is_priv_ws(comp: InfraComponent) -> bool:
        hay = f"{comp.id} {comp.name}".lower()
        return any(k in hay for k in ("admin", "priv", "dev", "ops", "eng", "mgmt"))

    priv_ws = [c for c in ws_comps if _is_priv_ws(c)]
    gen_ws = [c for c in ws_comps if not _is_priv_ws(c)] or ws_comps
    priv_target = priv_ws[0] if priv_ws else ws_comps[0]
    for idx, actor in enumerate(endpoint_actors):
        if actor.category in (ActorCategory.PRIVILEGED_ADMIN, ActorCategory.INTERNAL_DEVELOPER) and priv_ws:
            assigned[priv_target.id].append(actor)
        else:
            assigned[gen_ws[idx % len(gen_ws)].id].append(actor)
    return assigned


def compute_fleet_sizing(spec: ArchitectureSpec, prediction: PredictionResult) -> dict[str, Any]:
    """Compute realistic provisioned instance counts, internal networks, and group classifications per component."""
    total_actors = max(1, prediction.total_actors)
    preset = prediction.scale_config.preset.value

    endpoint_actors = [a for a in prediction.actors if a.endpoint is not None]
    human_endpoints = sum(c.count for c in prediction.cohorts if c.category in _ENDPOINT_COHORT_CATS)
    counts = compute_component_fleet_counts(spec, total_actors, human_endpoints=human_endpoints)
    pools, _ = _build_instance_pools(spec, counts, corporate_domain=None)

    ws_comps = [c for c in spec.components if c.type == AssetType.WORKSTATION]
    ws_actor_map = _assign_workstation_actors(ws_comps, endpoint_actors)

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
        z_cidr = _zone_cidr(comp.zone)
        matched_actors = ws_actor_map.get(comp.id, []) if comp.type == AssetType.WORKSTATION else []

        if comp.type == AssetType.WORKSTATION and matched_actors:
            count = len(matched_actors)
            dept_groups: dict[str, list[MockActor]] = defaultdict(list)
            os_total: Counter[str] = Counter()
            role_total: Counter[ActorCategory] = Counter()
            subnet_set: set[str] = set()
            instances: list[dict[str, Any]] = []

            for actor in matched_actors:
                ep = actor.endpoint
                if ep is None:
                    continue
                dept_label = actor.department or (
                    "Administration"
                    if actor.category == ActorCategory.PRIVILEGED_ADMIN
                    else ("Engineering" if actor.category == ActorCategory.INTERNAL_DEVELOPER else "General")
                )
                dept_groups[dept_label].append(actor)
                os_total[ep.os_type] += 1
                role_total[actor.category] += 1
                sn = _subnet_24(ep.local_ip)
                if sn:
                    subnet_set.add(sn)
                if len(instances) < 150:
                    instances.append(
                        {
                            "instance_id": ep.hostname,
                            "ip_address": ep.local_ip,
                            "fqdn": f"{ep.hostname.lower()}.corp.local",
                            "os_type": ep.os_type,
                            "department": dept_label,
                            "category": actor.category.value,
                            "username": actor.username,
                            "subnet_cidr": sn,
                        }
                    )

            classifications: list[dict[str, Any]] = []
            for dept_name, members in sorted(dept_groups.items(), key=lambda kv: (-len(kv[1]), kv[0])):
                d_os: Counter[str] = Counter()
                d_subnets: Counter[str] = Counter()
                for m in members:
                    if m.endpoint is not None:
                        d_os[m.endpoint.os_type] += 1
                        dsn = _subnet_24(m.endpoint.local_ip)
                        if dsn:
                            d_subnets[dsn] += 1
                sorted_sns = [sn for sn, _ in d_subnets.most_common()]
                classifications.append(
                    {
                        "name": dept_name,
                        "count": len(members),
                        "kind": "department",
                        "subnet": sorted_sns[0] if sorted_sns else None,
                        "subnets": sorted_sns,
                        "os_mix": _format_os_mix(d_os),
                    }
                )

            role_breakdown = [
                {
                    "label": _CAT_ROLE_LABEL.get(cat, cat.value),
                    "category": cat.value,
                    "count": cnt,
                }
                for cat, cnt in role_total.most_common()
            ]
            sorted_all_subnets = sorted(subnet_set)
            internal_network = {
                "zone": comp.zone.value,
                "zone_cidr": z_cidr,
                "subnets": sorted_all_subnets[:16],
                "subnet_count": len(sorted_all_subnets),
            }
            os_breakdown = dict(os_total)
            primary_subnet = (comp.metadata or {}).get("subnet_cidr") or (
                sorted_all_subnets[0] if sorted_all_subnets else None
            )
        else:
            count = counts.get(comp.id, 1)
            comp_pool = pools.get(comp.id, [])
            group_counts: Counter[str] = Counter()
            group_subnets: dict[str, set[str]] = defaultdict(set)
            all_subnets: set[str] = set()
            instances = []

            for idx, pool_ep in enumerate(comp_pool):
                sub_role = _non_ws_sub_role(comp.type, idx, len(comp_pool))
                sn = _subnet_24(pool_ep.ip_address)
                if sn:
                    all_subnets.add(sn)
                    group_subnets[sub_role].add(sn)
                group_counts[sub_role] += 1
                if len(instances) < 24:
                    instances.append(
                        {
                            "instance_id": pool_ep.instance_id,
                            "ip_address": pool_ep.ip_address,
                            "fqdn": pool_ep.fqdn,
                            "sub_role": sub_role,
                            "subnet_cidr": sn,
                        }
                    )

            classifications = [
                {
                    "name": gname,
                    "count": gcnt,
                    "kind": "tier_role",
                    "subnet": sorted(group_subnets[gname])[0] if group_subnets[gname] else None,
                    "subnets": sorted(group_subnets[gname]),
                    "os_mix": None,
                }
                for gname, gcnt in group_counts.most_common()
            ]
            overflow = count - sum(int(c["count"]) for c in classifications)
            if overflow > 0 and classifications:
                classifications[0]["count"] = int(classifications[0]["count"]) + overflow
            sorted_all_subnets = sorted(all_subnets)
            internal_network = {
                "zone": comp.zone.value,
                "zone_cidr": z_cidr,
                "subnets": sorted_all_subnets[:16],
                "subnet_count": len(sorted_all_subnets),
            }
            role_breakdown = []
            os_breakdown = {}
            primary_subnet = (comp.metadata or {}).get("subnet_cidr") or (
                sorted_all_subnets[0] if sorted_all_subnets else None
            )

        rarity = "singleton" if count == 1 else ("ha_pair" if count == 2 else "scaled_fleet")
        by_component[comp.id] = {
            "count": count,
            "role": role,
            "wazuh_collection_role": classify_wazuh_collection_role(comp.type.value, comp.vendor),
            "rarity": rarity,
            "type": comp.type.value,
            "zone": comp.zone.value,
            "subnet_cidr": primary_subnet,
            "internal_network": internal_network,
            "classifications": classifications,
            "role_breakdown": role_breakdown,
            "os_breakdown": os_breakdown,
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
        sc_name = str(
            first.labels.get("scenario_name")
            or getattr(sc_meta, "name", None)
            or sc_id.replace("_", " ").title()
        )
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
            src_comp = str(ev.details.get("src_component") or "") or prev_comp or (
                "external" if ev.actor_category == ActorCategory.EXTERNAL_ATTACKER else (ev.hostname or "endpoint")
            )
            m_type = str(ev.details.get("movement_type") or ev.labels.get("movement_type") or "")
            if not m_type:
                if idx == 1:
                    m_type = "initial_access"
                elif tactic in ("Exfiltration", "Impact", "Collection"):
                    m_type = "objective_impact"
                elif tactic == "Defense Evasion":
                    m_type = "defense_evasion"
                elif src_comp == ev.dst_component or tactic in ("Privilege Escalation", "Credential Access"):
                    m_type = "vertical_escalation"
                else:
                    m_type = "horizontal_lateral"
            m_vec = str(ev.details.get("movement_vector") or ev.labels.get("movement_vector") or "")
            if not m_vec:
                parts: list[str] = []
                if ev.details.get("cve"):
                    parts.append(str(ev.details["cve"]))
                if ev.details.get("role_arn"):
                    parts.append(f"AssumeRole({ev.details['role_arn']})")
                elif ev.details.get("protocol"):
                    p_str = f"/{ev.details['dst_port']}" if ev.details.get("dst_port") else ""
                    parts.append(f"{ev.details['protocol']}{p_str}")
                elif ev.details.get("command_line"):
                    parts.append(str(ev.details["command_line"])[:60])
                elif ev.details.get("uri_path"):
                    parts.append(f"{ev.details.get('http_method', 'HTTP')} {ev.details['uri_path']}")
                else:
                    parts.append(f"{ev.action} ({tech or tactic})")
                m_vec = " via ".join(parts)

            steps.append(
                {
                    "step": idx,
                    "event_id": ev.event_id,
                    "timestamp": ev.timestamp.isoformat(),
                    "src_component": src_comp,
                    "dst_component": ev.dst_component,
                    "movement_type": m_type,
                    "movement_vector": m_vec,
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
                "is_custom": sc_id not in ATTACK_SCENARIOS,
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
    campaigns.sort(
        key=lambda c: (0 if c["is_custom"] else 1, _outcome_rank.get(c["campaign_outcome"], 3), c["start_time"])
    )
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
            chosen = matched if matched else eligible_ids[idx % max(1, len(eligible_ids)) :]
        else:
            chosen = []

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
