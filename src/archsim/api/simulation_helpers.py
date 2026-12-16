"""Fleet sizing and campaign storyboard builders for the ArchSim API."""

from __future__ import annotations

from typing import Any

from archsim.catalog import ATTACK_SCENARIOS
from archsim.models import ActorCategory, ArchitectureSpec, AssetType, PredictionResult, SecurityEvent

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
    ws_count = max(1, sum(1 for c in spec.components if c.type == AssetType.WORKSTATION))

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
        if comp.type == AssetType.WORKSTATION:
            base_ep = human_endpoints if human_endpoints > 0 else max(2, round(total_actors * 0.4))
            count = max(1, round(base_ep / ws_count))
        elif comp.type in (AssetType.KUBERNETES, AssetType.MICROSERVICE, AssetType.SERVERLESS):
            count = 1 if total_actors <= 35 else (3 if total_actors <= 120 else (6 if total_actors <= 400 else (16 if total_actors <= 1500 else min(120, max(24, round(total_actors / 80))))))
        elif comp.type in (AssetType.WEB_APP, AssetType.VM_SERVER):
            count = 1 if total_actors <= 35 else (2 if total_actors <= 120 else (4 if total_actors <= 400 else (12 if total_actors <= 1500 else min(100, max(20, round(total_actors / 100))))))
        elif comp.type in (
            AssetType.LOAD_BALANCER,
            AssetType.API_GATEWAY,
            AssetType.WAF,
            AssetType.FIREWALL,
            AssetType.VPN,
            AssetType.DNS,
            AssetType.BASTION,
            AssetType.CICD,
        ):
            count = 1 if total_actors <= 35 else (2 if total_actors <= 400 else (3 if total_actors <= 1500 else 4))
        elif comp.type in (AssetType.DATABASE, AssetType.CACHE, AssetType.DATA_WAREHOUSE):
            count = 1 if total_actors <= 35 else (2 if total_actors <= 400 else (4 if total_actors <= 1500 else 8))
        elif comp.type in (AssetType.OBJECT_STORAGE, AssetType.SECRETS_MANAGER, AssetType.ACTIVE_DIRECTORY):
            count = 1 if total_actors <= 120 else (2 if total_actors <= 1500 else 3)
        else:
            count = 1 if total_actors <= 1500 else 2

        by_component[comp.id] = {
            "count": count,
            "role": role,
            "type": comp.type.value,
            "zone": comp.zone.value,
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
        "http_path",
        "uri",
        "url",
        "sql_query",
        "query",
        "dns_query",
        "file_path",
        "target_resource",
        "rule_name",
        "reason",
    ):
        val = d.get(key)
        if val:
            return str(val)[:180]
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

        campaigns.append(
            {
                "campaign_id": cid,
                "scenario_id": sc_id,
                "scenario_name": sc_name,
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

    campaigns.sort(key=lambda c: c["start_time"])
    return campaigns
