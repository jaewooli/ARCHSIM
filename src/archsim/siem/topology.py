"""SIEM placement, network segmentation policy, and topology auto-provisioning."""

from __future__ import annotations

from typing import Any

from archsim.catalog import ASSET_CATALOG
from archsim.models import ArchitectureSpec, AssetType, InfraComponent, InfraEdge, NetworkZone
from archsim.parsers.base import enrich_architecture
from archsim.siem.wazuh_agent import classify_wazuh_collection_role


def build_siem_deployment_plan(
    spec: ArchitectureSpec,
    *,
    siem_vendor: str = "wazuh",
    target_component_id: str | None = None,
    lang: str = "ko",
) -> dict[str, Any]:
    """Analyze where the SIEM server lives, or recommend placement & firewall collection policies."""
    is_ko = lang == "ko"
    siem_comps = [c for c in spec.components if c.type == AssetType.SIEM]
    selected: InfraComponent | None = None
    if target_component_id:
        selected = next((c for c in spec.components if c.id == target_component_id), None)
    if selected is None and siem_comps:
        selected = siem_comps[0]

    has_siem = selected is not None
    siem_id = selected.id if selected else "secops_siem"
    siem_name = selected.name if selected else f"{siem_vendor.upper()} SIEM Manager"
    siem_zone = selected.zone.value if selected else NetworkZone.MANAGEMENT.value
    siem_exposure = selected.exposure if selected else "restricted"
    siem_ip = (selected.ip_address if selected and selected.ip_address else "10.50.0.10")
    resolved_vendor = (selected.vendor if selected and selected.vendor != "generic" else siem_vendor)

    agent_by_zone: dict[str, list[str]] = {}
    agentless_by_zone: dict[str, list[str]] = {}
    for comp in spec.components:
        if selected is not None and comp.id == selected.id:
            continue
        role = classify_wazuh_collection_role(comp.type.value, comp.vendor)
        if role == "siem_manager":
            continue
        z_key = comp.zone.value
        if role == "wazuh_agent":
            agent_by_zone.setdefault(z_key, []).append(comp.id)
        else:
            agentless_by_zone.setdefault(z_key, []).append(comp.id)

    policies: list[dict[str, Any]] = []
    for z_key, comp_ids in sorted(agent_by_zone.items()):
        policies.append(
            {
                "source_zone": z_key,
                "source_assets": comp_ids,
                "destination": siem_id,
                "destination_zone": siem_zone,
                "method": "wazuh_agent",
                "protocol": "TCP",
                "ports": [1515, 1514],
                "encryption": "TLS (1515 authd) + AES-256-CBC (1514 remoted)",
                "direction": "outbound_only",
                "rule_note": (
                    f"{z_key} 존 OS 호스트 → {siem_zone} SIEM 단방향 아웃바운드 허용 (인바운드 차단)"
                    if is_ko
                    else f"Allow outbound-only agent enrollment/stream from {z_key} to {siem_zone} SIEM"
                ),
            }
        )

    for z_key, comp_ids in sorted(agentless_by_zone.items()):
        is_cloud = z_key in ("cloud_control_plane", "data") or any(
            c.id in comp_ids and c.type in (AssetType.IAM, AssetType.IDP_SSO, AssetType.OBJECT_STORAGE, AssetType.CICD)
            for c in spec.components
        )
        policies.append(
            {
                "source_zone": z_key,
                "source_assets": comp_ids,
                "destination": f"archsim-log-collector → {siem_id}",
                "destination_zone": siem_zone,
                "method": "agentless_collector",
                "protocol": "HTTPS / Syslog" if is_cloud else "UDP/TCP Syslog",
                "ports": [443, 514] if is_cloud else [514],
                "encryption": "TLS 1.3 API Pull / Syslog-TLS" if is_cloud else "Internal Collector Relay → 1514 AES",
                "direction": "collector_pull_or_syslog",
                "rule_note": (
                    f"{z_key} 에이전트리스 장비/클라우드 → 관리망 Log Collector 수집 후 SIEM 전달"
                    if is_ko
                    else f"Collect agentless telemetry from {z_key} via management Log Collector to SIEM"
                ),
            }
        )

    policies.append(
        {
            "source_zone": "internet",
            "source_assets": ["0.0.0.0/0"],
            "destination": siem_id,
            "destination_zone": siem_zone,
            "method": "deny_policy",
            "protocol": "ANY",
            "ports": [],
            "encryption": "DENY",
            "direction": "inbound_blocked",
            "rule_note": (
                "인터넷에서 SIEM 관리망(1514/1515/55000/8443) 직접 인바운드 접근 전면 차단 (VPN/Bastion 경유만 허용)"
                if is_ko
                else "Deny all direct internet inbound access to SIEM management ports (VPN/Bastion only)"
            ),
        }
    )

    rationale = (
        (
            f"기존 토폴로지의 '{siem_id}'({siem_zone}, {siem_ip})가 SIEM Manager(#000)로 지정되어 있습니다."
            if has_siem
            else f"현재 토폴로지에 SIEM 서버가 없습니다. 실제 보안 아키텍처 원칙에 따라 격리된 관리망('{siem_zone}', exposure='restricted', {siem_ip})에 '{siem_id}'를 배치하고, 각 존에서 단방향 아웃바운드(1514/1515) 및 Collector(514/443)로만 로그를 수집하는 구성을 권장합니다."
        )
        if is_ko
        else (
            f"Existing topology component '{siem_id}' ({siem_zone}, {siem_ip}) is designated as SIEM Manager (#000)."
            if has_siem
            else f"No SIEM server exists in this topology. Recommended: place '{siem_id}' inside an isolated '{siem_zone}' zone (exposure='restricted', {siem_ip}) with outbound-only 1514/1515 agent collection and collector relay (514/443) for agentless assets."
        )
    )

    return {
        "has_siem_in_topology": has_siem,
        "available_siem_candidates": [
            {"id": c.id, "name": c.name, "type": c.type.value, "zone": c.zone.value, "ip": c.ip_address or ""}
            for c in spec.components
            if c.type in (AssetType.SIEM, AssetType.VM_SERVER, AssetType.KUBERNETES)
        ],
        "siem_server": {
            "id": siem_id,
            "name": siem_name,
            "vendor": resolved_vendor,
            "zone": siem_zone,
            "exposure": siem_exposure,
            "ip_address": siem_ip,
            "agent_id": "000",
        },
        "summary": {
            "os_agent_components": sum(len(v) for v in agent_by_zone.values()),
            "agentless_components": sum(len(v) for v in agentless_by_zone.values()),
            "policy_count": len(policies),
        },
        "rationale": rationale,
        "network_policies": policies,
    }


def ensure_siem_in_topology(
    spec: ArchitectureSpec,
    *,
    siem_vendor: str = "wazuh",
    siem_id: str = "secops_siem",
) -> tuple[ArchitectureSpec, bool]:
    """Ensure a restricted management-zone SIEM server and realistic collection edges exist in spec."""
    out = spec.model_copy(deep=True)
    existing_siem = next((c for c in out.components if c.type == AssetType.SIEM), None)
    added = False
    if existing_siem is None:
        existing_ids = {c.id for c in out.components}
        cid = siem_id
        i = 2
        while cid in existing_ids:
            cid = f"{siem_id}_{i}"
            i += 1
        meta = ASSET_CATALOG[AssetType.SIEM]
        existing_siem = InfraComponent(
            id=cid,
            name=f"{siem_vendor.title()} SIEM Manager",
            type=AssetType.SIEM,
            zone=NetworkZone.MANAGEMENT,
            vendor=siem_vendor,
            exposure="restricted",
            criticality="tier1_critical",
            ip_address="10.50.0.10",
            log_sources=list(meta.log_sources),
            metadata={"siem_role": "manager", "wazuh_agent_id": "000"},
        )
        out.components.append(existing_siem)
        added = True

    existing_pairs = {(e.source, e.target) for e in out.edges}
    # Add representative collection edges (one per active zone/role) so graph stays readable
    connected_zones: set[tuple[str, str]] = set()
    for comp in out.components:
        if comp.id == existing_siem.id:
            continue
        role = classify_wazuh_collection_role(comp.type.value, comp.vendor)
        if role == "siem_manager":
            continue
        z_role = (comp.zone.value, role)
        if z_role in connected_zones:
            continue
        connected_zones.add(z_role)
        if (comp.id, existing_siem.id) not in existing_pairs:
            ports = [1514, 1515] if role == "wazuh_agent" else [514, 443]
            proto = "tls" if role == "wazuh_agent" else "syslog"
            out.edges.append(
                InfraEdge(
                    source=comp.id,
                    target=existing_siem.id,
                    protocol=proto,
                    allowed_ports=ports,
                    description="SIEM telemetry ingestion",
                )
            )
            existing_pairs.add((comp.id, existing_siem.id))

    return enrich_architecture(out), added
