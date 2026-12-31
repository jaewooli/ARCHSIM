from __future__ import annotations

import hashlib
import re
from typing import Literal

from archsim.catalog import ASSET_CATALOG, ASSET_INTERNAL_PROFILES
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    NetworkZone,
)

ZONE_SUBNET_PREFIX: dict[NetworkZone, str] = {
    NetworkZone.DMZ: "10.10",
    NetworkZone.CORPORATE: "10.20",
    NetworkZone.PRIVATE_APP: "10.30",
    NetworkZone.DATA: "10.40",
    NetworkZone.MANAGEMENT: "10.50",
    NetworkZone.CLOUD_CONTROL_PLANE: "10.60",
    NetworkZone.INTERNET: "198.51.100",
}

_INTERNET_TEST_NETS = ("198.51.100", "203.0.113", "192.0.2")


def _slugify(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")
    return slug or "node"


def _rfc1035_label(raw: str, max_len: int = 63, force_hash: str | None = None) -> str:
    slug = _slugify(raw)
    if force_hash:
        suffix = f"-{force_hash}"
        head = slug[: max(1, max_len - len(suffix))].strip("-") or "node"
        return f"{head}{suffix}"
    if len(slug) <= max_len:
        return slug
    h = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:6]
    head = slug[: max(1, max_len - 7)].strip("-") or "node"
    return f"{head}-{h}"


def _assign_component_ip(comp: InfraComponent, used_ips: set[str]) -> str:
    prefix = ZONE_SUBNET_PREFIX.get(comp.zone, "10.30")
    digest = hashlib.sha256(f"{comp.id}:{comp.type.value}:{comp.zone.value}".encode()).digest()
    if comp.zone == NetworkZone.INTERNET or prefix.count(".") == 2:
        net_idx = 0
        host = (digest[0] % 240) + 10
        candidate = f"{_INTERNET_TEST_NETS[net_idx]}.{host}"
        attempts = 0
        while candidate in used_ips and attempts < 800:
            host += 1
            if host > 249:
                host = 10
                net_idx = (net_idx + 1) % len(_INTERNET_TEST_NETS)
            candidate = f"{_INTERNET_TEST_NETS[net_idx]}.{host}"
            attempts += 1
        used_ips.add(candidate)
        return candidate

    third = (digest[0] % 250) + 1
    fourth = (digest[1] % 240) + 10

    candidate = f"{prefix}.{third}.{fourth}"
    while candidate in used_ips:
        fourth += 1
        if fourth > 249:
            fourth = 10
            third = (third % 250) + 1
        candidate = f"{prefix}.{third}.{fourth}"

    used_ips.add(candidate)
    return candidate


def _assign_component_fqdn(comp: InfraComponent, default_env: str, used_fqdns: set[str] | None = None) -> str:
    comp_slug = _rfc1035_label(comp.id)
    env_slug = _rfc1035_label(comp.tags.get("env") or default_env)
    zone_slug = comp.zone.value.replace("_", "-")
    fqdn = f"{comp_slug}.{env_slug}.{zone_slug}.corp.example.com"
    if used_fqdns is not None and fqdn in used_fqdns:
        h = hashlib.sha256(f"{comp.id}:{len(used_fqdns)}".encode()).hexdigest()[:6]
        comp_slug = _rfc1035_label(comp.id, force_hash=h)
        fqdn = f"{comp_slug}.{env_slug}.{zone_slug}.corp.example.com"
    if used_fqdns is not None:
        used_fqdns.add(fqdn)
    return fqdn


def enrich_component(component: InfraComponent) -> InfraComponent:
    """Ensure a component has sane default log sources, vendor, and internal architecture metadata."""
    from archsim.siem.wazuh_agent import MANAGED_AGENTLESS_VENDORS

    meta = ASSET_CATALOG.get(component.type)
    if meta:
        if not component.log_sources:
            component.log_sources = list(meta.log_sources)
        if not component.vendor or component.vendor == "generic":
            component.vendor = meta.default_vendor
    prof = ASSET_INTERNAL_PROFILES.get(component.type)
    if prof:
        v_low = (component.vendor or "").strip().lower()
        if "hosting_model" not in component.metadata:
            component.metadata["hosting_model"] = (
                "managed_saas" if v_low in MANAGED_AGENTLESS_VENDORS else prof.hosting_model
            )
        elif v_low in MANAGED_AGENTLESS_VENDORS and component.metadata.get("hosting_model") == "dedicated_server":
            component.metadata["hosting_model"] = "managed_saas"
        if "running_services" not in component.metadata:
            component.metadata["running_services"] = list(prof.running_services)
        if "internal_architecture" not in component.metadata:
            component.metadata["internal_architecture"] = prof.internal_architecture
        if "security_role" not in component.metadata:
            component.metadata["security_role"] = prof.security_role
    return component


def _auto_heal_and_infer_edges(spec: ArchitectureSpec) -> None:
    comp_by_id = {c.id: c for c in spec.components}
    valid_edges: list[InfraEdge] = []
    seen_pairs: set[tuple[str, str]] = set()
    connected_ids: set[str] = set()

    for edge in spec.edges:
        if edge.source == edge.target:
            spec.warnings.append(f"Removed self-loop edge on '{edge.source}'.")
            continue
        if edge.source not in comp_by_id or edge.target not in comp_by_id:
            spec.warnings.append(
                f"Removed dangling edge '{edge.source} -> {edge.target}' referencing unknown component."
            )
            continue
        pair = (edge.source, edge.target)
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)
        valid_edges.append(edge)
        connected_ids.add(edge.source)
        connected_ids.add(edge.target)

    by_type: dict[AssetType, list[InfraComponent]] = {}
    for c in spec.components:
        by_type.setdefault(c.type, []).append(c)

    def _add_edge(
        src_id: str,
        dst_id: str,
        protocol: str,
        desc: str,
        *,
        edge_type: Literal["network", "identity_trust"] = "network",
        allowed_ports: list[int] | None = None,
    ) -> None:
        if src_id == dst_id or (src_id, dst_id) in seen_pairs:
            return
        seen_pairs.add((src_id, dst_id))
        valid_edges.append(
            InfraEdge(
                source=src_id,
                target=dst_id,
                protocol=protocol,
                edge_type=edge_type,
                allowed_ports=list(allowed_ports or []),
                description=desc,
            )
        )
        connected_ids.add(src_id)
        connected_ids.add(dst_id)

    def _first_of(types: tuple[AssetType, ...]) -> list[InfraComponent]:
        for t in types:
            if t in by_type:
                return by_type[t]
        return []

    edge_front = by_type.get(AssetType.WAF, []) + by_type.get(AssetType.CDN, []) + by_type.get(AssetType.FIREWALL, [])
    dmz_targets = by_type.get(AssetType.LOAD_BALANCER, []) + by_type.get(AssetType.API_GATEWAY, [])
    if not dmz_targets:
        dmz_targets = by_type.get(AssetType.WEB_APP, [])
    for src in edge_front:
        for dst in dmz_targets:
            if dst.id not in connected_ids or src.id not in connected_ids:
                _add_edge(src.id, dst.id, "https", "Auto-inferred perimeter edge traffic", allowed_ports=[443])

    app_workloads = (
        by_type.get(AssetType.KUBERNETES, [])
        + by_type.get(AssetType.WEB_APP, [])
        + by_type.get(AssetType.MICROSERVICE, [])
        + by_type.get(AssetType.VM_SERVER, [])
        + by_type.get(AssetType.SERVERLESS, [])
    )
    for src in by_type.get(AssetType.LOAD_BALANCER, []) + by_type.get(AssetType.API_GATEWAY, []):
        if src.id not in connected_ids or not any(e.source == src.id for e in valid_edges):
            for dst in app_workloads[:2]:
                _add_edge(src.id, dst.id, "https", "Auto-inferred ingress to application tier", allowed_ports=[443])

    primary_app = app_workloads[0] if app_workloads else None
    if primary_app:
        for dst in by_type.get(AssetType.DATABASE, []):
            if dst.id not in connected_ids:
                _add_edge(primary_app.id, dst.id, "tcp/5432", "Auto-inferred app to database", allowed_ports=[5432])
        for dst in by_type.get(AssetType.CACHE, []):
            if dst.id not in connected_ids:
                _add_edge(primary_app.id, dst.id, "tcp/6379", "Auto-inferred app to cache", allowed_ports=[6379])
        for dst in by_type.get(AssetType.OBJECT_STORAGE, []):
            if dst.id not in connected_ids:
                _add_edge(primary_app.id, dst.id, "https", "Auto-inferred app to object storage", allowed_ports=[443])
        for dst in by_type.get(AssetType.SECRETS_MANAGER, []):
            if dst.id not in connected_ids:
                _add_edge(primary_app.id, dst.id, "https", "Auto-inferred app to secrets manager", allowed_ports=[8200])
        for dst in by_type.get(AssetType.DATA_WAREHOUSE, []):
            if dst.id not in connected_ids:
                _add_edge(primary_app.id, dst.id, "https", "Auto-inferred app to data warehouse", allowed_ports=[443])

    bastions = by_type.get(AssetType.BASTION, [])
    for vpn in by_type.get(AssetType.VPN, []):
        if vpn.id not in connected_ids:
            targets = bastions or app_workloads[:1]
            for dst in targets:
                if dst.type == AssetType.BASTION:
                    _add_edge(vpn.id, dst.id, "ssh", "Auto-inferred VPN to bastion host", allowed_ports=[22])
                else:
                    _add_edge(vpn.id, dst.id, "https", "Auto-inferred VPN to internal app", allowed_ports=[443])
    for bastion in bastions:
        if bastion.id not in connected_ids and primary_app:
            if primary_app.type == AssetType.KUBERNETES:
                _add_edge(bastion.id, primary_app.id, "https", "Auto-inferred bastion kubectl API access", allowed_ports=[443])
            else:
                _add_edge(bastion.id, primary_app.id, "ssh", "Auto-inferred bastion admin access", allowed_ports=[22])
    for cicd in by_type.get(AssetType.CICD, []):
        if cicd.id not in connected_ids and primary_app:
            _add_edge(cicd.id, primary_app.id, "https", "Auto-inferred CI/CD deployment", allowed_ports=[443])
    cicds = by_type.get(AssetType.CICD, [])
    for repo in by_type.get(AssetType.GIT_REPO, []):
        if repo.id not in connected_ids:
            repo_dst = cicds[0] if cicds else primary_app
            if repo_dst is not None:
                _add_edge(repo.id, repo_dst.id, "https", "Auto-inferred Git repo to CI/CD", allowed_ports=[443])
    for reg in by_type.get(AssetType.CONTAINER_REGISTRY, []):
        if reg.id not in connected_ids:
            reg_src = cicds[0] if cicds else primary_app
            if reg_src is not None:
                _add_edge(reg_src.id, reg.id, "https", "Auto-inferred container image registry", allowed_ports=[443])

    workstations = by_type.get(AssetType.WORKSTATION, [])
    edrs = by_type.get(AssetType.EDR, [])
    for email_gw in by_type.get(AssetType.EMAIL_GATEWAY, []):
        if email_gw.id not in connected_ids and workstations:
            _add_edge(
                workstations[0].id,
                email_gw.id,
                "https",
                "Auto-inferred HTTPS/IMAPS mail client access",
                allowed_ports=[443],
            )
    for ws in workstations:
        for edr in edrs:
            if ws.id not in connected_ids or edr.id not in connected_ids:
                _add_edge(ws.id, edr.id, "https", "Auto-inferred EDR telemetry agent", allowed_ports=[443])
        if ws.id not in connected_ids:
            for idp in _first_of((AssetType.IDP_SSO, AssetType.ACTIVE_DIRECTORY)):
                if idp.type == AssetType.ACTIVE_DIRECTORY:
                    _add_edge(
                        ws.id,
                        idp.id,
                        "kerberos/ldap",
                        "Auto-inferred corporate AD Kerberos/LDAP trust",
                        edge_type="identity_trust",
                        allowed_ports=[88, 389, 636],
                    )
                else:
                    _add_edge(ws.id, idp.id, "https", "Auto-inferred corporate SSO login", allowed_ports=[443])
        if ws.id not in connected_ids:
            for vpn in by_type.get(AssetType.VPN, [])[:1]:
                _add_edge(ws.id, vpn.id, "https", "Auto-inferred corporate VPN access", allowed_ports=[443])
        if ws.id not in connected_ids:
            for siem in by_type.get(AssetType.SIEM, [])[:1]:
                _add_edge(ws.id, siem.id, "https", "Auto-inferred endpoint telemetry to SIEM", allowed_ports=[1514])
    for idp in by_type.get(AssetType.IDP_SSO, []) + by_type.get(AssetType.ACTIVE_DIRECTORY, []):
        if idp.id not in connected_ids:
            iam_targets = by_type.get(AssetType.IAM, []) or app_workloads[:1]
            for dst in iam_targets:
                _add_edge(
                    idp.id,
                    dst.id,
                    "saml/oidc",
                    "Auto-inferred identity federation",
                    edge_type="identity_trust",
                    allowed_ports=[443],
                )

    for dns in by_type.get(AssetType.DNS, []):
        if dns.id not in connected_ids:
            dns_clients = workstations[:1] or ([primary_app] if primary_app else [])
            for src in dns_clients:
                _add_edge(src.id, dns.id, "udp/53", "Auto-inferred DNS resolution", allowed_ports=[53])
    for dlp in by_type.get(AssetType.DLP, []):
        if dlp.id not in connected_ids:
            dlp_sources = workstations[:1] or by_type.get(AssetType.EMAIL_GATEWAY, [])[:1] or ([primary_app] if primary_app else [])
            for src in dlp_sources:
                _add_edge(src.id, dlp.id, "https", "Auto-inferred DLP inspection", allowed_ports=[443])

    for siem in by_type.get(AssetType.SIEM, []):
        has_incoming = any(e.target == siem.id for e in valid_edges)
        if siem.id not in connected_ids or not has_incoming:
            feeders = edrs[:1] or ([primary_app] if primary_app else []) or edge_front[:1] or by_type.get(AssetType.IAM, [])[:1]
            for src in feeders:
                _add_edge(src.id, siem.id, "https", "Auto-inferred SIEM log ingestion", allowed_ports=[1514])

    spec.edges = valid_edges


_CORP_WORKSTATION_TRIGGERS: tuple[AssetType, ...] = (
    AssetType.EDR,
    AssetType.VPN,
    AssetType.IDP_SSO,
    AssetType.ACTIVE_DIRECTORY,
    AssetType.EMAIL_GATEWAY,
    AssetType.DLP,
)


def enrich_architecture(spec: ArchitectureSpec, *, infer_workstation: bool = True) -> ArchitectureSpec:
    """Normalize components, assign fixed IPs/FQDNs, infer implicit assets, and aggregate log sources."""
    if not spec.environments:
        spec.environments = ["production"]
    default_env = spec.environments[0]

    seen_ids: set[str] = set()
    normalized: list[InfraComponent] = []
    for comp in spec.components:
        cid = comp.id
        idx = 2
        while cid in seen_ids:
            cid = f"{comp.id}_{idx}"
            idx += 1
        comp.id = cid
        seen_ids.add(cid)
        normalized.append(enrich_component(comp))

    types_present = {c.type for c in normalized}
    if infer_workstation and AssetType.WORKSTATION not in types_present:
        trigger_type = next((t for t in _CORP_WORKSTATION_TRIGGERS if t in types_present), None)
        if trigger_type is not None:
            trigger_comp = next(c for c in normalized if c.type == trigger_type)
            ws_vendor = trigger_comp.vendor if trigger_type == AssetType.EDR else "os_native"
            ws_name = (
                "Corporate Employee Workstations (EDR-Managed)"
                if trigger_type == AssetType.EDR
                else "Corporate Employee Workstations"
            )
            ws_id = "corporate_workstations"
            ws_idx = 2
            while ws_id in seen_ids:
                ws_id = f"corporate_workstations_{ws_idx}"
                ws_idx += 1
            seen_ids.add(ws_id)
            ws = enrich_component(
                InfraComponent(
                    id=ws_id,
                    name=ws_name,
                    type=AssetType.WORKSTATION,
                    zone=ASSET_CATALOG[AssetType.WORKSTATION].default_zone,
                    vendor=ws_vendor,
                    exposure="internal",
                    metadata={"inferred_from": trigger_comp.id},
                )
            )
            normalized.append(ws)
            spec.warnings.append(
                f"Inferred '{ws.id}' automatically because {trigger_type.value} component '{trigger_comp.id}' was defined."
            )

    used_ips: set[str] = {c.ip_address for c in normalized if c.ip_address}
    used_fqdns: set[str] = {c.fqdn for c in normalized if c.fqdn}
    _tier0_types = {
        AssetType.DATABASE,
        AssetType.DATA_WAREHOUSE,
        AssetType.SECRETS_MANAGER,
        AssetType.ACTIVE_DIRECTORY,
        AssetType.IAM,
        AssetType.OBJECT_STORAGE,
    }
    _tier1_types = {
        AssetType.KUBERNETES,
        AssetType.IDP_SSO,
        AssetType.WEB_APP,
        AssetType.API_GATEWAY,
        AssetType.CICD,
        AssetType.VPN,
        AssetType.BASTION,
        AssetType.EDR,
        AssetType.SIEM,
    }
    for comp in normalized:
        if not comp.ip_address:
            comp.ip_address = _assign_component_ip(comp, used_ips)
        if not comp.fqdn:
            comp.fqdn = _assign_component_fqdn(comp, default_env, used_fqdns)
        if comp.criticality is None:
            if (
                comp.type in _tier0_types
                or comp.tags.get("pii", "").lower() == "true"
                or comp.tags.get("crown_jewel", "").lower() == "true"
                or comp.tags.get("tier") == "0"
            ):
                comp.criticality = "tier0_crown_jewel"
            elif comp.type in _tier1_types:
                comp.criticality = "tier1_critical"
            else:
                comp.criticality = "tier2_standard"
        sec_risks = comp.metadata.get("security_risks")
        if isinstance(sec_risks, list):
            for risk in sec_risks:
                if risk == "privileged" and "privileged_container" not in comp.vulnerabilities:
                    comp.vulnerabilities.append("privileged_container")
                elif risk == "docker_sock" and "docker_sock_mount" not in comp.vulnerabilities:
                    comp.vulnerabilities.append("docker_sock_mount")

    spec.components = normalized
    _auto_heal_and_infer_edges(spec)

    log_sources: set[LogSourceType] = set()
    for comp in spec.components:
        log_sources.update(comp.log_sources)
    spec.detected_log_sources = sorted(log_sources, key=lambda x: x.value)
    return spec
