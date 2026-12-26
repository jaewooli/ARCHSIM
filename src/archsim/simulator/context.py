"""Topology-aware resolution context with scale-aware instance pools for simulation events."""

from __future__ import annotations

import hashlib
import ipaddress
import random
from typing import Any, NamedTuple

from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    MockActor,
)


class InstanceEndpoint(NamedTuple):
    """Concrete provisioned instance belonging to a logical InfraComponent."""

    instance_id: str
    ip_address: str
    fqdn: str | None


def compute_component_fleet_counts(
    spec: ArchitectureSpec,
    total_actors: int,
    *,
    human_endpoints: int = 0,
) -> dict[str, int]:
    """Single source of truth for scale-aware provisioned instance counts per logical component."""
    actors = max(1, total_actors)
    ws_count = max(1, sum(1 for c in spec.components if c.type == AssetType.WORKSTATION))
    counts: dict[str, int] = {}

    for comp in spec.components:
        if comp.type == AssetType.WORKSTATION:
            base_ep = human_endpoints if human_endpoints > 0 else max(2, round(actors * 0.4))
            count = max(1, round(base_ep / ws_count))
        elif comp.type in (AssetType.KUBERNETES, AssetType.MICROSERVICE, AssetType.SERVERLESS):
            if actors <= 35:
                count = 1
            elif actors <= 120:
                count = 3
            elif actors <= 400:
                count = 6
            elif actors <= 1500:
                count = 16
            else:
                count = min(120, max(24, round(actors / 80)))
        elif comp.type in (AssetType.WEB_APP, AssetType.VM_SERVER):
            if actors <= 35:
                count = 1
            elif actors <= 120:
                count = 2
            elif actors <= 400:
                count = 4
            elif actors <= 1500:
                count = 12
            else:
                count = min(100, max(20, round(actors / 100)))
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
            count = 1 if actors <= 35 else (2 if actors <= 400 else (3 if actors <= 1500 else 4))
        elif comp.type in (AssetType.DATABASE, AssetType.CACHE, AssetType.DATA_WAREHOUSE):
            count = 1 if actors <= 35 else (2 if actors <= 400 else (4 if actors <= 1500 else 8))
        elif comp.type in (AssetType.OBJECT_STORAGE, AssetType.SECRETS_MANAGER, AssetType.ACTIVE_DIRECTORY):
            count = 1 if actors <= 120 else (2 if actors <= 1500 else 3)
        else:
            count = 1 if actors <= 1500 else 2
        counts[comp.id] = count
    return counts


def _build_instance_pools(
    spec: ArchitectureSpec,
    fleet_counts: dict[str, int],
    corporate_domain: str | None,
) -> tuple[dict[str, list[InstanceEndpoint]], dict[tuple[str, str], InstanceEndpoint]]:
    """Allocate deterministic, collision-free IP/hostname/FQDN pools for every scaled component."""
    reserved_ips: set[str] = {c.ip_address for c in spec.components if c.ip_address}
    pools: dict[str, list[InstanceEndpoint]] = {}
    ip_lookup: dict[tuple[str, str], InstanceEndpoint] = {}

    for comp in spec.components:
        base_ip = comp.ip_address or "10.30.0.10"
        base_fqdn = comp.fqdn
        if (
            base_fqdn
            and corporate_domain
            and corporate_domain != "corp.example.com"
            and base_fqdn.endswith(".corp.example.com")
        ):
            base_fqdn = base_fqdn[: -len(".corp.example.com")] + f".{corporate_domain}"

        # Cap concrete non-workstation IP pool allocation at 64 IPs per component for O(1) setup
        raw_count = fleet_counts.get(comp.id, 1)
        pool_size = 1 if comp.type == AssetType.WORKSTATION else max(1, min(64, raw_count))

        primary = InstanceEndpoint(
            instance_id=f"{comp.id}-01",
            ip_address=base_ip,
            fqdn=base_fqdn,
        )
        comp_pool = [primary]
        ip_lookup[(comp.id, base_ip)] = primary

        if pool_size > 1:
            try:
                base_addr = ipaddress.IPv4Address(base_ip)
            except ipaddress.AddressValueError:
                base_addr = ipaddress.IPv4Address("10.30.0.10")

            fqdn_suffix = ""
            if base_fqdn and "." in base_fqdn:
                _, fqdn_suffix = base_fqdn.split(".", 1)

            offset = 1
            for idx in range(2, pool_size + 1):
                # Find next unused valid host IP in the same /16
                cand_ip = base_ip
                for _ in range(512):
                    cand_int = int(base_addr) + offset
                    offset += 1
                    last_octet = cand_int & 0xFF
                    if last_octet in (0, 255):
                        continue
                    cand_str = str(ipaddress.IPv4Address(cand_int))
                    if cand_str not in reserved_ips:
                        reserved_ips.add(cand_str)
                        cand_ip = cand_str
                        break
                inst_id = f"{comp.id}-{idx:02d}"
                inst_fqdn = f"{inst_id}.{fqdn_suffix}" if fqdn_suffix else base_fqdn
                ep = InstanceEndpoint(instance_id=inst_id, ip_address=cand_ip, fqdn=inst_fqdn)
                comp_pool.append(ep)
                ip_lookup[(comp.id, cand_ip)] = ep

        pools[comp.id] = comp_pool

    return pools, ip_lookup


class TopologyContext:
    """Indexes architecture components, scale-aware instance pools, edges, environments, and tags."""

    def __init__(
        self,
        spec: ArchitectureSpec,
        corporate_domain: str | None = None,
        *,
        total_actors: int | None = None,
        human_endpoints: int = 0,
    ) -> None:
        self.spec = spec
        self.corporate_domain = corporate_domain
        self.by_id: dict[str, InfraComponent] = {c.id: c for c in spec.components}
        self.by_log_source: dict[LogSourceType, list[InfraComponent]] = {}
        for comp in spec.components:
            for ls in comp.log_sources:
                self.by_log_source.setdefault(ls, []).append(comp)

        self.outgoing_edges: dict[str, list[InfraEdge]] = {}
        self.incoming_edges: dict[str, list[InfraEdge]] = {}
        for edge in spec.edges:
            if edge.source in self.by_id and edge.target in self.by_id:
                self.outgoing_edges.setdefault(edge.source, []).append(edge)
                self.incoming_edges.setdefault(edge.target, []).append(edge)

        self.fleet_counts: dict[str, int] = (
            compute_component_fleet_counts(spec, total_actors, human_endpoints=human_endpoints)
            if total_actors is not None
            else {c.id: 1 for c in spec.components}
        )
        self.instance_pools, self._ip_lookup = _build_instance_pools(
            spec,
            self.fleet_counts,
            corporate_domain,
        )

    def default_env(self) -> str:
        return self.spec.environments[0] if self.spec.environments else "production"

    def has_any_asset_type(self, asset_types: tuple[AssetType, ...]) -> bool:
        return any(comp.type in asset_types for comp in self.spec.components)

    def has_any_log_source(self, source: LogSourceType) -> bool:
        return bool(self.by_log_source.get(source))

    def pick_instance(
        self,
        comp: InfraComponent,
        rng: random.Random | None = None,
        affinity_key: str | None = None,
    ) -> InstanceEndpoint:
        """Select a concrete provisioned instance from `comp`'s scale-aware pool."""
        pool = self.instance_pools.get(comp.id)
        if not pool:
            return InstanceEndpoint(f"{comp.id}-01", comp.ip_address or "10.30.0.10", comp.fqdn)
        if len(pool) == 1:
            return pool[0]
        if rng is not None:
            return rng.choice(pool)
        if affinity_key:
            idx = int(hashlib.sha256(f"{comp.id}:{affinity_key}".encode()).hexdigest()[:8], 16) % len(pool)
            return pool[idx]
        return pool[0]

    def component_context_details(
        self,
        comp: InfraComponent | None,
        resolved_ip: str | None = None,
    ) -> dict[str, Any]:
        """Build environment, FQDN, instance hostname, fleet size, and tag metadata."""
        env = (comp.tags.get("env") if comp else None) or self.default_env()
        ctx_details: dict[str, Any] = {"environment": env}
        if comp is not None:
            ep = self._ip_lookup.get((comp.id, resolved_ip)) if resolved_ip else None
            fqdn = ep.fqdn if ep is not None else comp.fqdn
            if fqdn:
                if (
                    self.corporate_domain
                    and self.corporate_domain != "corp.example.com"
                    and fqdn.endswith(".corp.example.com")
                ):
                    fqdn = fqdn[: -len(".corp.example.com")] + f".{self.corporate_domain}"
                ctx_details["dst_fqdn"] = fqdn
            if ep is not None:
                ctx_details["dst_instance"] = ep.instance_id
            fleet_sz = self.fleet_counts.get(comp.id, 1)
            if fleet_sz > 1:
                ctx_details["fleet_size"] = fleet_sz
            if comp.criticality:
                ctx_details["asset_criticality"] = comp.criticality
                if comp.criticality == "tier0_crown_jewel":
                    ctx_details["is_crown_jewel"] = True
            if comp.tags:
                ctx_details["component_tags"] = dict(comp.tags)
        return ctx_details

    def resolve_target(
        self,
        source: LogSourceType,
        actor: MockActor,
        rng: random.Random,
    ) -> tuple[InfraComponent | None, str, str, str]:
        """Resolve (component, vendor, dst_component_id, dst_ip) using actor targets, edges & instance pools."""
        target_ids = list(actor.behavior.target_components)

        candidates = [
            self.by_id[cid]
            for cid in target_ids
            if cid in self.by_id and source in self.by_id[cid].log_sources
        ]

        if not candidates:
            seen_ids: set[str] = set()
            for cid in target_ids:
                for edge in self.outgoing_edges.get(cid, []):
                    target_comp = self.by_id.get(edge.target)
                    if target_comp and source in target_comp.log_sources and target_comp.id not in seen_ids:
                        candidates.append(target_comp)
                        seen_ids.add(target_comp.id)

        if not candidates:
            candidates = list(self.by_log_source.get(source, []))

        _pref_map: dict[LogSourceType, tuple[AssetType, ...]] = {
            LogSourceType.IAM_AUDIT: (AssetType.IAM, AssetType.ACTIVE_DIRECTORY, AssetType.SECRETS_MANAGER),
            LogSourceType.EDR_PROCESS: (AssetType.WORKSTATION, AssetType.EDR),
            LogSourceType.EDR_FILE: (AssetType.WORKSTATION, AssetType.EDR, AssetType.DLP),
            LogSourceType.EDR_DNS: (AssetType.WORKSTATION, AssetType.EDR),
            LogSourceType.EDR_NETWORK: (AssetType.WORKSTATION, AssetType.EDR),
        }
        pref_types = _pref_map.get(source)
        if pref_types:
            all_for_src = list(self.by_log_source.get(source, []))
            dlp_cands = [c for c in all_for_src if c.type == AssetType.DLP] if source == LogSourceType.EDR_FILE else []
            if dlp_cands and rng.random() < 0.15:
                candidates = dlp_cands
            else:
                for ptype in pref_types:
                    in_cands = [c for c in candidates if c.type == ptype]
                    if in_cands:
                        candidates = in_cands
                        break
                    in_all = [c for c in all_for_src if c.type == ptype]
                    if in_all:
                        candidates = in_all
                        break

        if candidates:
            comp = rng.choice(candidates)
            ep = self.pick_instance(comp, rng=rng)
            return comp, comp.vendor, comp.id, ep.ip_address

        if self.spec.components:
            comp = next((self.by_id[cid] for cid in target_ids if cid in self.by_id), self.spec.components[0])
            ep = self.pick_instance(comp, rng=rng)
            return comp, comp.vendor, comp.id, ep.ip_address

        if actor.endpoint and source.value.startswith("edr_"):
            return None, actor.endpoint.edr_vendor, "core_infra", actor.endpoint.local_ip

        return None, "generic_sensor", "core_infra", "10.30.0.10"

    def resolve_threat_target(
        self,
        source: LogSourceType,
        fallback_vendor: str,
        fallback_comp: str,
        fallback_ip: str,
        preferred_asset_types: tuple[AssetType, ...] = (),
        affinity_key: str | None = None,
    ) -> tuple[InfraComponent | None, str, str, str]:
        """Resolve an internal threat target component & scale-aware instance IP."""
        candidates = self.by_log_source.get(source, [])
        chosen: InfraComponent | None = None
        if candidates:
            for asset_type in preferred_asset_types:
                typed = [comp for comp in candidates if comp.type == asset_type]
                if typed:
                    chosen = next((c for c in typed if c.id == fallback_comp), typed[0])
                    break
            if chosen is None:
                exact = self.by_id.get(fallback_comp)
                if exact is not None and source in exact.log_sources:
                    chosen = exact
                else:
                    chosen = next((c for c in candidates if c.vendor == fallback_vendor), candidates[0])
        else:
            exact = self.by_id.get(fallback_comp)
            if exact is not None and source in exact.log_sources:
                chosen = exact

        if chosen is not None:
            ep = self.pick_instance(chosen, affinity_key=affinity_key)
            return chosen, chosen.vendor, chosen.id, ep.ip_address

        return None, fallback_vendor, fallback_comp, fallback_ip

    def next_hop_edge(
        self,
        src_comp_id: str,
        rng: random.Random,
    ) -> tuple[InfraEdge, InfraComponent] | None:
        """Select a valid downstream edge from src_comp_id if one exists."""
        edges = [
            e
            for e in self.outgoing_edges.get(src_comp_id, [])
            if e.target in self.by_id and self.by_id[e.target].log_sources
        ]
        if not edges:
            return None
        edge = rng.choice(edges)
        return edge, self.by_id[edge.target]
