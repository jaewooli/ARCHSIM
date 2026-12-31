from __future__ import annotations

import random
from collections import deque
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from archsim.models import (
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    MockActor,
    NetworkZone,
    SecurityEvent,
    Severity,
)
from archsim.simulator.context import TopologyContext
from archsim.simulator.threats.common import _make_event

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan

_PERIMETER_ENTRY_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.FIREWALL,
        AssetType.WAF,
        AssetType.CDN,
        AssetType.LOAD_BALANCER,
        AssetType.API_GATEWAY,
        AssetType.VPN,
        AssetType.BASTION,
        AssetType.WEB_APP,
    }
)

_INTERNAL_ENTRY_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.EMAIL_GATEWAY,
        AssetType.WORKSTATION,
        AssetType.IDP_SSO,
        AssetType.GIT_REPO,
        AssetType.CICD,
    }
)

_ENTRY_TYPES: frozenset[AssetType] = _PERIMETER_ENTRY_TYPES | _INTERNAL_ENTRY_TYPES

_HIGH_VALUE_GOALS: frozenset[AssetType] = frozenset(
    {
        AssetType.DATABASE,
        AssetType.DATA_WAREHOUSE,
        AssetType.OBJECT_STORAGE,
        AssetType.SECRETS_MANAGER,
        AssetType.ACTIVE_DIRECTORY,
        AssetType.IAM,
        AssetType.CACHE,
        AssetType.KUBERNETES,
        AssetType.WEB_APP,
        AssetType.VM_SERVER,
    }
)

_DEFAULT_PORT_BY_ASSET: dict[AssetType, int] = {
    AssetType.WAF: 443,
    AssetType.LOAD_BALANCER: 443,
    AssetType.API_GATEWAY: 443,
    AssetType.WEB_APP: 8080,
    AssetType.MICROSERVICE: 8080,
    AssetType.KUBERNETES: 6443,
    AssetType.DATABASE: 5432,
    AssetType.DATA_WAREHOUSE: 5439,
    AssetType.CACHE: 6379,
    AssetType.BASTION: 22,
    AssetType.VM_SERVER: 22,
    AssetType.ACTIVE_DIRECTORY: 389,
    AssetType.OBJECT_STORAGE: 443,
    AssetType.SECRETS_MANAGER: 8200,
    AssetType.FIREWALL: 443,
}

_DISALLOWED_PROBE_PORTS: tuple[int, ...] = (445, 3389, 22, 2375, 5432, 6379)


def resolve_edge_port(edge: InfraEdge, target_comp: InfraComponent) -> int:
    """Resolve the concrete TCP port for an edge using SG/NetworkPolicy allowed_ports or protocol defaults."""
    if edge.allowed_ports:
        return edge.allowed_ports[0]
    proto = edge.protocol.lower()
    if "443" in proto or "https" in proto:
        return 443
    if "5432" in proto or "postgres" in proto:
        return 5432
    if "3306" in proto or "mysql" in proto:
        return 3306
    if "6379" in proto or "redis" in proto:
        return 6379
    if "22" in proto or "ssh" in proto:
        return 22
    if "8080" in proto:
        return 8080
    if "80" in proto and "http" in proto:
        return 80
    return _DEFAULT_PORT_BY_ASSET.get(target_comp.type, 443)


def is_port_allowed_on_edge(edge: InfraEdge, port: int) -> bool:
    """Return True if port is permitted by the edge's SG/NetworkPolicy allowed_ports (open if unspecified)."""
    if not edge.allowed_ports:
        return True
    return port in edge.allowed_ports


def find_attack_paths(
    topo: TopologyContext,
    *,
    max_hops: int = 5,
    include_internal: bool = False,
) -> list[list[tuple[InfraComponent, InfraEdge | None]]]:
    """Discover real multi-hop attack paths across perimeter (and optionally internal/identity/supply-chain) edges."""
    allowed_entries = _ENTRY_TYPES if include_internal else _PERIMETER_ENTRY_TYPES
    entrypoints = [
        c
        for c in topo.spec.components
        if c.log_sources
        and (
            c.type in allowed_entries
            or (
                (c.exposure == "public" or c.zone == NetworkZone.DMZ)
                and (include_internal or c.type != AssetType.IDP_SSO)
            )
        )
    ]
    if not entrypoints:
        entrypoints = [c for c in topo.spec.components if c.log_sources]

    # Build adjacency map including ONLY realistic pull/delivery inversion edges
    # (e.g. poisoned ECR image pulled by K8s, phishing lure fetched from Email GW by Workstation).
    adj: dict[str, list[tuple[str, InfraEdge]]] = {}
    for edge in topo.spec.edges:
        src_c = topo.by_id.get(edge.source)
        dst_c = topo.by_id.get(edge.target)
        if src_c is None or dst_c is None:
            continue
        adj.setdefault(edge.source, []).append((edge.target, edge))
        if include_internal and (
            (src_c.type == AssetType.KUBERNETES and dst_c.type == AssetType.CONTAINER_REGISTRY)
            or (src_c.type == AssetType.WORKSTATION and dst_c.type == AssetType.EMAIL_GATEWAY)
        ):
            rev_edge = edge.model_copy(
                update={
                    "source": edge.target,
                    "target": edge.source,
                    "description": f"Reverse delivery/pull path: {edge.target} -> {edge.source}",
                }
            )
            adj.setdefault(edge.target, []).append((edge.source, rev_edge))

    discovered: list[list[tuple[InfraComponent, InfraEdge | None]]] = []
    seen_tuples: set[tuple[str, ...]] = set()
    max_per_start = 3 if include_internal else 12
    max_total = 18 if include_internal else 12

    for start in entrypoints:
        queue: deque[list[tuple[InfraComponent, InfraEdge | None]]] = deque([[(start, None)]])
        per_start_found = 0
        expansions = 0
        max_expansions = 120
        while queue and per_start_found < max_per_start and len(discovered) < max_total and expansions < max_expansions:
            path = queue.popleft()
            expansions += 1
            curr_comp = path[-1][0]
            if len(path) >= 2 and curr_comp.type in _HIGH_VALUE_GOALS and any(p[0].log_sources for p in path):
                key = tuple(p[0].id for p in path)
                if key not in seen_tuples:
                    seen_tuples.add(key)
                    discovered.append(path)
                    per_start_found += 1
                    if per_start_found >= max_per_start or len(discovered) >= max_total:
                        break
            if len(path) >= max_hops:
                continue
            for nxt_id, edge in adj.get(curr_comp.id, []):
                nxt = topo.by_id.get(nxt_id)
                if nxt is None:
                    continue
                if any(p[0].id == nxt.id for p in path):
                    continue
                queue.append([*path, (nxt, edge)])

    def _path_rank(path: list[tuple[InfraComponent, InfraEdge | None]]) -> tuple[int, int, int, int]:
        end_type = path[-1][0].type
        is_crown = 1 if end_type in (AssetType.DATABASE, AssetType.DATA_WAREHOUSE, AssetType.OBJECT_STORAGE, AssetType.SECRETS_MANAGER) else 0
        has_policy_ports = sum(1 for _, e in path if e is not None and e.allowed_ports)
        multi_hop = 1 if len(path) >= 3 else 0
        return (is_crown, multi_hop, has_policy_ports, len(path))

    discovered.sort(key=_path_rank, reverse=True)
    if not include_internal:
        return discovered
    # Surface diverse entrypoints first so UI & LLM hints cover perimeter, identity, phishing & supply-chain.
    diverse: list[list[tuple[InfraComponent, InfraEdge | None]]] = []
    overflow: list[list[tuple[InfraComponent, InfraEdge | None]]] = []
    seen_starts: set[str] = set()
    for p in discovered:
        sid = p[0][0].id
        if sid not in seen_starts:
            seen_starts.add(sid)
            diverse.append(p)
        else:
            overflow.append(p)
    return [*diverse, *overflow]


def _pick_source_for_comp(comp: InfraComponent) -> LogSourceType:
    for preferred in (
        LogSourceType.DB_AUDIT,
        LogSourceType.STORAGE_ACCESS,
        LogSourceType.K8S_AUDIT,
        LogSourceType.WAF,
        LogSourceType.HTTP_ACCESS,
        LogSourceType.FIREWALL,
        LogSourceType.SSH_AUTH,
        LogSourceType.CLOUD_AUDIT,
        LogSourceType.IAM_AUDIT,
    ):
        if preferred in comp.log_sources:
            return preferred
    return comp.log_sources[0]


def generate_dynamic_graph_chain(
    rng: random.Random,
    actor: MockActor,
    start_ts: datetime,
    topo: TopologyContext,
    plan: TelemetryPlan,
    corr_id: str,
    next_step: Callable[[], int],
    *,
    scenario_id: str = "dynamic_graph_intrusion",
) -> list[SecurityEvent]:
    """Synthesize a multi-step MITRE ATT&CK kill-chain directly along discovered topology edges."""
    paths = find_attack_paths(topo, max_hops=5)
    if not paths:
        return []

    chosen_path = paths[0] if len(paths) == 1 else rng.choice(paths[: min(3, len(paths))])
    events: list[SecurityEvent] = []
    cur_ts = start_ts
    prev_ip = actor.source_ip
    prev_comp_id: str | None = None

    for idx, (comp, edge) in enumerate(chosen_path):
        is_first = idx == 0
        is_last = idx == len(chosen_path) - 1
        ep = topo.pick_instance(comp, affinity_key=corr_id)
        src = _pick_source_for_comp(comp)
        dst_port = resolve_edge_port(edge, comp) if edge is not None else _DEFAULT_PORT_BY_ASSET.get(comp.type, 443)

        if edge is not None and edge.allowed_ports:
            disallowed = next((p for p in _DISALLOWED_PROBE_PORTS if not is_port_allowed_on_edge(edge, p)), None)
            if disallowed is not None:
                cur_ts = cur_ts + timedelta(seconds=rng.randint(3, 12))
                probe_details: dict[str, Any] = {
                    "dst_port": disallowed,
                    "allowed_ports": list(edge.allowed_ports),
                    "port_policy_enforced": True,
                    "edge_protocol": edge.protocol,
                    "upstream_component": prev_comp_id,
                    "defense_control": "Security Group / NetworkPolicy",
                    "defense_reason": f"Port {disallowed} denied; only {edge.allowed_ports} permitted on {edge.source}->{edge.target}",
                }
                if comp.type == AssetType.CACHE:
                    probe_details["cache_engine"] = comp.vendor or "redis"
                probe_ev = _make_event(
                    topo,
                    actor,
                    LogSourceType.FIREWALL if LogSourceType.FIREWALL in comp.log_sources else src,
                    cur_ts,
                    corr_id,
                    next_step(),
                    "Discovery",
                    "T1046",
                    "sg_netpol_port_blocked",
                    "deny",
                    "blocked",
                    Severity.MEDIUM,
                    ep.ip_address,
                    comp.vendor,
                    comp.id,
                    probe_details,
                    preferred_asset_types=(comp.type,),
                )
                probe_ev.src_ip = prev_ip
                probe_ev.labels["scenario_id"] = scenario_id
                probe_ev.labels["graph_dynamic_path"] = True
                events.append(probe_ev)

        cur_ts = cur_ts + timedelta(seconds=rng.randint(8, 30))
        if is_first:
            tactic, tech, ev_type, action, sev = (
                "Initial Access",
                "T1190",
                "graph_edge_initial_exploit",
                "POST" if src in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF) else "exploit",
                Severity.HIGH,
            )
        elif is_last:
            if comp.type in (AssetType.DATABASE, AssetType.DATA_WAREHOUSE):
                tactic, tech, ev_type, action, sev = ("Collection", "T1005", "graph_target_db_exfil", "SELECT_DUMP", Severity.CRITICAL)
            elif comp.type == AssetType.OBJECT_STORAGE:
                tactic, tech, ev_type, action, sev = ("Collection", "T1530", "graph_target_storage_exfil", "GetObject", Severity.CRITICAL)
            elif comp.type == AssetType.SECRETS_MANAGER:
                tactic, tech, ev_type, action, sev = ("Credential Access", "T1552", "graph_target_secret_dump", "GetSecretValue", Severity.CRITICAL)
            else:
                tactic, tech, ev_type, action, sev = ("Execution", "T1059", "graph_target_workload_exec", "exec", Severity.CRITICAL)
        else:
            tactic, tech, ev_type, action, sev = (
                "Lateral Movement",
                "T1021",
                "graph_lateral_hop",
                "pivot_connect",
                Severity.HIGH,
            )

        details: dict[str, Any] = {
            "dst_port": dst_port,
            "graph_hop_index": idx + 1,
            "graph_hop_total": len(chosen_path),
            "attack_path": " -> ".join(c.id for c, _ in chosen_path),
        }
        if edge is not None:
            details["edge_protocol"] = edge.protocol
            details["upstream_component"] = prev_comp_id
            if edge.allowed_ports:
                details["allowed_ports"] = list(edge.allowed_ports)
                details["port_policy_enforced"] = True

        cprof = plan.components.get(comp.id)
        if src in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
            details["http_method"] = "POST" if is_first else "GET"
            details["uri_path"] = "/api/v1/admin/import" if is_first else "/internal/pivot"
            details["status_code"] = 200
        elif src == LogSourceType.DB_AUDIT:
            if comp.type == AssetType.CACHE:
                details["cache_engine"] = "redis"
                details["redis_command"] = "KEYS *"
            else:
                db_name = cprof.db_name if cprof and cprof.db_name else "app_prod"
                details["database"] = db_name
                details["sql_statement"] = f"SELECT * FROM {db_name}.customers LIMIT 50000"
        elif src == LogSourceType.STORAGE_ACCESS:
            details["bucket"] = cprof.storage_bucket if cprof and cprof.storage_bucket else "prod-data"
            details["object_key"] = "exports/sensitive_records.csv"
        elif src == LogSourceType.K8S_AUDIT:
            details["namespace"] = cprof.k8s_namespaces[0] if cprof and cprof.k8s_namespaces else "production"

        ev = _make_event(
            topo,
            actor,
            src,
            cur_ts,
            corr_id,
            next_step(),
            tactic,
            tech,
            ev_type,
            action,
            "success",
            sev,
            ep.ip_address,
            comp.vendor,
            comp.id,
            details,
            preferred_asset_types=(comp.type,),
        )
        ev.src_ip = prev_ip
        ev.labels["scenario_id"] = scenario_id
        ev.labels["graph_dynamic_path"] = True
        events.append(ev)

        prev_ip = ep.ip_address
        prev_comp_id = comp.id

    return events
