"""Cross-hop request correlation engine (WAF -> ALB -> Web App -> DB).

Generates sub-second correlated telemetry across every traversed infrastructure hop
sharing W3C ``trace_id``, ``x_request_id``, ``span_id``/``parent_span_id``,
and accumulated ``x_forwarded_for`` proxy chains.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    MockActor,
    SecurityEvent,
    Severity,
)
from archsim.simulator.baseline import generate_baseline_event
from archsim.simulator.context import TopologyContext

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan

_INGRESS_PROXY_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.FIREWALL,
        AssetType.WAF,
        AssetType.LOAD_BALANCER,
        AssetType.API_GATEWAY,
    }
)

_HOP_CHAIN_TYPES: frozenset[AssetType] = _INGRESS_PROXY_TYPES | frozenset(
    {
        AssetType.WEB_APP,
        AssetType.MICROSERVICE,
        AssetType.KUBERNETES,
        AssetType.SERVERLESS,
        AssetType.VM_SERVER,
        AssetType.DATABASE,
        AssetType.CACHE,
        AssetType.OBJECT_STORAGE,
        AssetType.DATA_WAREHOUSE,
        AssetType.SECRETS_MANAGER,
    }
)

_HOP_PREFERRED_SOURCES: dict[AssetType, tuple[LogSourceType, ...]] = {
    AssetType.FIREWALL: (LogSourceType.FIREWALL,),
    AssetType.WAF: (LogSourceType.WAF, LogSourceType.HTTP_ACCESS),
    AssetType.LOAD_BALANCER: (LogSourceType.HTTP_ACCESS, LogSourceType.WAF),
    AssetType.API_GATEWAY: (LogSourceType.HTTP_ACCESS, LogSourceType.WAF),
    AssetType.WEB_APP: (LogSourceType.HTTP_ACCESS,),
    AssetType.MICROSERVICE: (LogSourceType.HTTP_ACCESS,),
    AssetType.KUBERNETES: (LogSourceType.HTTP_ACCESS, LogSourceType.K8S_AUDIT),
    AssetType.SERVERLESS: (LogSourceType.HTTP_ACCESS, LogSourceType.CLOUD_AUDIT),
    AssetType.VM_SERVER: (LogSourceType.HTTP_ACCESS, LogSourceType.SSH_AUTH),
    AssetType.DATABASE: (LogSourceType.DB_AUDIT,),
    AssetType.CACHE: (LogSourceType.DB_AUDIT, LogSourceType.HTTP_ACCESS),
    AssetType.OBJECT_STORAGE: (LogSourceType.STORAGE_ACCESS,),
    AssetType.DATA_WAREHOUSE: (LogSourceType.DB_AUDIT,),
    AssetType.SECRETS_MANAGER: (LogSourceType.CLOUD_AUDIT, LogSourceType.IAM_AUDIT),
}

_REQUEST_LOG_SOURCES: frozenset[LogSourceType] = frozenset(
    {
        LogSourceType.WAF,
        LogSourceType.HTTP_ACCESS,
        LogSourceType.FIREWALL,
        LogSourceType.K8S_AUDIT,
        LogSourceType.DB_AUDIT,
        LogSourceType.STORAGE_ACCESS,
    }
)


def _rand_hex(rng: random.Random, n_bytes: int) -> str:
    return f"{rng.getrandbits(n_bytes * 8):0{n_bytes * 2}x}"


def _pick_hop_log_source(
    comp: InfraComponent,
    allowed_sources: set[LogSourceType] | None = None,
) -> LogSourceType | None:
    if not comp.log_sources:
        return None
    prefs = _HOP_PREFERRED_SOURCES.get(comp.type, ())
    for src in prefs:
        if src in comp.log_sources and (allowed_sources is None or src in allowed_sources):
            return src
    for src in comp.log_sources:
        if src in _REQUEST_LOG_SOURCES and (allowed_sources is None or src in allowed_sources):
            return src
    if allowed_sources is not None:
        for src in comp.log_sources:
            if src in allowed_sources:
                return src
        return None
    return comp.log_sources[0]


def _walk_downstream_path(
    ctx: TopologyContext,
    start_comp_id: str,
    rng: random.Random,
    *,
    max_hops: int = 3,
) -> list[tuple[InfraEdge, InfraComponent]]:
    """Follow topology edges downstream through request-handling components (e.g. WAF -> ALB -> Web -> DB)."""
    path: list[tuple[InfraEdge, InfraComponent]] = []
    visited: set[str] = {start_comp_id}
    curr = start_comp_id
    for _ in range(max_hops):
        edges = [
            e
            for e in ctx.outgoing_edges.get(curr, [])
            if e.target in ctx.by_id
            and e.target not in visited
            and ctx.by_id[e.target].type in _HOP_CHAIN_TYPES
            and ctx.by_id[e.target].log_sources
        ]
        if not edges:
            break
        edge = rng.choice(edges)
        nxt = ctx.by_id[edge.target]
        path.append((edge, nxt))
        visited.add(nxt.id)
        curr = nxt.id
        # Terminal data tiers do not forward HTTP requests further
        if nxt.type in (AssetType.DATABASE, AssetType.CACHE, AssetType.OBJECT_STORAGE, AssetType.DATA_WAREHOUSE):
            break
    return path


def _walk_upstream_ingress(
    ctx: TopologyContext,
    target_comp_id: str,
    *,
    max_hops: int = 3,
) -> list[tuple[InfraComponent, InfraEdge]]:
    """Walk incoming edges backwards to find upstream ingress proxies (Firewall/WAF/LB/API GW) in order."""
    rev: list[tuple[InfraComponent, InfraEdge]] = []
    visited: set[str] = {target_comp_id}
    curr = target_comp_id
    for _ in range(max_hops):
        in_edges = [
            e
            for e in ctx.incoming_edges.get(curr, [])
            if e.source in ctx.by_id
            and e.source not in visited
            and ctx.by_id[e.source].type in _INGRESS_PROXY_TYPES
            and ctx.by_id[e.source].log_sources
        ]
        if not in_edges:
            break
        # Prefer WAF / Load Balancer / API Gateway / Firewall deterministically
        in_edges.sort(
            key=lambda e: (
                0
                if ctx.by_id[e.source].type in (AssetType.LOAD_BALANCER, AssetType.API_GATEWAY)
                else (1 if ctx.by_id[e.source].type == AssetType.WAF else 2),
                e.source,
            )
        )
        edge = in_edges[0]
        src_comp = ctx.by_id[edge.source]
        rev.append((src_comp, edge))
        visited.add(src_comp.id)
        curr = src_comp.id
    rev.reverse()
    return rev


def expand_downstream_hops(
    root_ev: SecurityEvent,
    *,
    rng: random.Random,
    spec: ArchitectureSpec,
    actor: MockActor,
    ctx: TopologyContext,
    plan: TelemetryPlan,
    end_dt: datetime,
    seq_base: int,
    actor_source_set: set[LogSourceType] | None = None,
    allow_auth_paths: bool = True,
    max_hops: int = 3,
) -> list[SecurityEvent]:
    """Expand an allowed request into sub-second correlated downstream hop events.

    Returns only the additional downstream events (caller already holds ``root_ev``),
    while annotating ``root_ev`` in-place with ``trace_id``, ``x_request_id``,
    ``span_id``, ``x_forwarded_for``, ``hop_index``, and ``hop_total``.
    """
    if root_ev.outcome in ("blocked", "failure"):
        return []
    if root_ev.dst_component not in ctx.by_id:
        return []
    root_comp = ctx.by_id[root_ev.dst_component]
    if root_comp.type not in _HOP_CHAIN_TYPES:
        return []
    if root_ev.log_source not in _REQUEST_LOG_SOURCES:
        return []

    raw_path = _walk_downstream_path(ctx, root_ev.dst_component, rng, max_hops=max_hops)
    if not raw_path:
        return []

    # Filter hops strictly along contiguous edges using only actor-authorized log sources.
    # Never skip an intermediate hop (would break direct edge adjacency).
    resolved_hops: list[tuple[InfraEdge, InfraComponent, LogSourceType]] = []
    for edge, comp in raw_path:
        hop_src = _pick_hop_log_source(comp, actor_source_set)
        if hop_src is None:
            break
        resolved_hops.append((edge, comp, hop_src))

    if not resolved_hops:
        return []

    trace_id = str(root_ev.details.get("trace_id") or _rand_hex(rng, 16))
    req_id = str(root_ev.details.get("x_request_id") or f"req-{_rand_hex(rng, 6)}")
    root_span_id = str(root_ev.details.get("span_id") or _rand_hex(rng, 8))
    total_hops = 1 + len(resolved_hops)

    if not root_ev.correlation_id:
        root_ev.correlation_id = f"flow-{actor.actor_id}-{seq_base}"

    xff_chain: list[str] = [root_ev.src_ip]
    root_ev.details["trace_id"] = trace_id
    root_ev.details["x_request_id"] = req_id
    root_ev.details["span_id"] = root_span_id
    root_ev.details["x_forwarded_for"] = ", ".join(xff_chain)
    root_ev.details["hop_index"] = 1
    root_ev.details["hop_total"] = total_hops

    shared_uri = root_ev.details.get("uri_path") or root_ev.details.get("http_path")
    shared_method = root_ev.details.get("http_method") or root_ev.details.get("method")
    shared_ua = root_ev.details.get("user_agent")

    prev_comp_id = root_ev.dst_component
    prev_ip = root_ev.dst_ip or root_comp.ip_address or actor.source_ip
    prev_span = root_span_id
    curr_ts = root_ev.timestamp
    out: list[SecurityEvent] = []

    for idx, (edge, target_comp, hop_source) in enumerate(resolved_hops, start=2):
        # Sub-second latency per hop (15..160 ms) so full 3-4 hop chain fits within ~1 second
        hop_ts = min(end_dt, curr_ts + timedelta(milliseconds=rng.randint(15, 160)))
        if hop_ts < curr_ts:
            hop_ts = curr_ts
        curr_ts = hop_ts

        if prev_ip and prev_ip not in xff_chain:
            xff_chain.append(prev_ip)

        hop_src_ip = (
            None
            if (hop_source == LogSourceType.EMAIL_SECURITY or hop_source.value.startswith("edr_"))
            else prev_ip
        )
        hop_ev = generate_baseline_event(
            rng,
            spec,
            actor,
            hop_source,
            hop_ts,
            seq_base + idx,
            ctx=ctx,
            correlation_id=root_ev.correlation_id,
            override_target=target_comp,
            src_ip_override=hop_src_ip,
            telemetry_plan=plan,
            allow_auth_paths=allow_auth_paths,
        )
        span_id = _rand_hex(rng, 8)
        hop_ev.details["trace_id"] = trace_id
        hop_ev.details["x_request_id"] = req_id
        hop_ev.details["span_id"] = span_id
        hop_ev.details["parent_span_id"] = prev_span
        hop_ev.details["x_forwarded_for"] = ", ".join(xff_chain)
        hop_ev.details["client_ip"] = root_ev.src_ip
        hop_ev.details["hop_index"] = idx
        hop_ev.details["hop_total"] = total_hops
        hop_ev.details["upstream_component"] = prev_comp_id
        hop_ev.details["edge_protocol"] = edge.protocol

        if hop_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
            if shared_uri:
                hop_ev.details["uri_path"] = shared_uri
            if shared_method:
                hop_ev.details["http_method"] = shared_method
            if shared_ua:
                hop_ev.details["user_agent"] = shared_ua

        out.append(hop_ev)
        prev_comp_id = target_comp.id
        prev_ip = hop_ev.dst_ip or target_comp.ip_address or prev_ip
        prev_span = span_id

    return out


def expand_threat_ingress_hops(
    chain_events: list[SecurityEvent],
    *,
    rng: random.Random,
    ctx: TopologyContext,
    start_dt: datetime,
) -> list[SecurityEvent]:
    """Add sub-second upstream ingress pass-through logs (Firewall/WAF/ALB) for external threat requests.

    When an external attack event hits an internal Web App / API Gateway / Microservice,
    upstream edge components along topology ``edges`` emit correlated pass-through logs
    15-90ms prior with the exact same ``trace_id``, ``x_request_id``, and ``x_forwarded_for``.
    """
    if not chain_events:
        return chain_events

    enriched: list[SecurityEvent] = []
    for ev in chain_events:
        if (
            ev.log_source not in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF)
            or ev.dst_component not in ctx.by_id
        ):
            enriched.append(ev)
            continue

        upstream_chain = _walk_upstream_ingress(ctx, ev.dst_component, max_hops=3)
        # Skip upstream components already logged in this chain within +/-2s
        filtered_upstream: list[tuple[InfraComponent, InfraEdge]] = []
        for up_comp, up_edge in upstream_chain:
            already_logged = any(
                other is not ev
                and other.dst_component == up_comp.id
                and abs((other.timestamp - ev.timestamp).total_seconds()) <= 2.0
                for other in chain_events
            )
            if not already_logged:
                filtered_upstream.append((up_comp, up_edge))

        if not filtered_upstream:
            enriched.append(ev)
            continue

        trace_id = str(ev.details.get("trace_id") or _rand_hex(rng, 16))
        req_id = str(ev.details.get("x_request_id") or f"req-{_rand_hex(rng, 6)}")
        total_hops = len(filtered_upstream) + 1
        client_ip = ev.src_ip
        xff_chain: list[str] = [client_ip]

        # Build timestamps slightly before ev.timestamp (15..80ms per hop)
        deltas_ms = [rng.randint(15, 75) for _ in filtered_upstream]
        total_back_ms = sum(deltas_ms)
        curr_ts = max(start_dt, ev.timestamp - timedelta(milliseconds=total_back_ms))

        prev_ip = client_ip
        prev_span: str | None = None
        prev_comp_id: str | None = None

        for idx, ((up_comp, up_edge), d_ms) in enumerate(zip(filtered_upstream, deltas_ms, strict=True), start=1):
            hop_source = _pick_hop_log_source(up_comp)
            if hop_source is None:
                continue
            ep = ctx.pick_instance(up_comp, affinity_key=ev.correlation_id or ev.actor_id)
            span_id = _rand_hex(rng, 8)
            details: dict[str, Any] = {
                **ctx.component_context_details(up_comp, ep.ip_address),
                "trace_id": trace_id,
                "x_request_id": req_id,
                "span_id": span_id,
                "x_forwarded_for": ", ".join(xff_chain),
                "client_ip": client_ip,
                "hop_index": idx,
                "hop_total": total_hops,
                "downstream_component": up_edge.target,
                "edge_protocol": up_edge.protocol,
            }
            if prev_span:
                details["parent_span_id"] = prev_span
            if prev_comp_id:
                details["upstream_component"] = prev_comp_id

            if hop_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
                for key in ("http_method", "method", "uri_path", "http_path", "user_agent"):
                    if key in ev.details:
                        details[key] = ev.details[key]
                details["status_code"] = ev.details.get("status_code", 200)
                ev_type = "waf_inspect_allow" if hop_source == LogSourceType.WAF else "http_proxy_forward"
                action = str(ev.details.get("http_method") or "GET")
            else:
                details["protocol"] = "tcp"
                details["dst_port"] = 443 if "https" in up_edge.protocol.lower() else 80
                details["rule_name"] = "ALLOW-INGRESS-HTTPS"
                ev_type = "firewall_forward"
                action = "allow"

            up_ev = SecurityEvent(
                event_id=f"{ev.event_id}-hop{idx}",
                timestamp=curr_ts,
                log_source=hop_source,
                vendor=up_comp.vendor,
                event_type=ev_type,
                action=action,
                outcome="success",
                severity=Severity.INFO if ev.severity in (Severity.INFO, Severity.LOW) else Severity.LOW,
                actor_id=ev.actor_id,
                actor_category=ev.actor_category,
                username=ev.username,
                src_ip=prev_ip,
                dst_ip=ep.ip_address,
                dst_component=up_comp.id,
                hostname=ep.fqdn or ep.instance_id,
                correlation_id=ev.correlation_id or req_id,
                details=details,
                labels=dict(ev.labels),
            )
            enriched.append(up_ev)

            curr_ts = min(ev.timestamp, curr_ts + timedelta(milliseconds=d_ms))
            if ep.ip_address and ep.ip_address not in xff_chain:
                xff_chain.append(ep.ip_address)
            prev_ip = ep.ip_address
            prev_span = span_id
            prev_comp_id = up_comp.id

        # Annotate the target attack event as the final hop in this sub-second trace
        final_span = _rand_hex(rng, 8)
        ev.details["trace_id"] = trace_id
        ev.details["x_request_id"] = req_id
        ev.details["span_id"] = final_span
        if prev_span:
            ev.details["parent_span_id"] = prev_span
        if prev_comp_id:
            ev.details["upstream_component"] = prev_comp_id
        ev.details["x_forwarded_for"] = ", ".join(xff_chain)
        ev.details["client_ip"] = client_ip
        ev.details["hop_index"] = total_hops
        ev.details["hop_total"] = total_hops
        enriched.append(ev)

    if len(enriched) > len(chain_events):
        step_num = 0
        for item in enriched:
            if item.labels.get("is_malicious") and "kill_chain_step" in item.labels:
                step_num += 1
                item.labels["kill_chain_step"] = step_num

    return enriched
