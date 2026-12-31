from __future__ import annotations

import hashlib
import random
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from archsim.models import ArchitectureSpec, AssetType, MockActor, SecurityEvent
from archsim.simulator.context import TopologyContext
from archsim.simulator.threats.common import (
    _ANOMALY_GEO_INFO,
    _emit_blind_probe,
    _expand_custom_value,
    _make_event,
)
from archsim.simulator.threats.external_chains import run_external_chain
from archsim.simulator.threats.graph_path import generate_dynamic_graph_chain
from archsim.simulator.threats.internal_chains import run_internal_chain

__all__ = [
    "_ANOMALY_GEO_INFO",
    "generate_threat_chain",
]

if TYPE_CHECKING:
    from archsim.llm.content import TelemetryPlan
    from archsim.simulator.dsl import CustomAttackScenario


def generate_threat_chain(
    rng: random.Random,
    spec: ArchitectureSpec,
    actor: MockActor,
    start_ts: datetime,
    ctx: TopologyContext | None = None,
    telemetry_plan: TelemetryPlan | None = None,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
) -> list[SecurityEvent]:
    from archsim.llm.content import ComponentTelemetrySpec, build_fallback_telemetry_plan

    plan = telemetry_plan or build_fallback_telemetry_plan(spec)
    domain = plan.domain
    topo = ctx or TopologyContext(spec, corporate_domain=domain.corporate_domain)
    scenario = actor.assigned_scenario or "web_exploit_and_bruteforce"
    corr_id = f"atk-{actor.actor_id}-{rng.randint(1000, 9999)}"
    events: list[SecurityEvent] = []
    step = 0

    def _next_step() -> int:
        nonlocal step
        step += 1
        return step

    custom_def = custom_scenarios.get(scenario) if custom_scenarios else None
    if custom_def is not None:
        cur_ts = start_ts
        default_svc = domain.service_names[0] if domain.service_names else "core-service"
        endpointless_os = next((st.os_filter for st in custom_def.steps if st.os_filter != "any"), "linux")
        arch_db_comp = next(
            (c for c in topo.spec.components if c.type in (AssetType.DATABASE, AssetType.DATA_WAREHOUSE)),
            None,
        )
        arch_s3_comp = next((c for c in topo.spec.components if c.type == AssetType.OBJECT_STORAGE), None)
        arch_k8s_comp = next((c for c in topo.spec.components if c.type == AssetType.KUBERNETES), None)
        arch_db_plan = plan.components.get(arch_db_comp.id) if arch_db_comp else None
        arch_s3_plan = plan.components.get(arch_s3_comp.id) if arch_s3_comp else None
        arch_k8s_plan = plan.components.get(arch_k8s_comp.id) if arch_k8s_comp else None

        # Campaign-scoped Fact-Chaining artifacts (unique per corr_id, identical across steps)
        corr_hash = hashlib.sha256(corr_id.encode("utf-8")).hexdigest()
        temp_access_key = f"ASIA{rng.randbytes(8).hex().upper()}"
        session_id = f"sess-{corr_hash[:10]}"
        stolen_token = f"eyJhbGciOiJSUzI1NiJ9.{corr_hash[:12]}"
        assumed_role_arn = f"arn:aws:iam::123456789012:role/{default_svc}-prod-role"
        parent_pid = str(rng.randint(1200, 9800))
        attacker_ip = actor.source_ip
        user_handle = (
            actor.username
            if (actor.username and actor.username != "anonymous")
            else f"emp_{rng.choice(('j.kim', 'm.park', 's.lee', 'a.chen'))}"
        )
        comp_ip_map: dict[str, str] = {}
        runtime_facts: set[str] = set()

        for st in custom_def.steps:
            cur_ts = cur_ts + timedelta(seconds=st.delay_seconds)
            if actor.endpoint is not None:
                if st.os_filter != "any" and actor.endpoint.os_type != st.os_filter:
                    continue
            if st.requires_facts and any(f not in runtime_facts for f in st.requires_facts):
                continue
            if not topo.has_any_log_source(st.log_source):
                continue
            step_os = st.os_filter if (actor.endpoint is None and st.os_filter != "any") else endpointless_os

            pref = tuple(st.preferred_asset_types)
            target_override = (st.target_component or "").strip()
            fallback_comp_id = target_override or "custom_target"
            if target_override and target_override in topo.by_id:
                target_comp_obj = topo.by_id[target_override]
                if st.log_source in target_comp_obj.log_sources:
                    pref = (target_comp_obj.type, *tuple(a for a in pref if a != target_comp_obj.type))
            comp, _, _, _ = topo.resolve_threat_target(
                st.log_source,
                "custom_sensor",
                fallback_comp_id,
                "10.30.0.10",
                preferred_asset_types=pref,
            )
            comp_plan = (plan.components.get(comp.id) if comp else None) or ComponentTelemetrySpec()
            k8s_ns = (
                (arch_k8s_plan.k8s_namespaces[0] if (arch_k8s_plan and arch_k8s_plan.k8s_namespaces) else None)
                or (comp_plan.k8s_namespaces[0] if comp_plan.k8s_namespaces else "production")
            )
            replacements = {
                "{domain}": domain.corporate_domain,
                "{user}": user_handle,
                "{db_name}": arch_db_plan.db_name if arch_db_plan else comp_plan.db_name,
                "{bucket}": arch_s3_plan.storage_bucket if arch_s3_plan else comp_plan.storage_bucket,
                "{namespace}": k8s_ns,
                "{service}": default_svc,
                "{temp_access_key}": temp_access_key,
                "{assumed_role_arn}": assumed_role_arn,
                "{session_id}": session_id,
                "{stolen_token}": stolen_token,
                "{parent_pid}": parent_pid,
                "{client_ip}": attacker_ip,
                "{attacker_ip}": attacker_ip,
            }
            step_src_comp = (getattr(st, "source_component", None) or "").strip()
            step_src_ip: str | None = None
            if step_src_comp and step_src_comp not in ("external", "endpoint"):
                if step_src_comp in comp_ip_map:
                    step_src_ip = comp_ip_map[step_src_comp]
                elif step_src_comp in topo.by_id:
                    step_src_ip = topo.pick_instance(topo.by_id[step_src_comp], affinity_key=actor.actor_id).ip_address
            expanded_vector = (
                _expand_custom_value(st.movement_vector, replacements)
                if getattr(st, "movement_vector", "")
                else ""
            )

            burst_total = max(1, min(20, getattr(st, "burst_count", 1) or 1))
            burst_gap = max(1, min(30, getattr(st, "burst_interval_seconds", 2) or 2))
            for burst_idx in range(burst_total):
                if burst_idx > 0:
                    cur_ts = cur_ts + timedelta(seconds=burst_gap)
                details = {k: _expand_custom_value(v, replacements) for k, v in st.details.items()}
                details.setdefault("correlation_session", session_id)
                if getattr(st, "movement_type", None):
                    details.setdefault("movement_type", st.movement_type)
                if expanded_vector:
                    details.setdefault("movement_vector", expanded_vector)
                if step_src_comp:
                    details.setdefault("src_component", step_src_comp)
                if step_src_ip:
                    details["src_ip"] = step_src_ip
                if burst_total > 1:
                    details["attempt_number"] = burst_idx + 1
                    details["burst_total"] = burst_total
                if st.log_source.value.startswith("edr_") and actor.endpoint is None and "os_type" not in details:
                    details["os_type"] = step_os

                ev = _make_event(
                    topo,
                    actor,
                    st.log_source,
                    cur_ts,
                    corr_id,
                    _next_step(),
                    st.mitre_tactic,
                    st.mitre_technique,
                    st.event_type,
                    st.action,
                    st.outcome,
                    st.severity,
                    "10.30.0.10",
                    "custom_sensor",
                    fallback_comp_id,
                    details,
                    src_ip_override=step_src_ip,
                    preferred_asset_types=pref,
                    target_component_override=target_override or None,
                )
                ev.labels["is_custom_scenario"] = True
                ev.labels["scenario_name"] = custom_def.name
                if getattr(st, "movement_type", None):
                    ev.labels["movement_type"] = st.movement_type
                if expanded_vector:
                    ev.labels["movement_vector"] = expanded_vector
                if getattr(st, "requires_facts", None) or getattr(st, "produces_facts", None):
                    ev.labels["fact_chain"] = {
                        "requires": list(st.requires_facts),
                        "produces": list(st.produces_facts),
                    }
                if ev.dst_component and ev.dst_ip:
                    comp_ip_map[ev.dst_component] = ev.dst_ip
                events.append(ev)

            # Update runtime facts: non-blocked/failure steps, plus burst >= 3 spray/fatigue failure steps
            if st.produces_facts and (
                st.outcome not in ("blocked", "failure")
                or (st.outcome == "failure" and burst_total >= 3)
            ):
                runtime_facts.update(st.produces_facts)

    elif scenario == "dynamic_graph_intrusion":
        events.extend(
            generate_dynamic_graph_chain(
                rng, actor, start_ts, topo, plan, corr_id, _next_step, scenario_id=scenario
            )
        )

    else:
        if not run_external_chain(
            scenario, rng, actor, start_ts, topo, plan, domain, corr_id, events, _next_step
        ):
            run_internal_chain(
                scenario, rng, actor, start_ts, topo, plan, domain, corr_id, events, _next_step
            )

    if not events:
        events.extend(
            generate_dynamic_graph_chain(
                rng, actor, start_ts, topo, plan, corr_id, _next_step, scenario_id=scenario
            )
        )

    if not events:
        events.extend(
            _emit_blind_probe(
                topo,
                actor,
                start_ts,
                corr_id,
                _next_step,
                scenario,
                rng,
                domain.corporate_domain,
                plan,
            )
        )

    return events
