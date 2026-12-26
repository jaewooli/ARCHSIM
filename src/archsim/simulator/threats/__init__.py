"""MITRE ATT&CK multi-step threat chain telemetry generators."""

from __future__ import annotations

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
    from archsim.llm_content import TelemetryPlan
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
    from archsim.llm_content import ComponentTelemetrySpec, build_fallback_telemetry_plan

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

        for st in custom_def.steps:
            cur_ts = cur_ts + timedelta(seconds=st.delay_seconds)
            if actor.endpoint is not None:
                if st.os_filter != "any" and actor.endpoint.os_type != st.os_filter:
                    continue
            elif st.os_filter != "any" and st.os_filter != endpointless_os:
                continue
            if not topo.has_any_log_source(st.log_source):
                continue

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
                "{user}": actor.username,
                "{db_name}": arch_db_plan.db_name if arch_db_plan else comp_plan.db_name,
                "{bucket}": arch_s3_plan.storage_bucket if arch_s3_plan else comp_plan.storage_bucket,
                "{namespace}": k8s_ns,
                "{service}": default_svc,
            }
            details = {k: _expand_custom_value(v, replacements) for k, v in st.details.items()}
            if st.log_source.value.startswith("edr_") and actor.endpoint is None and "os_type" not in details:
                details["os_type"] = endpointless_os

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
                preferred_asset_types=pref,
            )
            ev.labels["is_custom_scenario"] = True
            events.append(ev)

    elif scenario == "dynamic_graph_intrusion":
        events.extend(
            generate_dynamic_graph_chain(
                rng, actor, start_ts, topo, plan, domain, corr_id, _next_step, scenario_id=scenario
            )
        )

    else:
        if not run_external_chain(
            scenario, rng, spec, actor, start_ts, topo, plan, domain, corr_id, events, _next_step
        ):
            run_internal_chain(
                scenario, rng, spec, actor, start_ts, topo, plan, domain, corr_id, events, _next_step
            )

    if not events:
        events.extend(
            generate_dynamic_graph_chain(
                rng, actor, start_ts, topo, plan, domain, corr_id, _next_step, scenario_id=scenario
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
