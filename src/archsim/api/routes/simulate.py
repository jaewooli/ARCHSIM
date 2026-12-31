"""Actor prediction and offline/streaming telemetry simulation routes."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

import yaml
from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from archsim.api.simulation_helpers import (
    build_candidate_strategies,
    build_simulation_campaigns,
    compute_fleet_sizing,
)
from archsim.catalog import SCALE_PRESET_TOTALS
from archsim.exporters import ExportFormat, event_to_record, export_events, iter_export_lines
from archsim.llm.client import LLMError
from archsim.llm.content import TelemetryPlan, generate_telemetry_plan, summarize_telemetry_plan
from archsim.models import ArchitectureSpec, ScaleConfig, SecurityEvent
from archsim.parsers import InputFormat, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.predictor import predict_actors
from archsim.security.scoring import apply_llm_judge_to_scores, score_simulation_candidate
from archsim.security.verifier import verify_attack_events, verify_topology
from archsim.simulator import stream_telemetry
from archsim.simulator.dsl import (
    CustomAttackScenario,
    generate_custom_scenario_from_prompt,
    load_custom_scenarios_yaml,
)

router = APIRouter(tags=["simulate"])


class PredictRequest(BaseModel):
    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    scale: ScaleConfig = Field(default_factory=ScaleConfig)
    custom_scenarios_yaml: str | None = Field(default=None, max_length=256_000)
    custom_scenarios_yaml_list: list[str] = Field(default_factory=list)
    custom_scenario_prompt: str | None = Field(default=None, max_length=4_000)
    include_actors: bool = True
    actor_limit: int = Field(default=500, ge=1, le=10000)
    use_llm: bool = True
    strict_llm: bool = False


class _BaseSimulateRequest(BaseModel):
    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    scale: ScaleConfig = Field(default_factory=ScaleConfig)
    custom_scenarios_yaml: str | None = Field(default=None, max_length=256_000)
    custom_scenarios_yaml_list: list[str] = Field(default_factory=list)
    custom_scenario_prompt: str | None = Field(default=None, max_length=4_000)
    export_format: ExportFormat = "json"
    strip_labels: bool = False
    use_llm: bool = True
    strict_llm: bool = False


class SimulateRequest(_BaseSimulateRequest):
    max_events_returned: int = Field(default=1000, ge=1, le=20000)
    include_architecture: bool = False
    candidates: int = Field(default=1, ge=1, le=5)
    lang: str = Field(default="en", max_length=8)
    telemetry_plan: TelemetryPlan | None = None


class StreamSimulateRequest(_BaseSimulateRequest):
    max_events_returned: int | None = Field(default=None, ge=1, le=1_000_000)
    sort_events: bool = True
    chunk_size: int = Field(default=10000, ge=100, le=200000)



def _resolve_custom_scenarios(
    spec: ArchitectureSpec,
    yaml_text: str | None,
    prompt: str | None,
    *,
    yaml_list: list[str] | None = None,
    use_llm: bool,
    strict_llm: bool,
) -> dict[str, CustomAttackScenario]:
    merged: dict[str, CustomAttackScenario] = {}
    try:
        if yaml_text and yaml_text.strip():
            for sc_id, sc_obj in load_custom_scenarios_yaml(yaml_text).items():
                if sc_id in merged:
                    raise ValueError(f"Duplicate custom scenario id '{sc_id}'.")
                merged[sc_id] = sc_obj
        for extra_yaml in yaml_list or []:
            if not extra_yaml or not extra_yaml.strip():
                continue
            for sc_id, sc_obj in load_custom_scenarios_yaml(extra_yaml).items():
                if sc_id in merged:
                    raise ValueError(f"Duplicate custom scenario id '{sc_id}'.")
                merged[sc_id] = sc_obj
        if prompt:
            compiled = generate_custom_scenario_from_prompt(
                prompt,
                spec,
                use_llm=use_llm,
                allow_fallback=not strict_llm,
            )
            merged[compiled.id] = compiled
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return merged


def _resolve_spec(req: PredictRequest | _BaseSimulateRequest) -> ArchitectureSpec:
    if req.architecture is not None:
        return enrich_architecture(req.architecture.model_copy(deep=True))
    if req.content:
        try:
            return parse_architecture_text(
                req.content,
                fmt=req.format,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
            )
        except LLMError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    raise HTTPException(status_code=400, detail="Provide either 'content' or 'architecture'.")


@router.post("/api/v1/predict")
def api_predict(req: PredictRequest) -> dict[str, Any]:
    spec = _resolve_spec(req)
    custom_map = _resolve_custom_scenarios(
        spec,
        req.custom_scenarios_yaml,
        req.custom_scenario_prompt,
        yaml_list=req.custom_scenarios_yaml_list,
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    try:
        result = predict_actors(
            spec,
            req.scale,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
            custom_scenarios=custom_map or None,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    truncated = req.include_actors and len(result.actors) > req.actor_limit
    sliced_actors = [] if not req.include_actors else result.actors[: req.actor_limit]
    payload = result.model_copy(update={"actors": sliced_actors}).model_dump(mode="json")
    payload["fleet"] = compute_fleet_sizing(spec, result)
    if truncated:
        payload["actors_truncated"] = True
    return payload


@router.post("/api/v1/simulate")
def api_simulate(req: SimulateRequest) -> dict[str, Any]:
    spec = _resolve_spec(req)
    custom_map = _resolve_custom_scenarios(
        spec,
        req.custom_scenarios_yaml,
        req.custom_scenario_prompt,
        yaml_list=req.custom_scenarios_yaml_list,
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    topo_verify = verify_topology(spec)

    est_actors = int((req.scale.total_actors or SCALE_PRESET_TOTALS.get(req.scale.preset, 250)) * req.scale.scale_multiplier)
    is_heavy_vol = getattr(req.scale, "volume_profile", None) in ("high_noise",) or (
        getattr(req.scale, "volume_profile", None) == "realistic" and (est_actors > 150 or req.scale.duration_minutes > 120)
    )
    num_runs = 1 if (est_actors > 500 or is_heavy_vol) else req.candidates
    strategies = build_candidate_strategies(
        spec,
        req.scale,
        num_runs,
        has_custom_scenarios=bool(custom_map),
    )

    evaluated: list[dict[str, Any]] = []
    try:
        shared_plan = (
            req.telemetry_plan
            if req.telemetry_plan is not None
            else generate_telemetry_plan(
                spec,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
                lang=req.lang,
            )
        )
        for strat in strategies:
            run_seed = strat["seed"]
            run_scale = strat["scale"]
            events_slice: list[SecurityEvent] = []
            malicious_for_verify: list[SecurityEvent] = []
            with stream_telemetry(
                spec,
                run_scale,
                telemetry_plan=shared_plan,
                use_llm=False,
                allow_fallback=not req.strict_llm,
                custom_scenarios=custom_map or None,
            ) as stream:
                for ev in stream:
                    if len(events_slice) < req.max_events_returned:
                        events_slice.append(ev)
                    if ev.labels.get("is_malicious") and len(malicious_for_verify) < 2000:
                        malicious_for_verify.append(ev)
            summary = stream.summary or stream.current_summary()
            cohorts = stream.prediction.cohorts
            fleet = compute_fleet_sizing(spec, stream.prediction)
            attack_verify = verify_attack_events(spec, malicious_for_verify)
            campaigns_for_score = build_simulation_campaigns(spec, malicious_for_verify, strip_labels=False)
            campaigns = [] if req.strip_labels else campaigns_for_score
            score = score_simulation_candidate(spec, summary, campaigns_for_score, topo_verify, attack_verify)
            evaluated.append(
                {
                    "strategy_id": strat["strategy_id"],
                    "label_en": strat["label_en"],
                    "label_ko": strat["label_ko"],
                    "seed": run_seed,
                    "telemetry_plan_source": stream.telemetry_plan.source,
                    "events_slice": events_slice,
                    "summary": summary,
                    "cohorts": cohorts,
                    "fleet": fleet,
                    "attack_verify": attack_verify,
                    "campaigns": campaigns,
                    "campaigns_for_score": campaigns_for_score,
                    "score": score,
                }
            )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scores_by_seed = {str(item["seed"]): item["score"] for item in evaluated}
    if len(evaluated) > 1 and req.use_llm:
        judge_inputs = [
            {
                "candidate_id": str(item["seed"]),
                "strategy": item["label_en"],
                "campaigns": [
                    {
                        "scenario": c["scenario_id"],
                        "tactics": c["tactics"],
                        "targets": c["target_components"],
                        "steps": c["step_count"],
                    }
                    for c in item["campaigns_for_score"][:6]
                ],
                "malicious_events": item["summary"].malicious_events,
                "benign_events": item["summary"].benign_events,
            }
            for item in evaluated
        ]
        apply_llm_judge_to_scores(judge_inputs, scores_by_seed, spec, use_llm=req.use_llm, lang=req.lang)
        for item in evaluated:
            item["score"] = scores_by_seed[str(item["seed"])]

    evaluated.sort(key=lambda r: (r["score"].gate_passed, r["score"].total), reverse=True)
    winner = evaluated[0]
    candidate_ranking = [
        {
            "rank": rank,
            "selected": rank == 1,
            "strategy_id": item["strategy_id"],
            "strategy_label_en": item["label_en"],
            "strategy_label_ko": item["label_ko"],
            "seed": item["seed"],
            "campaigns": len(item["campaigns"]),
            "gate_passed": item["score"].gate_passed,
            "disqualified": item["score"].disqualified,
            "score": item["score"].model_dump(mode="json"),
        }
        for rank, item in enumerate(evaluated, start=1)
    ]

    summary = winner["summary"]
    events_slice = winner["events_slice"]
    response: dict[str, Any] = {
        "summary": summary.model_dump(mode="json"),
        "cohorts": [c.model_dump(mode="json") for c in winner["cohorts"]],
        "fleet": winner["fleet"],
        "campaigns": winner["campaigns"],
        "campaigns_stripped": req.strip_labels,
        "selected_seed": winner["seed"],
        "selected_strategy": winner["strategy_id"],
        "telemetry_plan_source": winner["telemetry_plan_source"],
        "telemetry_plan_summary": summarize_telemetry_plan(shared_plan),
        "telemetry_plan": shared_plan.model_dump(mode="json"),
        "domain_profile": {
            "source": shared_plan.source,
            "industry": shared_plan.domain.industry,
            "business_model": shared_plan.domain.business_model,
            "service_summary": shared_plan.domain.service_summary,
            "business_workflows": list(shared_plan.domain.business_workflows),
            "corporate_domain": shared_plan.domain.corporate_domain,
            "actor_weight_multipliers": dict(shared_plan.domain.actor_weight_multipliers),
        },
        "score": winner["score"].model_dump(mode="json"),
        "candidate_ranking": candidate_ranking,
        "export_format": req.export_format,
        "events_returned": len(events_slice),
        "events_truncated": summary.total_events > len(events_slice),
        "verification": {
            "topology": topo_verify.model_dump(mode="json"),
            "attack_chains": winner["attack_verify"].model_dump(mode="json"),
        },
    }

    if req.include_architecture:
        response["architecture"] = spec.model_dump(mode="json")

    if req.export_format in (
        "json",
        "ocsf",
        "cloudtrail",
        "okta",
        "crowdstrike",
        "native",
        "wazuh",
        "windows_event",
        "suricata",
        "zeek",
    ):
        response["events"] = [
            event_to_record(e, fmt=req.export_format, strip_labels=req.strip_labels)
            for e in events_slice
        ]
    else:
        response["raw_output"] = export_events(events_slice, fmt=req.export_format, strip_labels=req.strip_labels)

    return response


def _iter_limited(events: Iterable[SecurityEvent], limit: int | None) -> Iterator[SecurityEvent]:
    it = iter(events)
    close_source = getattr(events, "close", None)
    try:
        yielded = 0
        for ev in it:
            if limit is not None and yielded >= limit:
                break
            yield ev
            yielded += 1
            if limit is not None and yielded >= limit:
                break
    finally:
        close_fn = getattr(it, "close", None)
        if callable(close_fn):
            close_fn()
        if callable(close_source) and close_source is not close_fn:
            close_source()


@router.post("/api/v1/simulate/stream")
def api_simulate_stream(req: StreamSimulateRequest) -> StreamingResponse:
    spec = _resolve_spec(req)
    custom_map = _resolve_custom_scenarios(
        spec,
        req.custom_scenarios_yaml,
        req.custom_scenario_prompt,
        yaml_list=req.custom_scenarios_yaml_list,
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    try:
        stream = stream_telemetry(
            spec,
            req.scale,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
            custom_scenarios=custom_map or None,
            sort_events=req.sort_events,
            chunk_size=req.chunk_size,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    media_types: dict[ExportFormat, str] = {
        "json": "application/json",
        "ndjson": "application/x-ndjson",
        "ocsf": "application/x-ndjson",
        "cloudtrail": "application/x-ndjson",
        "okta": "application/x-ndjson",
        "crowdstrike": "application/x-ndjson",
        "native": "application/x-ndjson",
        "wazuh": "application/x-ndjson",
        "windows_event": "application/x-ndjson",
        "suricata": "application/x-ndjson",
        "zeek": "application/x-ndjson",
        "syslog": "text/plain; charset=utf-8",
        "cef": "text/plain; charset=utf-8",
        "nginx": "text/plain; charset=utf-8",
        "firewall": "text/plain; charset=utf-8",
    }

    def _stream_lines() -> Iterator[str]:
        try:
            yield from iter_export_lines(
                _iter_limited(stream, req.max_events_returned),
                fmt=req.export_format,
                strip_labels=req.strip_labels,
            )
        finally:
            stream.close()

    return StreamingResponse(
        _stream_lines(),
        media_type=media_types[req.export_format],
    )
