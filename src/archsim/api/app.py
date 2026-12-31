from __future__ import annotations

import os
import re
import time
from collections.abc import Awaitable, Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, Literal

import yaml
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from archsim import __version__
from archsim.api.routes.live import router as live_router
from archsim.api.routes.llm import load_persisted_llm_config, redact_url_for_health
from archsim.api.routes.llm import router as llm_router
from archsim.api.routes.refine import router as refine_router
from archsim.api.routes.replay import router as replay_router
from archsim.api.routes.workspace import router as workspace_router
from archsim.api.security import (
    API_RATE_LIMITER,
    apply_security_headers,
    is_api_auth_enabled,
    verify_api_token,
)
from archsim.api.simulation_helpers import (
    build_candidate_strategies,
    build_simulation_campaigns,
    compute_fleet_sizing,
)
from archsim.catalog import ACTOR_DISPLAY_NAMES, ASSET_CATALOG, ATTACK_SCENARIOS, SCALE_PRESET_TOTALS
from archsim.exporters import ExportFormat, event_to_record, export_events, iter_export_lines
from archsim.llm.client import LLMConfig, LLMError
from archsim.llm.content import TelemetryPlan, generate_telemetry_plan, summarize_telemetry_plan
from archsim.models import ArchitectureSpec, AssetType, NetworkZone, ScaleConfig, SecurityEvent
from archsim.parsers import InputFormat, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.parsers.natural_language import (
    apply_cloud_and_solutions_overrides,
    apply_security_posture,
    apply_topology_generation_options,
    generate_topology_with_harness,
    merge_missing_blueprint_anchors,
)
from archsim.predictor import predict_actors
from archsim.security.cti_analyzer import analyze_cti_text
from archsim.security.rules_gen import evaluate_scenario_detection_coverage
from archsim.security.scoring import apply_llm_judge_to_scores, score_scenario_candidate, score_simulation_candidate
from archsim.security.threat_model import (
    analyze_scenario_threat_frameworks,
    analyze_topology_threat_model,
    build_attack_tree,
    simulate_attack_defense_what_if,
)
from archsim.security.verifier import VerificationReport, verify_attack_events, verify_custom_scenario, verify_topology
from archsim.simulator import stream_telemetry
from archsim.simulator.dsl import (
    CustomAttackScenario,
    _infer_missing_movement_fields,
    generate_custom_scenario_from_prompt,
    generate_scenarios_best_of_n,
    load_custom_scenarios_yaml,
)

app = FastAPI(
    title="archsim — Infrastructure Security Actor & Telemetry Engine",
    version=__version__,
    description=(
        "Predicts all security-log-producing actors (external users, corporate EDR endpoints, "
        "developers, privileged admins, service accounts, CI/CD runners, and threat actors) "
        "from infrastructure architectures and generates multi-format security telemetry."
    ),
)

def _find_default_examples_dir() -> Path:
    env_dir = os.environ.get("ARCHSIM_EXAMPLES_DIR", "").strip()
    if env_dir:
        cand = Path(env_dir)
        if cand.is_dir():
            return cand
    cwd_examples = Path.cwd() / "examples"
    if (cwd_examples / "enterprise_saas.yaml").is_file():
        return cwd_examples
    return Path(__file__).resolve().parents[3] / "examples"


STATIC_DIR = Path(__file__).resolve().parent / "static"
EXAMPLES_DIR = _find_default_examples_dir()
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.include_router(llm_router)
app.include_router(replay_router)
app.include_router(live_router)
app.include_router(refine_router)
app.include_router(workspace_router)
load_persisted_llm_config()


@app.middleware("http")
async def _no_cache_static_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    if request.url.path.startswith("/api/v1/"):
        client_ip = request.client.host if request.client else "unknown"
        allowed, retry_after = API_RATE_LIMITER.check(client_ip)
        if not allowed:
            resp_429 = JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Retry later."},
                headers={"Retry-After": str(retry_after)},
            )
            apply_security_headers(resp_429)
            return resp_429
        if not verify_api_token(request):
            resp_401 = JSONResponse(
                status_code=401,
                content={"detail": "Unauthorized: valid ARCHSIM_API_TOKEN required."},
                headers={"WWW-Authenticate": "Bearer"},
            )
            apply_security_headers(resp_401)
            return resp_401
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "no-cache")
    apply_security_headers(response)
    return response


_DASHBOARD_EXAMPLES: tuple[tuple[str, str, str, InputFormat, str], ...] = (
    (
        "enterprise_saas",
        "Enterprise SaaS (YAML)",
        "enterprise_saas.yaml",
        "topology",
        "name: EnterpriseSaaS\ncomponents:\n  - id: edge-waf\n    type: waf\n  - id: eks\n    type: kubernetes\n  - id: s3\n    type: object_storage\n  - id: okta\n    type: idp_sso\n",
    ),
    (
        "aws_infra",
        "AWS Terraform IaC (.tf)",
        "aws_infra.tf",
        "terraform",
        'resource "aws_lb" "public" { name = "web-alb" }\nresource "aws_s3_bucket" "data" { bucket = "prod-data" }\n',
    ),
    (
        "k8s_workloads",
        "Kubernetes Manifests (YAML)",
        "k8s_workloads.yaml",
        "kubernetes",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n",
    ),
    (
        "korean_nl",
        "Korean Natural Language (.txt)",
        "korean_nl.txt",
        "natural_language",
        "AWS EKS 클러스터, WAF, RDS PostgreSQL, Okta SSO, 사내 CrowdStrike EDR 기반 핀테크 서비스",
    ),
)


class ParseRequest(BaseModel):
    content: str = Field(..., max_length=512_000, description="YAML topology, Terraform HCL, Kubernetes YAML, or natural language text.")
    format: InputFormat = "auto"
    name: str | None = Field(default=None, max_length=200)
    use_llm: bool = True
    strict_llm: bool = False


class TopologyGenerateRequest(BaseModel):
    prompt: str = Field(..., min_length=3, max_length=8_000)
    name: str | None = Field(default=None, max_length=120)
    scale_preset: str | None = Field(default=None, max_length=32)
    arch_pattern: str | None = Field(default=None, max_length=32)
    blueprint: str | None = Field(default=None, max_length=48)
    security_posture: Literal["hardened", "realistic", "vulnerable_lab"] | None = None
    cloud_env: str | None = Field(default=None, max_length=32)
    detail_level: str | None = Field(default=None, max_length=32)
    solutions: str | None = Field(default=None, max_length=600)
    business_context: str | None = Field(default=None, max_length=600)
    use_llm: bool = True
    strict_llm: bool = False
    lang: str = Field(default="en", max_length=8)


class TopologyReviewRequest(BaseModel):
    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    lang: str = Field(default="ko", max_length=8)


class CtiAnalyzeRequest(BaseModel):
    cti_text: str = Field(..., min_length=10, max_length=15_000)
    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    use_llm: bool = True
    lang: str = Field(default="en", max_length=8)


class ThreatModelRequest(BaseModel):
    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    objective: str | None = Field(default=None, max_length=1000)
    lang: str = Field(default="en", max_length=8)


class ThreatModelWhatIfRequest(ThreatModelRequest):
    hardened_components: list[str] = Field(default_factory=list, max_length=32)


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


class ScenarioCompileRequest(BaseModel):
    yaml_content: str | None = Field(default=None, max_length=256_000)
    prompt: str | None = Field(default=None, max_length=4_000)
    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    num_candidates: int = Field(default=3, ge=1, le=5)
    quality_mode: Literal["balanced", "deep"] | None = None
    attacker_profile: str | None = Field(default=None, max_length=40)
    attack_goal: str | None = Field(default=None, max_length=40)
    detail_level: str | None = Field(default=None, max_length=32)
    stealth_level: str | None = Field(default=None, max_length=32)
    threat_group: str | None = Field(default=None, max_length=40)
    execution_mode: Literal["kill_chain", "atomic"] = "kill_chain"
    attack_path_hops: list[str] = Field(default_factory=list)
    use_llm: bool = True
    strict_llm: bool = False
    lang: str = Field(default="en", max_length=8)
    normalize_steps: bool = False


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


@app.get("/", include_in_schema=False)
def dashboard_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-cache"})


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(status_code=204)


@app.get("/health")
def health() -> dict[str, Any]:
    try:
        cfg = LLMConfig.from_env()
    except (LLMError, ValueError, TypeError):
        cfg = None
    return {
        "status": "ok",
        "version": __version__,
        "llm_enabled": cfg is not None,
        "llm_model": cfg.model if cfg else None,
        "llm_base_url": redact_url_for_health(cfg.base_url) if cfg else None,
        "auth_enabled": is_api_auth_enabled(),
    }


@app.get("/api/v1/catalog")
def get_catalog() -> dict[str, Any]:
    return {
        "asset_types": {
            k.value: {
                "default_zone": v.default_zone.value,
                "default_exposure": v.default_exposure,
                "default_vendor": v.default_vendor,
                "log_sources": [ls.value for ls in v.log_sources],
            }
            for k, v in ASSET_CATALOG.items()
        },
        "actor_categories": {
            k.value: {"display_name": name, "nature": nature.value}
            for k, (name, nature) in ACTOR_DISPLAY_NAMES.items()
        },
        "scale_presets": {k.value: v for k, v in SCALE_PRESET_TOTALS.items()},
        "attack_scenarios": {
            k: {
                "name": sc.name,
                "description": sc.description,
                "actor_category": sc.actor_category.value,
                "mitre_tactics": list(sc.mitre_tactics),
                "mitre_techniques": list(sc.mitre_techniques),
                "required_any_assets": [a.value for a in sc.required_any_assets],
            }
            for k, sc in ATTACK_SCENARIOS.items()
        },
    }


@app.get("/api/v1/examples")
def get_examples() -> dict[str, Any]:
    examples_payload: list[dict[str, str]] = []
    for ex_id, label, filename, fmt, fallback in _DASHBOARD_EXAMPLES:
        file_path = EXAMPLES_DIR / filename
        content = file_path.read_text(encoding="utf-8") if file_path.is_file() else fallback
        examples_payload.append({"id": ex_id, "label": label, "format": fmt, "content": content})

    return {"examples": examples_payload}


@app.post("/api/v1/parse", response_model=ArchitectureSpec)
def api_parse(req: ParseRequest) -> ArchitectureSpec:
    try:
        return parse_architecture_text(
            req.content,
            fmt=req.format,
            name=req.name,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/topology/generate")
def api_generate_topology(req: TopologyGenerateRequest) -> dict[str, Any]:
    prompt_text = req.prompt.strip()
    try:
        _has_llm = req.use_llm and LLMConfig.from_env() is not None
    except (LLMError, ValueError, TypeError):
        _has_llm = False
    if _has_llm:
        if req.scale_preset in ("medium", "enterprise"):
            prompt_text += (
                f"\n[Target Organization Scale: {req.scale_preset}] "
                "Include enterprise-grade specialized/singleton control-plane & security assets appropriate for this scale "
                "(such as Bastion, Secrets Manager/Vault, SIEM, DLP, Data Warehouse, IdP/SSO, IAM) where relevant."
            )
        elif req.scale_preset == "small":
            prompt_text += (
                "\n[Target Organization Scale: small] Include standard production perimeter, app, data, identity, and endpoint security tiers."
            )
        if req.arch_pattern == "onprem_3tier":
            prompt_text += (
                "\n[Architecture Pattern: On-Premises 3-Tier] Place public-facing Web Server / Reverse Proxy in 'dmz' (exposure: public), "
                "WAS / App / Business logic in 'private_app' (exposure: internal), and DB / Storage in 'data' (exposure: restricted)."
            )
        elif req.arch_pattern == "cloud_standard":
            prompt_text += (
                "\n[Architecture Pattern: Cloud Standard] Place WAF/CDN/ALB/API Gateway in 'dmz' (exposure: public), "
                "keep web_app and backend services in 'private_app' (exposure: internal), and DB / Storage in 'data' (exposure: restricted)."
            )
        if req.cloud_env and req.cloud_env != "auto":
            prompt_text += f"\n[Cloud / Hosting Environment: {req.cloud_env}] Match vendor names and platform services to this environment."
        if req.detail_level == "simple":
            prompt_text += "\n[Detail Level: simple] Keep the topology concise with 5-8 core components."
        elif req.detail_level == "detailed":
            prompt_text += "\n[Detail Level: detailed] Model a thorough, realistic production topology with 14-22 components including security, observability, identity, and segmented workload/data tiers."
        elif req.detail_level == "standard":
            prompt_text += "\n[Detail Level: standard] Model a balanced production topology with 9-14 components."
        if req.solutions and req.solutions.strip():
            prompt_text += f"\n[Required Solutions / Vendors] Prefer and include these exact security/infra products where appropriate: {req.solutions.strip()}"
        if req.business_context and req.business_context.strip():
            prompt_text += f"\n[Business & Service Context] Reflect this business domain in component naming and description: {req.business_context.strip()}"
        if req.blueprint:
            prompt_text += f"\n[Topology Blueprint: {req.blueprint}] Follow this zone segmentation and core infrastructure skeleton."
        if req.security_posture == "hardened":
            prompt_text += "\n[Security Posture: hardened] Emit empty vulnerabilities: [] on every component."
        elif req.security_posture == "realistic":
            prompt_text += "\n[Security Posture: realistic] Emit at most 1-2 realistic misconfigurations across the entire topology (not on every node)."
        elif req.security_posture == "vulnerable_lab":
            prompt_text += "\n[Security Posture: vulnerable_lab] Emit a focused chainable training path of 4-6 total vulnerabilities across key nodes (max 1-2 per node; do NOT add vulnerabilities to every component)."
        if req.lang == "ko":
            prompt_text += "\n[Output Language] Write human-readable 'name' and 'description' in Korean (keep component 'id', 'type', 'zone', 'exposure' in English)."
    try:
        spec, topo_report = generate_topology_with_harness(
            prompt_text,
            name=req.name or "Natural Language Architecture",
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if spec.description:
        spec.description = re.sub(
            r"\s*\[(Target Organization Scale|Architecture Pattern|Cloud / Hosting Environment|Detail Level|Required Solutions / Vendors|Business & Service Context|Topology Blueprint|Security Posture|Output Language)[^\]]*\][^\n]*",
            "",
            spec.description,
        ).strip() or req.prompt.strip()[:160]
    if spec.source_format != "natural_language_llm":
        spec = apply_topology_generation_options(
            spec,
            scale_preset=req.scale_preset,
            arch_pattern=req.arch_pattern,
            cloud_env=req.cloud_env,
            detail_level=req.detail_level,
            solutions=req.solutions,
            business_context=req.business_context,
            security_posture=req.security_posture,
            blueprint=req.blueprint,
        )
    else:
        if req.blueprint:
            spec = merge_missing_blueprint_anchors(spec, req.blueprint)
        if (req.cloud_env and req.cloud_env != "auto") or (req.solutions and req.solutions.strip()):
            spec = apply_cloud_and_solutions_overrides(
                spec,
                cloud_env=req.cloud_env,
                solutions=req.solutions,
            )
        if req.security_posture:
            spec = apply_security_posture(spec, req.security_posture)
        if req.arch_pattern == "onprem_3tier":
            for comp in spec.components:
                if comp.type == AssetType.WEB_APP and not any(tok in f"{comp.id} {comp.name}".lower() for tok in ("was", "emr", "app", "api", "internal")):
                    comp.zone = NetworkZone.DMZ
                    comp.exposure = "public"

    prev_attempts = topo_report.repair_attempts
    prev_repairs = list(topo_report.repairs)
    topo_report = verify_topology(spec, user_prompt=req.prompt)
    topo_report.repair_attempts = prev_attempts
    topo_report.repairs = prev_repairs

    yaml_doc: dict[str, Any] = {
        "name": spec.name,
        "description": spec.description or req.prompt.strip()[:160],
        "environments": list(spec.environments),
        "components": [
            {
                "id": c.id,
                "name": c.name,
                "type": c.type.value if hasattr(c.type, "value") else str(c.type),
                "zone": c.zone.value if hasattr(c.zone, "value") else str(c.zone),
                "vendor": c.vendor,
                "exposure": str(c.exposure),
                **({"criticality": c.criticality} if c.criticality else {}),
                **({"vulnerabilities": list(c.vulnerabilities)} if c.vulnerabilities else {}),
                **({"metadata": dict(c.metadata)} if c.metadata else {}),
            }
            for c in spec.components
        ],
        "edges": [
            {
                "source": e.source,
                "target": e.target,
                "protocol": e.protocol,
                **({"edge_type": e.edge_type} if e.edge_type != "network" else {}),
                **({"allowed_ports": list(e.allowed_ports)} if e.allowed_ports else {}),
                **({"description": e.description} if e.description else {}),
            }
            for e in spec.edges
        ],
    }
    yaml_text = yaml.safe_dump(yaml_doc, sort_keys=False, allow_unicode=True)
    attack_paths_info = _summarize_attack_paths_and_chokes(spec)
    try:
        llm_configured = LLMConfig.from_env() is not None
    except (LLMError, ValueError, TypeError):
        llm_configured = False
    llm_warnings = [
        w for w in (spec.warnings or [])
        if "llm" in w.lower() or "fell back" in w.lower()
    ]
    return {
        "yaml": yaml_text,
        "architecture": spec.model_dump(mode="json"),
        "used_llm": spec.source_format == "natural_language_llm",
        "llm_configured": llm_configured,
        "llm_warnings": llm_warnings,
        "component_count": len(spec.components),
        "edge_count": len(spec.edges),
        "verification": topo_report.model_dump(mode="json"),
        "threat_model": analyze_topology_threat_model(spec),
        **attack_paths_info,
    }


def _summarize_attack_paths_and_chokes(spec: ArchitectureSpec) -> dict[str, Any]:
    from collections import Counter

    from archsim.simulator.context import TopologyContext
    from archsim.simulator.threats.graph_path import find_attack_paths

    topo_ctx = TopologyContext(spec)
    raw_paths = find_attack_paths(topo_ctx, max_hops=5, include_internal=True)
    paths_out: list[dict[str, Any]] = []
    choke_counter: Counter[str] = Counter()
    for idx, raw_path in enumerate(raw_paths[:10]):
        hop_ids: list[str] = []
        for item in raw_path:
            node = item[0] if isinstance(item, tuple) else item
            nid = node.id if hasattr(node, "id") else str(node)
            if nid and (not hop_ids or hop_ids[-1] != nid):
                hop_ids.append(nid)
        if len(hop_ids) < 2:
            continue
        inter = hop_ids[1:-1] if len(hop_ids) >= 3 else [hop_ids[0]]
        for h in inter:
            choke_counter[h] += 1
        choke = inter[0]
        paths_out.append(
            {
                "id": f"path_{idx + 1}",
                "hops": hop_ids,
                "target": hop_ids[-1],
                "choke_point": choke,
                "label": " → ".join(hop_ids),
            }
        )
    chokes_out = [
        {"component_id": cid, "path_count": cnt}
        for cid, cnt in choke_counter.most_common(5)
    ]
    return {"attack_paths": paths_out, "choke_points": chokes_out}


@app.post("/api/v1/topology/attack-paths")
def api_topology_attack_paths(req: TopologyReviewRequest) -> dict[str, Any]:
    """Return discovered attack paths and choke points for the current topology."""
    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content:
        try:
            spec = parse_architecture_text(req.content, fmt=req.format, use_llm=False)
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        raise HTTPException(status_code=400, detail="Provide either 'content' or 'architecture'.")
    return _summarize_attack_paths_and_chokes(spec)


@app.post("/api/v1/topology/review")
def api_review_topology(req: TopologyReviewRequest) -> dict[str, Any]:
    """Run deterministic T-INV verification plus an optional LLM security-architecture review."""
    from archsim.llm.client import OpenAICompatibleLLMClient

    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content:
        try:
            spec = parse_architecture_text(req.content, fmt=req.format, use_llm=False)
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        raise HTTPException(status_code=400, detail="Provide either 'content' or 'architecture'.")

    det_report = verify_topology(spec)
    cfg = None
    try:
        cfg = LLMConfig.from_env()
    except (LLMError, ValueError, TypeError):
        cfg = None

    if cfg is None:
        return {
            "used_llm": False,
            "score": round(100 * det_report.checks_passed / max(1, det_report.checks_total)),
            "verdict": "Rule Check Only",
            "summary": (
                "LLM 모드가 연결되어 있지 않아 규칙 기반 불변식 검사(T-INV-1..7)만 수행했습니다."
                if req.lang == "ko"
                else "No LLM configured; showing deterministic T-INV-1..7 report only."
            ),
            "issues": [
                {"severity": i.severity, "target": i.target, "message": f"[{i.code}] {i.message}", "suggestion": ""}
                for i in (*det_report.errors, *det_report.warnings)
            ],
            "deterministic": det_report.model_dump(mode="json"),
        }

    lang_name = "Korean" if req.lang == "ko" else "English"
    topo_brief = {
        "name": spec.name,
        "components": [
            {"id": c.id, "type": c.type.value, "zone": c.zone.value, "exposure": c.exposure, "vendor": c.vendor}
            for c in spec.components
        ],
        "edges": [{"source": e.source, "target": e.target, "protocol": e.protocol} for e in spec.edges],
        "deterministic_issues": [f"[{i.code}] {i.target}: {i.message}" for i in (*det_report.errors, *det_report.warnings)],
    }
    sys_prompt = (
        f"You are a senior security architect auditing an infrastructure topology for realistic network segmentation, "
        f"DMZ vs internal placement, missing security controls, and logical attack-path soundness. "
        f"Respond ONLY with raw JSON in {lang_name}: "
        '{"score": 0-100, "verdict": "short label", "summary": "1-2 sentence summary", '
        '"issues": [{"severity": "high|medium|low", "target": "component_id or general", "message": "...", "suggestion": "..."}]}.'
    )
    try:
        client = OpenAICompatibleLLMClient(cfg)
        review = client.complete_json(sys_prompt, f"Review this topology:\n{topo_brief}")
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=f"LLM review failed: {exc}") from exc

    if not isinstance(review, dict):
        raise HTTPException(status_code=502, detail="LLM review returned invalid JSON.")

    raw_score = review.get("score", 70)
    try:
        num_score = float(raw_score) if not isinstance(raw_score, bool) else 70.0
    except (TypeError, ValueError):
        num_score = 70.0
    return {
        "used_llm": True,
        "model": cfg.model,
        "score": int(max(0, min(100, num_score))),
        "verdict": str(review.get("verdict") or ""),
        "summary": str(review.get("summary") or ""),
        "issues": review.get("issues") if isinstance(review.get("issues"), list) else [],
        "deterministic": det_report.model_dump(mode="json"),
    }


@app.post("/api/v1/threat-model/analyze")
def api_threat_model_analyze(req: ThreatModelRequest) -> dict[str, Any]:
    """Run formal DFD Trust Boundary / STRIDE / Zero-Trust analysis and build a Schneier AND/OR Attack Tree."""
    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content:
        try:
            spec = parse_architecture_text(req.content, fmt=req.format, use_llm=False)
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        spec = parse_architecture_text(
            _DASHBOARD_EXAMPLES[0][4],
            fmt="topology",
            name="ThreatModelTarget",
            use_llm=False,
        )
    return {
        "architecture_name": spec.name,
        "topology_threat_model": analyze_topology_threat_model(spec),
        "attack_tree": build_attack_tree(spec, objective=req.objective, max_branches=6, lang=req.lang),
    }


@app.post("/api/v1/threat-model/what-if")
def api_threat_model_what_if(req: ThreatModelWhatIfRequest) -> dict[str, Any]:
    """Evaluate an Attack-Defense Tree counterfactual when hardening selected cut-set components."""
    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content:
        try:
            spec = parse_architecture_text(req.content, fmt=req.format, use_llm=False)
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        spec = parse_architecture_text(
            _DASHBOARD_EXAMPLES[0][4],
            fmt="topology",
            name="ThreatModelTarget",
            use_llm=False,
        )
    tree = build_attack_tree(spec, objective=req.objective, max_branches=6, lang=req.lang)
    return {
        "architecture_name": spec.name,
        "what_if": simulate_attack_defense_what_if(tree, req.hardened_components),
        "attack_tree": tree,
    }


@app.post("/api/v1/cti/analyze")
def api_cti_analyze(req: CtiAnalyzeRequest) -> dict[str, Any]:
    """Analyze raw CTI/CVE advisory text and map affected assets onto the active topology."""
    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content:
        try:
            spec = parse_architecture_text(req.content, fmt=req.format, use_llm=False)
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        spec = parse_architecture_text(
            _DASHBOARD_EXAMPLES[0][4],
            fmt="topology",
            name="CTITarget",
            use_llm=False,
        )
    try:
        return analyze_cti_text(req.cti_text, spec, use_llm=req.use_llm, lang=req.lang)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/v1/scenarios/compile")
def api_compile_scenarios(req: ScenarioCompileRequest) -> dict[str, Any]:
    if not req.yaml_content and not req.prompt and not req.threat_group and not req.attack_path_hops:
        raise HTTPException(status_code=400, detail="Provide 'yaml_content', 'prompt', 'threat_group', or 'attack_path_hops'.")
    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content:
        try:
            spec = parse_architecture_text(
                req.content,
                fmt=req.format,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
            )
        except LLMError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        spec = parse_architecture_text(
            _DASHBOARD_EXAMPLES[0][4],
            fmt="topology",
            name="CustomDSLTarget",
            use_llm=False,
        )

    t_start = time.perf_counter()
    compiled: dict[str, CustomAttackScenario] = {}
    prompt_report: VerificationReport | None = None
    ranked_candidates: list[dict[str, Any]] = []
    try:
        if req.yaml_content:
            loaded_yaml = load_custom_scenarios_yaml(req.yaml_content)
            if req.normalize_steps:
                for sid, sc_item in list(loaded_yaml.items()):
                    loaded_yaml[sid] = sc_item.model_copy(
                        update={
                            "steps": _infer_missing_movement_fields(
                                sc_item.steps, spec, actor_category=sc_item.actor_category
                            )
                        }
                    )
            compiled.update(loaded_yaml)
        if req.prompt or req.threat_group or req.attack_path_hops:
            sc_prompt_text = (req.prompt or "").strip()
            if not sc_prompt_text:
                if req.attack_path_hops:
                    sc_prompt_text = f"Follow exact attack path: {' -> '.join(req.attack_path_hops)}"
                elif req.threat_group:
                    sc_prompt_text = f"Emulate threat group {req.threat_group} against the current topology"
            try:
                _sc_has_llm = req.use_llm and LLMConfig.from_env() is not None
            except (LLMError, ValueError, TypeError):
                _sc_has_llm = False
            if _sc_has_llm:
                if req.threat_group and req.threat_group != "auto":
                    sc_prompt_text += f"\n[Threat Group Profile: {req.threat_group}] Emulate this adversary's TTPs and Fact-Chaining."
                if req.execution_mode == "atomic":
                    sc_prompt_text += "\n[Execution Mode: atomic] Emit a focused 1-2 step atomic TTP test (Stratus Red Team style) for rapid Wazuh rule validation."
                if req.attack_path_hops:
                    sc_prompt_text += f"\n[Target Attack Path] Follow these exact component hops in order: {' -> '.join(req.attack_path_hops)}"
                if req.attacker_profile and req.attacker_profile != "auto":
                    sc_prompt_text += f"\n[Attacker Profile: {req.attacker_profile}] Use actor_category='{req.attacker_profile}'."
                if req.attack_goal and req.attack_goal != "auto":
                    sc_prompt_text += f"\n[Primary Attack Objective: {req.attack_goal}] Build the kill-chain toward this objective."
                if req.detail_level == "concise":
                    sc_prompt_text += "\n[Detail Level: concise] Generate a focused 3-4 step kill-chain."
                elif req.detail_level == "deep":
                    sc_prompt_text += "\n[Detail Level: deep] Generate a detailed 7-9 step multi-hop forensic kill-chain with rich realistic details."
                elif req.detail_level == "standard":
                    sc_prompt_text += "\n[Detail Level: standard] Generate a balanced 5-6 step kill-chain."
                if req.stealth_level == "stealth":
                    sc_prompt_text += "\n[Stealth Style: stealth] Favor low-noise living-off-the-land, valid accounts, and slow credential/data collection."
                elif req.stealth_level == "noisy":
                    sc_prompt_text += "\n[Stealth Style: noisy] Include aggressive scanning, brute-force, or high-impact noisy actions."
            eff_mode: Literal["balanced", "deep"] = req.quality_mode or "deep"
            eff_candidates = min(2, req.num_candidates) if eff_mode == "balanced" else req.num_candidates
            sc_obj, prompt_report, ranked_candidates = generate_scenarios_best_of_n(
                sc_prompt_text,
                spec,
                num_candidates=eff_candidates,
                quality_mode=eff_mode,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
                lang=req.lang,
                attacker_profile=req.attacker_profile,
                attack_goal=req.attack_goal,
                detail_level=req.detail_level,
                stealth_level=req.stealth_level,
                threat_group=req.threat_group if req.threat_group != "auto" else None,
                execution_mode=req.execution_mode,
                attack_path_hops=req.attack_path_hops or None,
            )
            compiled[sc_obj.id] = sc_obj
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scenarios_dumped = [sc.model_dump(mode="json") for sc in compiled.values()]
    yaml_text = yaml.safe_dump({"scenarios": scenarios_dumped}, sort_keys=False, allow_unicode=True)
    out: dict[str, Any] = {
        "count": len(compiled),
        "scenarios": scenarios_dumped,
        "yaml": yaml_text,
    }
    if compiled and prompt_report is None:
        first_sc = next(iter(compiled.values()))
        prompt_report = verify_custom_scenario(first_sc, spec)
        det_score = score_scenario_candidate(first_sc, spec, prompt_report, prompt=req.prompt or "")
        out["best_score"] = det_score.model_dump(mode="json")
    if prompt_report is not None:
        out["verification"] = prompt_report.model_dump(mode="json")
    if ranked_candidates:
        out["candidates"] = ranked_candidates
        out["best_score"] = ranked_candidates[0]["score"]
    if compiled:
        first_sc = next(iter(compiled.values()))
        out["detection_coverage"] = evaluate_scenario_detection_coverage(first_sc, spec)
        out["threat_frameworks"] = analyze_scenario_threat_frameworks(first_sc, spec)
    out["attack_tree"] = build_attack_tree(spec, objective=req.prompt, max_branches=5, lang=req.lang)
    out["quality_mode"] = req.quality_mode or "deep"
    out["generation_timing_ms"] = round((time.perf_counter() - t_start) * 1000.0, 1)
    return out


@app.post("/api/v1/predict")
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


@app.post("/api/v1/simulate")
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


@app.post("/api/v1/simulate/stream")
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
