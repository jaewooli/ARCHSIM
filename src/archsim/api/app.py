"""FastAPI REST API for archsim."""

from __future__ import annotations

import os
from collections.abc import Awaitable, Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse, urlunparse

import httpx
import yaml
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, SecretStr

from archsim import __version__
from archsim.catalog import ACTOR_DISPLAY_NAMES, ASSET_CATALOG, ATTACK_SCENARIOS, SCALE_PRESET_TOTALS
from archsim.evaluator import (
    BenchmarkReport,
    DetectionAlert,
    evaluate_detections,
    evaluate_sigma_rules,
    load_sigma_rules_yaml,
)
from archsim.exporters import ExportFormat, event_to_record, export_events, iter_export_lines
from archsim.llm import LLMConfig, LLMError, set_runtime_llm_config
from archsim.models import ArchitectureSpec, ScaleConfig, SecurityEvent
from archsim.parsers import InputFormat, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.parsers.natural_language import generate_topology_with_harness
from archsim.predictor import predict_actors
from archsim.simulator import stream_telemetry
from archsim.simulator.dsl import (
    CustomAttackScenario,
    generate_custom_scenario_from_prompt,
    generate_scenario_with_harness,
    load_custom_scenarios_yaml,
)
from archsim.verifier import VerificationReport, verify_attack_events, verify_topology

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


@app.middleware("http")
async def _no_cache_static_middleware(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    response = await call_next(request)
    if request.url.path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "no-cache")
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
_FALLBACK_SIGMA_YAML = """title: EDR Credential Dumping & Keychain Extraction
id: archsim-edr-cred-dump
level: critical
logsource:
  category: process_creation
tags:
  - attack.credential_access
  - attack.t1003.001
detection:
  sel:
    CommandLine|contains:
      - sekurlsa
      - lsass
      - /etc/shadow
      - dump-keychain
  condition: sel
"""


class ParseRequest(BaseModel):
    content: str = Field(..., max_length=512_000, description="YAML topology, Terraform HCL, Kubernetes YAML, or natural language text.")
    format: InputFormat = "auto"
    name: str | None = Field(default=None, max_length=200)
    use_llm: bool = True
    strict_llm: bool = False


class TopologyGenerateRequest(BaseModel):
    prompt: str = Field(..., min_length=3, max_length=8_000)
    name: str | None = Field(default=None, max_length=120)
    use_llm: bool = True
    strict_llm: bool = False


class PredictRequest(BaseModel):
    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    scale: ScaleConfig = Field(default_factory=ScaleConfig)
    custom_scenarios_yaml: str | None = Field(default=None, max_length=256_000)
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
    custom_scenario_prompt: str | None = Field(default=None, max_length=4_000)
    export_format: ExportFormat = "json"
    strip_labels: bool = False
    use_llm: bool = True
    strict_llm: bool = False


class SimulateRequest(_BaseSimulateRequest):
    max_events_returned: int = Field(default=1000, ge=1, le=20000)
    include_architecture: bool = False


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
    use_llm: bool = True
    strict_llm: bool = False


class BenchmarkRequest(BaseModel):
    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    scale: ScaleConfig = Field(default_factory=ScaleConfig)
    custom_scenarios_yaml: str | None = Field(default=None, max_length=256_000)
    custom_scenario_prompt: str | None = Field(default=None, max_length=4_000)
    sigma_rules_yaml: str | None = Field(default=None, max_length=256_000)
    alerts: list[DetectionAlert] | None = None
    use_llm: bool = True
    strict_llm: bool = False


def _resolve_custom_scenarios(
    spec: ArchitectureSpec,
    yaml_text: str | None,
    prompt: str | None,
    *,
    use_llm: bool,
    strict_llm: bool,
) -> dict[str, CustomAttackScenario]:
    merged: dict[str, CustomAttackScenario] = {}
    try:
        if yaml_text:
            merged.update(load_custom_scenarios_yaml(yaml_text))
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


def _resolve_spec(req: PredictRequest | _BaseSimulateRequest | BenchmarkRequest) -> ArchitectureSpec:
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


def _redact_url_for_health(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.hostname:
        return None
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname and not parsed.hostname.startswith("[") else parsed.hostname
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


@app.get("/", include_in_schema=False)
def dashboard_index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", headers={"Cache-Control": "no-cache"})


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
        "llm_base_url": _redact_url_for_health(cfg.base_url) if cfg else None,
    }


class LLMRuntimeConfigRequest(BaseModel):
    mode: Literal["rule", "ollama", "gemini", "openai", "custom"]
    model: str | None = Field(default=None, max_length=120)
    base_url: str | None = Field(default=None, max_length=300)
    api_key: str | None = Field(default=None, max_length=300)


def _probe_local_ollama_models(base_host: str = "http://127.0.0.1:11434") -> tuple[bool, list[str]]:
    try:
        resp = httpx.get(f"{base_host}/api/tags", timeout=0.8)
        if resp.status_code != 200:
            return False, []
        data = resp.json()
        models = [
            str(m["name"])
            for m in data.get("models", [])
            if isinstance(m, dict) and m.get("name")
        ]
        return True, models
    except Exception:
        return False, []


def _infer_llm_mode(cfg: LLMConfig | None) -> str:
    if cfg is None:
        return "rule"
    base = (cfg.base_url or "").lower()
    if "11434" in base or "ollama" in base:
        return "ollama"
    if "generativelanguage.googleapis.com" in base:
        return "gemini"
    if "api.openai.com" in base:
        return "openai"
    return "custom"


@app.get("/api/v1/llm/status")
def api_llm_status() -> dict[str, Any]:
    try:
        cfg = LLMConfig.from_env()
    except (LLMError, ValueError, TypeError):
        cfg = None
    ollama_ok, ollama_models = _probe_local_ollama_models()
    return {
        "version": __version__,
        "mode": _infer_llm_mode(cfg),
        "llm_enabled": cfg is not None,
        "llm_model": cfg.model if cfg else None,
        "llm_base_url": _redact_url_for_health(cfg.base_url) if cfg else None,
        "ollama_available": ollama_ok,
        "ollama_models": ollama_models,
    }


@app.post("/api/v1/llm/config")
def api_set_llm_config(req: LLMRuntimeConfigRequest) -> dict[str, Any]:
    if req.mode == "rule":
        set_runtime_llm_config(None)
    elif req.mode == "ollama":
        ollama_ok, ollama_models = _probe_local_ollama_models()
        chosen_model = (req.model or "").strip() or (ollama_models[0] if ollama_models else "llama3.1:latest")
        base_url = (req.base_url or "").strip() or "http://127.0.0.1:11434/v1"
        set_runtime_llm_config(
            LLMConfig(
                api_key=SecretStr("ollama"),
                base_url=base_url,
                model=chosen_model,
                timeout_seconds=90.0,
            )
        )
        return {
            "version": __version__,
            "mode": "ollama",
            "llm_enabled": True,
            "llm_model": chosen_model,
            "llm_base_url": _redact_url_for_health(base_url),
            "ollama_available": ollama_ok,
            "ollama_models": ollama_models,
        }
    elif req.mode == "gemini":
        key = (req.api_key or "").strip()
        if not key:
            raise HTTPException(status_code=422, detail="Gemini mode requires an API key.")
        model = (req.model or "").strip() or "gemini-2.5-flash"
        base_url = "https://generativelanguage.googleapis.com/v1beta/openai"
        set_runtime_llm_config(
            LLMConfig(api_key=SecretStr(key), base_url=base_url, model=model, timeout_seconds=45.0)
        )
    elif req.mode == "openai":
        key = (req.api_key or "").strip()
        if not key:
            raise HTTPException(status_code=422, detail="OpenAI mode requires an API key.")
        model = (req.model or "").strip() or "gpt-4o-mini"
        base_url = "https://api.openai.com/v1"
        set_runtime_llm_config(
            LLMConfig(api_key=SecretStr(key), base_url=base_url, model=model, timeout_seconds=45.0)
        )
    else:
        base_url = (req.base_url or "").strip()
        model = (req.model or "").strip()
        if not base_url or not model:
            raise HTTPException(status_code=422, detail="Custom mode requires both base_url and model.")
        key = (req.api_key or "").strip()
        set_runtime_llm_config(
            LLMConfig(
                api_key=SecretStr(key) if key else None,
                base_url=base_url,
                model=model,
                timeout_seconds=60.0,
            )
        )

    cfg = LLMConfig.from_env()
    return {
        "version": __version__,
        "mode": _infer_llm_mode(cfg),
        "llm_enabled": cfg is not None,
        "llm_model": cfg.model if cfg else None,
        "llm_base_url": _redact_url_for_health(cfg.base_url) if cfg else None,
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

    sigma_path = EXAMPLES_DIR / "sigma_rules.yaml"
    sigma_yaml = sigma_path.read_text(encoding="utf-8") if sigma_path.is_file() else _FALLBACK_SIGMA_YAML
    return {"examples": examples_payload, "sigma_rules_yaml": sigma_yaml}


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
    try:
        spec, topo_report = generate_topology_with_harness(
            req.prompt,
            name=req.name or "Natural Language Architecture",
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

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
            }
            for c in spec.components
        ],
        "edges": [
            {
                "source": e.source,
                "target": e.target,
                "protocol": e.protocol,
            }
            for e in spec.edges
        ],
    }
    yaml_text = yaml.safe_dump(yaml_doc, sort_keys=False, allow_unicode=True)
    return {
        "yaml": yaml_text,
        "architecture": spec.model_dump(mode="json"),
        "used_llm": spec.source_format == "natural_language_llm",
        "component_count": len(spec.components),
        "edge_count": len(spec.edges),
        "verification": topo_report.model_dump(mode="json"),
    }


@app.post("/api/v1/scenarios/compile")
def api_compile_scenarios(req: ScenarioCompileRequest) -> dict[str, Any]:
    if not req.yaml_content and not req.prompt:
        raise HTTPException(status_code=400, detail="Provide either 'yaml_content' or 'prompt'.")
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

    compiled: dict[str, CustomAttackScenario] = {}
    prompt_report: VerificationReport | None = None
    try:
        if req.yaml_content:
            compiled.update(load_custom_scenarios_yaml(req.yaml_content))
        if req.prompt:
            sc_obj, prompt_report = generate_scenario_with_harness(
                req.prompt,
                spec,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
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
    if prompt_report is not None:
        out["verification"] = prompt_report.model_dump(mode="json")
    return out


@app.post("/api/v1/predict")
def api_predict(req: PredictRequest) -> dict[str, Any]:
    spec = _resolve_spec(req)
    custom_map = _resolve_custom_scenarios(
        spec,
        req.custom_scenarios_yaml,
        req.custom_scenario_prompt,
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
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    try:
        events_slice: list[SecurityEvent] = []
        malicious_for_verify: list[SecurityEvent] = []
        with stream_telemetry(
            spec,
            req.scale,
            use_llm=req.use_llm,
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
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    topo_verify = verify_topology(spec)
    attack_verify = verify_attack_events(spec, malicious_for_verify)
    response: dict[str, Any] = {
        "summary": summary.model_dump(mode="json"),
        "cohorts": [c.model_dump(mode="json") for c in cohorts],
        "export_format": req.export_format,
        "events_returned": len(events_slice),
        "events_truncated": summary.total_events > len(events_slice),
        "verification": {
            "topology": topo_verify.model_dump(mode="json"),
            "attack_chains": attack_verify.model_dump(mode="json"),
        },
    }

    if req.include_architecture:
        response["architecture"] = spec.model_dump(mode="json")

    if req.export_format in ("json", "ocsf", "cloudtrail", "okta", "crowdstrike", "native"):
        response["events"] = [
            event_to_record(e, fmt=req.export_format, strip_labels=req.strip_labels)
            for e in events_slice
        ]
    else:
        response["raw_output"] = export_events(events_slice, fmt=req.export_format, strip_labels=req.strip_labels)

    return response


def _iter_limited(events: Iterable[SecurityEvent], limit: int | None) -> Iterator[SecurityEvent]:
    """Yield up to `limit` events (or all if None) while closing the underlying iterator cleanly."""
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
        "syslog": "text/plain; charset=utf-8",
        "cef": "text/plain; charset=utf-8",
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


@app.post("/api/v1/benchmark", response_model=BenchmarkReport)
def api_benchmark(req: BenchmarkRequest) -> BenchmarkReport:
    has_rules = req.sigma_rules_yaml is not None
    has_alerts = req.alerts is not None
    if not has_rules and not has_alerts:
        raise HTTPException(status_code=400, detail="Provide either 'sigma_rules_yaml' or 'alerts'.")
    if has_rules and has_alerts:
        raise HTTPException(status_code=400, detail="Provide either 'sigma_rules_yaml' or 'alerts', not both.")

    spec = _resolve_spec(req)
    custom_map = _resolve_custom_scenarios(
        spec,
        req.custom_scenarios_yaml,
        req.custom_scenario_prompt,
        use_llm=req.use_llm,
        strict_llm=req.strict_llm,
    )
    try:
        if has_rules:
            assert req.sigma_rules_yaml is not None
            compiled_rules = load_sigma_rules_yaml(req.sigma_rules_yaml)
        with stream_telemetry(
            spec,
            req.scale,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
            custom_scenarios=custom_map or None,
            sort_events=False,
        ) as stream:
            if has_rules:
                return evaluate_sigma_rules(stream, compiled_rules)
            assert req.alerts is not None
            return evaluate_detections(stream, req.alerts)
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
