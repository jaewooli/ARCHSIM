from __future__ import annotations

import os
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from archsim import __version__
from archsim.api.routes.live import router as live_router
from archsim.api.routes.llm import redact_url_for_health
from archsim.api.routes.llm import router as llm_router
from archsim.api.routes.refine import router as refine_router
from archsim.api.routes.replay import router as replay_router
from archsim.api.routes.simulate import router as simulate_router
from archsim.api.routes.topology import router as topology_router
from archsim.api.routes.workspace import router as workspace_router
from archsim.api.security import (
    API_RATE_LIMITER,
    apply_security_headers,
    is_api_auth_enabled,
    verify_api_token,
)
from archsim.catalog import ACTOR_DISPLAY_NAMES, ASSET_CATALOG, ATTACK_SCENARIOS, SCALE_PRESET_TOTALS
from archsim.llm.client import LLMConfig, LLMError, load_persisted_llm_config
from archsim.parsers import InputFormat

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
app.include_router(topology_router)
app.include_router(simulate_router)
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
    from archsim.parsers.blueprints import TOPOLOGY_BLUEPRINTS
    from archsim.simulator.dsl_builders import THREAT_GROUP_PROFILES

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
        "blueprints": {
            k: {
                "label": bp["label"],
                "component_count": len(bp["components"]),
                "edge_count": len(bp["edges"]),
            }
            for k, bp in TOPOLOGY_BLUEPRINTS.items()
        },
        "threat_groups": {
            k: {
                "label": prof["label"],
                "actor_category": prof["actor_category"].value,
                "mitre_summary": list(prof["mitre_summary"]),
            }
            for k, prof in THREAT_GROUP_PROFILES.items()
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

