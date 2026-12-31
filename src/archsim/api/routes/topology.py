"""Topology parsing, AI generation, attack paths, threat modeling, CTI & scenario compilation routes."""

from __future__ import annotations

import re
import time
from typing import Any, Literal

import yaml
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from archsim.llm.client import LLMConfig, LLMError
from archsim.models import ArchitectureSpec, AssetType, NetworkZone
from archsim.parsers import InputFormat, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.parsers.natural_language import (
    apply_cloud_and_solutions_overrides,
    apply_security_posture,
    apply_topology_generation_options,
    generate_topology_with_harness,
    merge_missing_blueprint_anchors,
)
from archsim.security.cti_analyzer import analyze_cti_text
from archsim.security.rules_gen import evaluate_scenario_detection_coverage
from archsim.security.scoring import score_scenario_candidate
from archsim.security.threat_model import (
    analyze_scenario_threat_frameworks,
    analyze_topology_threat_model,
    build_attack_tree,
    simulate_attack_defense_what_if,
)
from archsim.security.verifier import VerificationReport, verify_custom_scenario, verify_topology
from archsim.simulator.dsl import (
    CustomAttackScenario,
    _infer_missing_movement_fields,
    generate_scenarios_best_of_n,
    load_custom_scenarios_yaml,
)

router = APIRouter(tags=["topology"])

_DEFAULT_FALLBACK_YAML = (
    "name: EnterpriseSaaS\ncomponents:\n"
    "  - id: edge-waf\n    type: waf\n"
    "  - id: eks\n    type: kubernetes\n"
    "  - id: s3\n    type: object_storage\n"
    "  - id: okta\n    type: idp_sso\n"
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



@router.post("/api/v1/parse", response_model=ArchitectureSpec)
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


@router.post("/api/v1/topology/generate")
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


@router.post("/api/v1/topology/attack-paths")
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


@router.post("/api/v1/topology/review")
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


@router.post("/api/v1/threat-model/analyze")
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
            _DEFAULT_FALLBACK_YAML,
            fmt="topology",
            name="ThreatModelTarget",
            use_llm=False,
        )
    return {
        "architecture_name": spec.name,
        "topology_threat_model": analyze_topology_threat_model(spec),
        "attack_tree": build_attack_tree(spec, objective=req.objective, max_branches=6, lang=req.lang),
    }


@router.post("/api/v1/threat-model/what-if")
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
            _DEFAULT_FALLBACK_YAML,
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


@router.post("/api/v1/cti/analyze")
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
            _DEFAULT_FALLBACK_YAML,
            fmt="topology",
            name="CTITarget",
            use_llm=False,
        )
    try:
        return analyze_cti_text(req.cti_text, spec, use_llm=req.use_llm, lang=req.lang)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/v1/scenarios/compile")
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
            _DEFAULT_FALLBACK_YAML,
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

