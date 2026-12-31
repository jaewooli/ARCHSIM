from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from archsim.llm.client import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import ArchitectureSpec, LogSourceType, NetworkZone, SimulationSummary
from archsim.security.verifier import VerificationReport

if TYPE_CHECKING:
    from archsim.simulator.dsl import CustomAttackScenario

_KC_PHASE_INITIAL = frozenset({"Reconnaissance", "Initial Access"})
_KC_PHASE_FOOTHOLD = frozenset({"Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access"})
_KC_PHASE_SPREAD = frozenset({"Discovery", "Lateral Movement"})
_KC_PHASE_OBJECTIVE = frozenset({"Collection", "Command and Control", "Exfiltration", "Impact"})

_RUBRIC_WEIGHTS: dict[str, float] = {
    "path_realism": 0.25,
    "movement_and_causality": 0.25,
    "vector_specificity": 0.20,
    "triage_and_correlation": 0.20,
    "objective_and_crown_jewel": 0.10,
}

_SIM_RUBRIC_WEIGHTS: dict[str, float] = {
    "path_realism": 0.25,
    "kill_chain_progression": 0.25,
    "vector_specificity": 0.20,
    "telemetry_visibility": 0.20,
    "signal_realism": 0.10,
}

_LLM_JUDGE_SYSTEM_PROMPT = """You are a senior Purple-Team & SOC Detection Engineer acting as an impartial evaluator.
You will receive a target infrastructure topology (components, zones, vulnerabilities, network & identity_trust edges)
and a list of Hard-Gate-verified attack scenario candidates with full step details.
Evaluate EACH candidate strictly on realism and SOC value (do NOT reward verbosity).
Penalize heavily if a scenario stalls on the same node 3+ times or lacks explicit vertical/horizontal movement vectors.
Calibration rules:
- Evaluate each step's `log_source` strictly against the `log_sources` declared on its `target_component` in the input topology (for example, if a Kubernetes cluster supports `["k8s_audit", "cloud_audit"]`, `k8s_audit` pod exec/token events are valid — do NOT penalize for not targeting an unrelated `edr` SaaS control plane).
- Scenarios model attacker kill-chain steps only; passive SIEM ingestion (`-> siem`) occurs automatically outside scenario steps and must NOT be penalized as missing.
- A `blocked` perimeter probe step (e.g., WAF block) never grants attacker facts in the verifier; do NOT penalize an evasion step for not referencing a blocked step in `requires_facts` — judge blocked-to-evasion continuity by `movement_vector` and `details.evasion_technique`.
Return ONLY a JSON object with this exact schema:
{
  "judgments": [
    {
      "candidate_id": "<exact id from input>",
      "hop_progression_1_to_5": 4,
      "movement_clarity_1_to_5": 4,
      "causality_and_facts_1_to_5": 4,
      "soc_triage_value_1_to_5": 5,
      "topology_fit_1_to_5": 4,
      "rationale": "<concise 1-sentence justification>",
      "critiques": ["<specific weakness 1>", "<specific weakness 2>"],
      "improvement_hint": "<concrete 1-sentence fix if any score <= 3, else empty string>"
    }
  ]
}"""


class RubricMetric(BaseModel):
    """Single normalized 0.0-1.0 rubric dimension with transparent formula explanation."""

    key: str
    raw_ratio: float = Field(ge=0.0, le=1.0)
    weight: float = Field(ge=0.0, le=1.0)
    points: float = Field(ge=0.0, le=100.0)
    explanation: str


class ScoreBreakdown(BaseModel):
    """3-stage score: Hard Gate -> 0-100 Normalized Rubric -> Optional LLM-as-a-Judge."""

    gate_passed: bool
    disqualified: bool = False
    disqualification_reason: str = ""
    mode: Literal["disqualified", "deterministic_rubric", "hybrid_rubric_llm"] = "deterministic_rubric"
    total: float = Field(ge=0.0, le=100.0)
    rubric_score: float = Field(ge=0.0, le=100.0)
    llm_judge_score: float | None = Field(default=None, ge=0.0, le=100.0)
    llm_rationale: str = ""
    llm_critiques: list[str] = Field(default_factory=list)
    llm_improvement_hint: str = ""
    metrics: list[RubricMetric] = Field(default_factory=list)
    summary: str = ""


def _count_kc_phases(tactics: set[str]) -> int:
    phases = 0
    if tactics & _KC_PHASE_INITIAL:
        phases += 1
    if tactics & _KC_PHASE_FOOTHOLD:
        phases += 1
    if tactics & _KC_PHASE_SPREAD:
        phases += 1
    if tactics & _KC_PHASE_OBJECTIVE:
        phases += 1
    return phases


def _disqualified_score(reason: str) -> ScoreBreakdown:
    return ScoreBreakdown(
        gate_passed=False,
        disqualified=True,
        disqualification_reason=reason,
        mode="disqualified",
        total=0.0,
        rubric_score=0.0,
        metrics=[],
        summary=f"DISQUALIFIED (Hard Gate failed): {reason}",
    )


def score_scenario_candidate(
    scenario: CustomAttackScenario,
    spec: ArchitectureSpec,
    report: VerificationReport,
    prompt: str = "",
    *,
    raw_steps: list[Any] | None = None,
) -> ScoreBreakdown:
    """Stage 1 (Hard Gate) + Stage 2 (0-1 Normalized Rubric) for a CustomAttackScenario."""
    if not report.passed or len(report.errors) > 0:
        first_err = f"[{report.errors[0].code}] {report.errors[0].message}" if report.errors else "invariant violation"
        return _disqualified_score(first_err)

    steps = scenario.steps
    n_steps = max(1, len(steps))
    valid_ids = {c.id for c in spec.components}
    edge_pairs = {(e.source, e.target) for e in spec.edges} | {(e.target, e.source) for e in spec.edges}

    first_by_type: dict[str, str] = {}
    for c in spec.components:
        t_val = c.type.value if hasattr(c.type, "value") else str(c.type)
        first_by_type.setdefault(t_val, c.id)
    targeted: list[str] = []
    for s in steps:
        if s.target_component and s.target_component in valid_ids:
            targeted.append(s.target_component)
        elif getattr(s, "preferred_asset_types", None):
            for pat in s.preferred_asset_types:
                t_val = pat.value if hasattr(pat, "value") else str(pat)
                if t_val in first_by_type:
                    targeted.append(first_by_type[t_val])
                    break
    # Axis 1: Path Realism — real cross-node edge hops ONLY (NO a == b free pass!) + stalling penalty
    if len(targeted) >= 2:
        hop_total = len(targeted) - 1
        real_edge_hops = 0
        same_node_repeats = 0
        for a, b in zip(targeted, targeted[1:], strict=False):
            if a == b:
                same_node_repeats += 1
            elif (a, b) in edge_pairs:
                real_edge_hops += 1
        unique_ratio = len(set(targeted)) / min(len(targeted), 4)
        unique_ratio = min(1.0, unique_ratio)
        # Allow 1 local same-node step (vertical privesc); penalize extra repeats + ping-pong revisits
        revisit_count = max(0, len(targeted) - len(set(targeted)) - same_node_repeats)
        excess_stalls = max(0, same_node_repeats - 1)
        cross_ratio = real_edge_hops / max(1, hop_total - min(1, same_node_repeats))
        stall_penalty = min(0.6, excess_stalls * 0.25 + revisit_count * 0.15)
        path_ratio = max(0.0, min(1.0, (0.65 * cross_ratio + 0.35 * unique_ratio) - stall_penalty))
        path_exp = (
            f"real edge hops {real_edge_hops}/{hop_total}, unique {len(set(targeted))}, "
            f"stalls {same_node_repeats}"
            + (f", revisits {revisit_count}" if revisit_count else "")
        )
    else:
        path_ratio = 0.85 if targeted else 0.4
        path_exp = f"single-target step ({len(targeted)} asset)"

    # Axis 2: Movement structure & Fact-Chaining causality (penalize non-blocking realism warnings)
    tactics = {s.mitre_tactic for s in steps if s.mitre_tactic}
    phases_hit = _count_kc_phases(tactics)
    mtypes = {getattr(s, "movement_type", None) for s in steps if getattr(s, "movement_type", None)}
    has_facts = any(getattr(s, "produces_facts", None) for s in steps) and any(getattr(s, "requires_facts", None) for s in steps)
    move_div = min(1.0, len(mtypes) / (1.0 if n_steps == 1 else min(3.0, float(n_steps))))
    fact_bonus = 0.25 if (has_facts or n_steps == 1) else 0.0
    _warn_codes = ("S-INV-PORT", "S-INV-TELEM", "S-INV-POSTURE", "S-INV-FACT", "S-INV-CRED")
    realism_warn_cnt = sum(1 for w in report.warnings if getattr(w, "code", "") in _warn_codes)
    warn_penalty = min(0.30, 0.10 * realism_warn_cnt)
    mov_ratio = max(0.0, min(1.0, 0.45 * (phases_hit / 4.0) + 0.30 * move_div + fact_bonus - warn_penalty))
    mov_exp = (
        f"{phases_hit}/4 phases, {len(mtypes)} move types, facts={'yes' if has_facts else 'no'}"
        + (f", warns=-{round(warn_penalty * 100)}%" if realism_warn_cnt else "")
    )

    # Axis 3: Movement Vector Specificity (explicit source -> target + vertical/horizontal vector)
    use_raw = raw_steps is not None and len(raw_steps) == len(steps)
    vec_hits = 0.0
    for idx_v, s in enumerate(steps):
        raw_v = raw_steps[idx_v] if use_raw and raw_steps is not None else s
        has_mtype = bool(getattr(raw_v, "movement_type", None))
        has_vec = len(str(getattr(raw_v, "movement_vector", "") or "").strip()) >= 4
        has_src = bool(getattr(raw_v, "source_component", None))
        raw_score = (1.0 if has_mtype else 0.0) * 0.35 + (1.0 if has_vec else 0.0) * 0.40 + (1.0 if has_src else 0.0) * 0.25
        if use_raw and raw_score < 1.0:
            # Small partial credit when auto-healing filled missing movement annotations
            h_mtype = bool(getattr(s, "movement_type", None))
            h_vec = len(str(getattr(s, "movement_vector", "") or "").strip()) >= 4
            h_src = bool(getattr(s, "source_component", None))
            healed_extra = (
                (0.10 if (h_mtype and not has_mtype) else 0.0)
                + (0.10 if (h_vec and not has_vec) else 0.0)
                + (0.05 if (h_src and not has_src) else 0.0)
            )
            raw_score = min(1.0, raw_score + healed_extra)
        vec_hits += raw_score
    vec_ratio = min(1.0, vec_hits / n_steps)
    vec_exp = f"movement/vector completeness {round(vec_ratio * 100)}% ({n_steps} steps)"

    # Axis 4: 60-Second SOC Triage Context & Correlation Bursts
    comp_by_id = {c.id: c for c in spec.components}
    healed_fills = 0
    triage_sum = 0.0
    for idx_s, s in enumerate(steps):
        d = s.details or {}
        raw_s = raw_steps[idx_s] if use_raw and raw_steps is not None else None
        raw_d = (raw_s.details or {}) if raw_s is not None else d
        score_s = 0.0

        # src_ip / source_component: full 0.25 if present in raw LLM output, partial 0.10 if auto-healed
        raw_has_src = any(k in raw_d for k in ("src_ip", "client_ip", "attacker_ip")) or (
            raw_s is not None and bool(getattr(raw_s, "source_component", None))
        )
        healed_has_src = any(k in d for k in ("src_ip", "client_ip", "attacker_ip")) or bool(
            getattr(s, "source_component", None)
        )
        if use_raw:
            if raw_has_src:
                score_s += 0.25
            elif healed_has_src:
                score_s += 0.10
                healed_fills += 1
        elif healed_has_src:
            score_s += 0.25

        src_comp = comp_by_id.get(s.source_component or "")
        dst_comp = comp_by_id.get(s.target_component or "")
        is_ext_perimeter = s.log_source in (
            LogSourceType.WAF,
            LogSourceType.HTTP_ACCESS,
            LogSourceType.FIREWALL,
        ) and (
            s.source_component in (None, "external")
            or (src_comp is not None and src_comp.zone in (NetworkZone.DMZ, NetworkZone.INTERNET))
            or (dst_comp is not None and dst_comp.zone in (NetworkZone.DMZ, NetworkZone.INTERNET))
        )
        actor_keys: tuple[str, ...] = ("user", "role_arn", "access_key_id", "stolen_token")
        if is_ext_perimeter:
            actor_keys = actor_keys + ("user_agent", "http_method")
        if any(k in d for k in actor_keys):
            score_s += 0.25

        # session_id: full 0.25 if present in raw LLM output, partial 0.10 if auto-healed
        raw_has_sess = any(k in raw_d for k in ("session_id", "correlation_session"))
        healed_has_sess = any(k in d for k in ("session_id", "correlation_session"))
        if use_raw:
            if raw_has_sess:
                score_s += 0.25
            elif healed_has_sess:
                score_s += 0.10
                healed_fills += 1
        elif healed_has_sess:
            score_s += 0.25

        if any(
            k in d
            for k in (
                "command_line",
                "uri_path",
                "query",
                "cve",
                "namespace",
                "bucket",
                "db_name",
                "workflow",
                "pod_name",
                "object_key",
                "evasion_technique",
                "sql_statement",
                "database",
                "query_name",
                "file_path",
                "process_name",
                "attachment",
                "api_operation",
            )
        ):
            score_s += 0.25
        triage_sum += score_s
    triage_field_ratio = triage_sum / n_steps
    used_sources = len({s.log_source for s in steps})
    avail_sources = max(1, min(4, len(spec.detected_log_sources or [])))
    src_ratio = min(1.0, used_sources / avail_sources)
    has_burst = any((getattr(s, "burst_count", 1) or 1) > 1 for s in steps)
    triage_ratio = min(1.0, 0.55 * triage_field_ratio + 0.30 * src_ratio + (0.15 if has_burst else 0.0))
    triage_exp = (
        f"triage {round(triage_field_ratio * 100)}%, sources {used_sources}/{avail_sources}, "
        f"burst={'yes' if has_burst else 'no'}"
        + (f" ({healed_fills} auto-filled)" if healed_fills > 0 else "")
    )

    # Axis 5: Crown Jewel Objective & Prompt Alignment
    cj_ids = {c.id for c in spec.components if c.criticality == "tier0_crown_jewel"}
    hits_cj = any(
        (s.target_component in cj_ids and s.outcome not in ("blocked", "failure"))
        for s in steps
    )
    cleaned_prompt = re.sub(r"\[[^\]]+\][^\n]*", "", prompt or "")
    p_tokens = {tok for tok in re.findall(r"[a-z0-9가-힣ぁ-んァ-ヶ一-龯]{2,}", cleaned_prompt.lower())} if cleaned_prompt.strip() else set()
    if p_tokens:
        sc_blob = (
            f"{scenario.id} {scenario.name} {scenario.description} "
            + " ".join(f"{s.action} {s.mitre_tactic} {s.mitre_technique} {s.target_component or ''}" for s in steps)
        ).lower()
        hits = sum(1 for tok in p_tokens if tok in sc_blob)
        align_ratio = min(1.0, hits / min(len(p_tokens), 6))
    else:
        align_ratio = min(1.0, len(set(targeted)) / max(1, min(3, len(spec.components))))
    obj_ratio = min(1.0, (0.5 if hits_cj else 0.2) + 0.5 * align_ratio)
    obj_exp = f"crown_jewel={'yes' if hits_cj else 'no'}, align={round(align_ratio * 100)}%"

    ratios = {
        "path_realism": (path_ratio, path_exp),
        "movement_and_causality": (mov_ratio, mov_exp),
        "vector_specificity": (vec_ratio, vec_exp),
        "triage_and_correlation": (triage_ratio, triage_exp),
        "objective_and_crown_jewel": (obj_ratio, obj_exp),
    }
    metrics = [
        RubricMetric(
            key=k,
            raw_ratio=round(r, 3),
            weight=_RUBRIC_WEIGHTS[k],
            points=round(r * _RUBRIC_WEIGHTS[k] * 100.0, 1),
            explanation=exp,
        )
        for k, (r, exp) in ratios.items()
    ]
    rubric_score = round(min(100.0, sum(m.points for m in metrics)), 1)
    return ScoreBreakdown(
        gate_passed=True,
        disqualified=False,
        mode="deterministic_rubric",
        total=rubric_score,
        rubric_score=rubric_score,
        metrics=metrics,
        summary=f"Gate PASS · Rubric {rubric_score}/100 ({phases_hit}/4 phases · {used_sources} sources)",
    )


def score_simulation_candidate(
    spec: ArchitectureSpec,
    summary: SimulationSummary,
    campaigns: list[dict[str, Any]],
    topo_report: VerificationReport,
    attack_report: VerificationReport,
) -> ScoreBreakdown:
    """Stage 1 (Hard Gate) + Stage 2 (0-1 Normalized Rubric) for a completed simulation run."""
    if not topo_report.passed or not attack_report.passed or topo_report.errors or attack_report.errors:
        all_errs = list(topo_report.errors) + list(attack_report.errors)
        first_err = f"[{all_errs[0].code}] {all_errs[0].message}" if all_errs else "invariant violation"
        return _disqualified_score(first_err)

    edge_pairs = {(e.source, e.target) for e in spec.edges} | {(e.target, e.source) for e in spec.edges}
    valid_ids = {c.id for c in spec.components}
    all_steps = [s for c in campaigns for s in (c.get("steps") or [])]

    if all_steps:
        non_blind = sum(1 for s in all_steps if not s.get("is_blind_probe"))
        non_blind_ratio = non_blind / len(all_steps)
        hop_total = 0
        hop_connected = 0
        for camp in campaigns:
            # Collapse consecutive burst events (e.g. password spray/brute force) into 1 logical step
            logical_targets: list[str] = []
            prev_ev_type = ""
            for s in (camp.get("steps") or []):
                if s.get("is_blind_probe"):
                    continue
                dst = str(s.get("dst_component") or "")
                if dst not in valid_ids:
                    continue
                ev_type = str(s.get("event_type") or "")
                det = s.get("details") if isinstance(s.get("details"), dict) else {}
                is_burst = (int(det.get("burst_total") or 1) > 1) if str(det.get("burst_total") or "1").isdigit() else False
                if logical_targets and logical_targets[-1] == dst and (is_burst or ev_type == prev_ev_type):
                    continue
                logical_targets.append(dst)
                prev_ev_type = ev_type
            same_node_repeats = 0
            for a, b in zip(logical_targets, logical_targets[1:], strict=False):
                if a == b:
                    same_node_repeats += 1
                    # Allow 1 legitimate local vertical-escalation step without penalty
                    if same_node_repeats <= 1:
                        continue
                    hop_total += 1
                    continue
                hop_total += 1
                if (a, b) in edge_pairs:
                    hop_connected += 1
        edge_ratio = (hop_connected / hop_total) if hop_total > 0 else 1.0
        path_ratio = edge_ratio * non_blind_ratio
        path_exp = f"edge hops {hop_connected}/{max(1, hop_total)} × valid steps {non_blind}/{len(all_steps)}"
    elif summary.threat_actors == 0:
        path_ratio = 1.0
        path_exp = "benign-only baseline run (0 threat actors)"
    else:
        path_ratio = 0.0
        path_exp = "no malicious steps observed"

    if campaigns:
        best_phases = max(_count_kc_phases(set(c.get("tactics") or [])) for c in campaigns)
        kc_ratio = min(1.0, best_phases / 4.0)
        kc_exp = f"max {best_phases}/4 kill-chain phases across {len(campaigns)} campaign(s)"
    elif summary.threat_actors == 0:
        kc_ratio = 1.0
        kc_exp = "benign-only run"
    else:
        kc_ratio = 0.0
        kc_exp = "0 attack campaigns"

    detected_sources = max(1, len(spec.detected_log_sources or []))
    active_sources = len(summary.events_by_log_source or {})
    src_ratio = min(1.0, active_sources / detected_sources)
    _default_ctx_keys = frozenset({"environment", "dst_fqdn", "dst_instance", "fleet_size"})
    if all_steps:
        rich_steps = sum(
            1
            for s in all_steps
            if s.get("snippet")
            or (
                isinstance(s.get("details"), dict)
                and len({k for k in s["details"] if k not in _default_ctx_keys}) >= 2
            )
        )
        detail_ratio = rich_steps / len(all_steps)
        telem_ratio = 0.5 * src_ratio + 0.5 * detail_ratio
        telem_exp = f"log sources {active_sources}/{detected_sources}, forensic steps {rich_steps}/{len(all_steps)}"
    else:
        telem_ratio = src_ratio
        telem_exp = f"log sources {active_sources}/{detected_sources}"

    total_ev = max(1, summary.total_events)
    if summary.threat_actors == 0:
        sig_ratio = 1.0 if summary.benign_events > 0 else 0.0
        sig_exp = f"{summary.benign_events} benign events"
    else:
        mal_frac = summary.malicious_events / total_ev
        has_both = summary.benign_events > 0 and summary.malicious_events > 0
        if not has_both:
            sig_ratio = 0.3
        elif 0.0005 <= mal_frac <= 0.45:
            sig_ratio = 1.0
        else:
            sig_ratio = 0.7
        sig_exp = f"malicious {summary.malicious_events}/{total_ev} ({mal_frac * 100:.1f}%)"

    ratios = {
        "path_realism": (path_ratio, path_exp),
        "kill_chain_progression": (kc_ratio, kc_exp),
        "vector_specificity": (min(1.0, sum(1 for s in all_steps if s.get("movement_vector")) / max(1, len(all_steps))), f"vector-annotated {sum(1 for s in all_steps if s.get('movement_vector'))}/{max(1, len(all_steps))}"),
        "telemetry_visibility": (telem_ratio, telem_exp),
        "signal_realism": (sig_ratio, sig_exp),
    }
    metrics = [
        RubricMetric(
            key=k,
            raw_ratio=round(r, 3),
            weight=_SIM_RUBRIC_WEIGHTS[k],
            points=round(r * _SIM_RUBRIC_WEIGHTS[k] * 100.0, 1),
            explanation=exp,
        )
        for k, (r, exp) in ratios.items()
    ]
    rubric_score = round(min(100.0, sum(m.points for m in metrics)), 1)
    return ScoreBreakdown(
        gate_passed=True,
        disqualified=False,
        mode="deterministic_rubric",
        total=rubric_score,
        rubric_score=rubric_score,
        metrics=metrics,
        summary=f"Gate PASS · Rubric {rubric_score}/100 ({len(campaigns)} campaigns · {active_sources}/{detected_sources} sources)",
    )


def apply_llm_judge_to_scores(
    candidates_for_judge: list[dict[str, Any]],
    scores_by_id: dict[str, ScoreBreakdown],
    spec: ArchitectureSpec,
    *,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    lang: str = "en",
    prompt: str = "",
) -> None:
    """Stage 3 (Optional): Single-call LLM-as-a-Judge (70% weight) on Hard-Gate survivors."""
    if not use_llm or len(candidates_for_judge) < 1:
        return

    client = llm_client
    if client is None:
        try:
            cfg = LLMConfig.from_env()
            if cfg is None:
                return
            client = OpenAICompatibleLLMClient(cfg)
        except (LLMError, ValueError, TypeError):
            return

    survivors = [c for c in candidates_for_judge if scores_by_id[c["candidate_id"]].gate_passed]
    if len(survivors) < 1:
        return

    lang_note = (
        "\nWrite each 'rationale', 'critiques' item, and 'improvement_hint' in natural Korean."
        if lang == "ko"
        else ""
    )
    selected_comps = spec.components[:30]
    selected_ids = {c.id for c in selected_comps}
    payload = {
        "architecture": spec.name,
        "user_prompt": prompt.strip()[:400] if prompt else "",
        "components": [
            {
                "id": c.id,
                "type": c.type.value,
                "zone": c.zone.value,
                "exposure": c.exposure,
                "criticality": c.criticality,
                "ip_address": c.ip_address,
                "vulnerabilities": list(c.vulnerabilities),
                "metadata": dict(c.metadata),
                "log_sources": [ls.value for ls in c.log_sources],
            }
            for c in selected_comps
        ],
        "edges": [
            f"{e.source} -> {e.target} [{e.protocol}, {e.edge_type}, ports={list(e.allowed_ports)}]"
            for e in spec.edges
            if e.source in selected_ids and e.target in selected_ids
        ][:50],
        "candidates": survivors,
    }
    try:
        raw = client.complete_json(_LLM_JUDGE_SYSTEM_PROMPT + lang_note, json.dumps(payload, ensure_ascii=False))
    except LLMError:
        return

    judgments = raw.get("judgments") if isinstance(raw, dict) else None
    if not isinstance(judgments, list):
        return

    for item in judgments:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("candidate_id") or "")
        if cid not in scores_by_id or not scores_by_id[cid].gate_passed:
            continue
        try:
            if "hop_progression_1_to_5" in item or "movement_clarity_1_to_5" in item:
                scores_5 = [
                    max(1.0, min(5.0, float(item.get("hop_progression_1_to_5", 3)))),
                    max(1.0, min(5.0, float(item.get("movement_clarity_1_to_5", 3)))),
                    max(1.0, min(5.0, float(item.get("causality_and_facts_1_to_5", 3)))),
                    max(1.0, min(5.0, float(item.get("soc_triage_value_1_to_5", 3)))),
                    max(1.0, min(5.0, float(item.get("topology_fit_1_to_5", 3)))),
                ]
                judge_100 = round(((sum(scores_5) - 5.0) / 20.0) * 100.0, 1)
            else:
                r1 = max(1.0, min(5.0, float(item.get("realism_1_to_5", 3))))
                r2 = max(1.0, min(5.0, float(item.get("ttp_coherence_1_to_5", 3))))
                r3 = max(1.0, min(5.0, float(item.get("soc_value_1_to_5", 3))))
                judge_100 = round((((r1 + r2 + r3) - 3.0) / 12.0) * 100.0, 1)
        except (TypeError, ValueError):
            continue
        rationale = str(item.get("rationale") or "").strip()[:260]
        raw_crit = item.get("critiques")
        critiques = [str(x).strip()[:200] for x in raw_crit[:4] if str(x).strip()] if isinstance(raw_crit, list) else []
        imp_hint = str(item.get("improvement_hint") or "").strip()[:240]
        base = scores_by_id[cid]
        # 70% LLM Judge / 30% Structural Rubric
        blended = round(base.rubric_score * 0.3 + judge_100 * 0.7, 1)
        scores_by_id[cid] = base.model_copy(
            update={
                "mode": "hybrid_rubric_llm",
                "llm_judge_score": judge_100,
                "llm_rationale": rationale,
                "llm_critiques": critiques,
                "llm_improvement_hint": imp_hint,
                "total": blended,
                "summary": f"Gate PASS · Hybrid {blended}/100 (Rubric {base.rubric_score} × 0.3 + LLM {judge_100} × 0.7)",
            }
        )
