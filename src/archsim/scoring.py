"""3-stage candidate evaluation: Hard Gate -> Normalized 0-1 Rubric -> Optional Listwise LLM-as-a-Judge."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from archsim.llm import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import ArchitectureSpec, SimulationSummary
from archsim.verifier import VerificationReport

if TYPE_CHECKING:
    from archsim.simulator.dsl import CustomAttackScenario

# 4 macro kill-chain phases (MITRE ATT&CK progression)
_KC_PHASE_INITIAL = frozenset({"Reconnaissance", "Initial Access"})
_KC_PHASE_FOOTHOLD = frozenset({"Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access"})
_KC_PHASE_SPREAD = frozenset({"Discovery", "Lateral Movement"})
_KC_PHASE_OBJECTIVE = frozenset({"Collection", "Command and Control", "Exfiltration", "Impact"})

_RUBRIC_WEIGHTS: dict[str, float] = {
    "path_realism": 0.30,
    "kill_chain_progression": 0.30,
    "telemetry_visibility": 0.25,
    "signal_realism": 0.15,
}

_LLM_JUDGE_SYSTEM_PROMPT = """You are a senior Purple-Team & SOC Detection Engineer acting as an impartial evaluator.
You will receive a target infrastructure summary and a list of Hard-Gate-verified attack candidates.
Score each candidate strictly on realism, TTP coherence, and SOC forensic value (do NOT reward length/verbosity).
Return ONLY a JSON object with this exact schema:
{
  "judgments": [
    {
      "candidate_id": "<exact id from input>",
      "realism_1_to_5": 4,
      "ttp_coherence_1_to_5": 4,
      "soc_value_1_to_5": 5,
      "rationale": "<concise 1-sentence justification>"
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
) -> ScoreBreakdown:
    """Stage 1 (Hard Gate) + Stage 2 (0-1 Normalized Rubric) for a CustomAttackScenario."""
    if not report.passed or len(report.errors) > 0:
        first_err = f"[{report.errors[0].code}] {report.errors[0].message}" if report.errors else "invariant violation"
        return _disqualified_score(first_err)

    steps = scenario.steps
    n_steps = max(1, len(steps))
    valid_ids = {c.id for c in spec.components}
    edge_pairs = {(e.source, e.target) for e in spec.edges} | {(e.target, e.source) for e in spec.edges}

    # 1. Path Realism (0.30): fraction of transitions following real topology edges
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
    if len(targeted) >= 2:
        connected = sum(1 for a, b in zip(targeted, targeted[1:], strict=False) if a == b or (a, b) in edge_pairs)
        hop_total = len(targeted) - 1
        path_ratio = connected / hop_total
        path_exp = f"edge-backed hops {connected}/{hop_total}"
    else:
        path_ratio = 1.0 if targeted else 0.5
        path_exp = f"single-target chain ({len(targeted)} asset)"

    # 2. Kill-Chain Progression (0.30): macro MITRE ATT&CK phases covered / 4
    tactics = {s.mitre_tactic for s in steps if s.mitre_tactic}
    phases_hit = _count_kc_phases(tactics)
    kc_ratio = min(1.0, phases_hit / 4.0)
    kc_exp = f"{phases_hit}/4 kill-chain phases ({len(tactics)} tactics)"

    # 3. Telemetry Visibility T_c (0.25): 0.5 * log source diversity + 0.5 * forensic detail richness
    avail_sources = max(1, min(4, len(spec.detected_log_sources or [])))
    used_sources = len({s.log_source for s in steps})
    src_ratio = min(1.0, used_sources / avail_sources)
    rich_steps = sum(1 for s in steps if s.details and len(s.details) >= 1)
    detail_ratio = rich_steps / n_steps
    telem_ratio = 0.5 * src_ratio + 0.5 * detail_ratio
    telem_exp = f"sources {used_sources}/{avail_sources}, rich steps {rich_steps}/{n_steps}"

    # 4. Signal / Prompt Alignment (0.15): keyword alignment + multi-asset coverage
    p_tokens = {tok for tok in re.findall(r"[a-z0-9가-힣ぁ-んァ-ヶ一-龯]{2,}", prompt.lower())} if prompt.strip() else set()
    if p_tokens:
        sc_blob = (
            f"{scenario.id} {scenario.name} {scenario.description} "
            + " ".join(f"{s.action} {s.mitre_tactic} {s.mitre_technique} {s.target_component or ''}" for s in steps)
        ).lower()
        hits = sum(1 for tok in p_tokens if tok in sc_blob)
        align_ratio = min(1.0, hits / min(len(p_tokens), 6))
        sig_exp = f"prompt match {hits}/{min(len(p_tokens), 6)} terms"
    else:
        align_ratio = min(1.0, len(set(targeted)) / max(1, min(3, len(spec.components))))
        sig_exp = f"{len(set(targeted))} distinct assets targeted"

    ratios = {
        "path_realism": (path_ratio, path_exp),
        "kill_chain_progression": (kc_ratio, kc_exp),
        "telemetry_visibility": (telem_ratio, telem_exp),
        "signal_realism": (align_ratio, sig_exp),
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

    # 1. Path Realism (0.30)
    if all_steps:
        non_blind = sum(1 for s in all_steps if not s.get("is_blind_probe"))
        non_blind_ratio = non_blind / len(all_steps)
        hop_total = 0
        hop_connected = 0
        for camp in campaigns:
            c_targets = [
                str(s.get("dst_component"))
                for s in (camp.get("steps") or [])
                if s.get("dst_component") in valid_ids and not s.get("is_blind_probe")
            ]
            for a, b in zip(c_targets, c_targets[1:], strict=False):
                hop_total += 1
                if a == b or (a, b) in edge_pairs:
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

    # 2. Kill-Chain Progression (0.30)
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

    # 3. Telemetry Visibility T_c (0.25)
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

    # 4. Signal-to-Noise Balance Realism (0.15)
    total_ev = max(1, summary.total_events)
    if summary.threat_actors == 0:
        sig_ratio = 1.0 if summary.benign_events > 0 else 0.0
        sig_exp = f"{summary.benign_events} benign events"
    else:
        mal_frac = summary.malicious_events / total_ev
        has_both = summary.benign_events > 0 and summary.malicious_events > 0
        # Realistic SIEM telemetry has malicious events embedded in heavy benign/infra noise (0.05%-45%)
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
        "telemetry_visibility": (telem_ratio, telem_exp),
        "signal_realism": (sig_ratio, sig_exp),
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
) -> None:
    """Stage 3 (Optional): Single-call LLM-as-a-Judge (50% weight) on Hard-Gate survivors."""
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
        "\nWrite each 'rationale' in natural Korean."
        if lang == "ko"
        else ("\nWrite each 'rationale' in natural Japanese." if lang == "ja" else "")
    )
    payload = {
        "architecture": spec.name,
        "components": [f"{c.id}({c.type.value},{c.zone.value})" for c in spec.components[:25]],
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
            r1 = max(1.0, min(5.0, float(item.get("realism_1_to_5", 3))))
            r2 = max(1.0, min(5.0, float(item.get("ttp_coherence_1_to_5", 3))))
            r3 = max(1.0, min(5.0, float(item.get("soc_value_1_to_5", 3))))
        except (TypeError, ValueError):
            continue
        judge_100 = round((((r1 + r2 + r3) - 3.0) / 12.0) * 100.0, 1)
        rationale = str(item.get("rationale") or "").strip()[:220]
        base = scores_by_id[cid]
        blended = round(base.rubric_score * 0.5 + judge_100 * 0.5, 1)
        scores_by_id[cid] = base.model_copy(
            update={
                "mode": "hybrid_rubric_llm",
                "llm_judge_score": judge_100,
                "llm_rationale": rationale,
                "total": blended,
                "summary": f"Gate PASS · Hybrid {blended}/100 (Rubric {base.rubric_score} × 0.5 + LLM {judge_100} × 0.5)",
            }
        )
