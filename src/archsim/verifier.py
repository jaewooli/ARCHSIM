"""Formal domain invariant verifier and deterministic repair harness for topologies and attack chains."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Literal

import networkx as nx
from pydantic import BaseModel, Field

from archsim.catalog import ASSET_CATALOG
from archsim.guardrails import (
    LINUX_ONLY_MARKERS,
    MACOS_ONLY_MARKERS,
    UNIX_ONLY_MARKERS,
    WIN_ONLY_MARKERS,
)
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    NetworkZone,
    SecurityEvent,
)
from archsim.simulator.context import TopologyContext

if TYPE_CHECKING:
    from archsim.simulator.dsl import CustomAttackScenario


class VerificationIssue(BaseModel):
    """Single formal invariant violation or security advisory."""

    code: str
    severity: Literal["error", "warning"]
    target: str
    message: str


class VerificationReport(BaseModel):
    """Aggregate result of running formal invariants over a topology or attack chain."""

    passed: bool
    checks_total: int
    checks_passed: int
    errors: list[VerificationIssue] = Field(default_factory=list)
    warnings: list[VerificationIssue] = Field(default_factory=list)
    repairs: list[str] = Field(default_factory=list)
    repair_attempts: int = 0


# Shared SSOT constraints used by both LLM prompts and deterministic verifiers
FORBIDDEN_EDGE_TYPE_PAIRS: frozenset[tuple[AssetType, AssetType]] = frozenset(
    {
        (AssetType.WAF, AssetType.DATABASE),
        (AssetType.WAF, AssetType.OBJECT_STORAGE),
        (AssetType.WAF, AssetType.SECRETS_MANAGER),
        (AssetType.WAF, AssetType.DATA_WAREHOUSE),
        (AssetType.CDN, AssetType.DATABASE),
        (AssetType.CDN, AssetType.BASTION),
        (AssetType.CDN, AssetType.SECRETS_MANAGER),
        (AssetType.EMAIL_GATEWAY, AssetType.DATABASE),
        (AssetType.EMAIL_GATEWAY, AssetType.KUBERNETES),
        (AssetType.EMAIL_GATEWAY, AssetType.SECRETS_MANAGER),
    }
)

CREDENTIAL_TECHNIQUE_PREFIXES: tuple[str, ...] = (
    "T1078",
    "T1003",
    "T1552",
    "T1555",
    "T1098",
    "T1110",
)

_PUBLIC_ENTRY_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.WAF,
        AssetType.CDN,
        AssetType.LOAD_BALANCER,
        AssetType.API_GATEWAY,
        AssetType.WEB_APP,
        AssetType.FIREWALL,
        AssetType.VPN,
        AssetType.EMAIL_GATEWAY,
        AssetType.IDP_SSO,
        AssetType.DNS,
    }
)

_SENSITIVE_DATA_TYPES: frozenset[AssetType] = frozenset(
    {
        AssetType.DATABASE,
        AssetType.SECRETS_MANAGER,
        AssetType.DATA_WAREHOUSE,
        AssetType.OBJECT_STORAGE,
        AssetType.CACHE,
    }
)

_CROSS_DOMAIN_BAD_VENDORS: dict[AssetType, tuple[str, ...]] = {
    AssetType.WAF: ("postgres", "mysql", "oracle", "snowflake", "redis", "crowdstrike", "splunk"),
    AssetType.CDN: ("postgres", "mysql", "oracle", "snowflake", "redis", "crowdstrike", "splunk"),
    AssetType.LOAD_BALANCER: ("postgres", "mysql", "snowflake", "redis", "crowdstrike", "splunk"),
    AssetType.FIREWALL: ("postgres", "mysql", "snowflake", "redis", "crowdstrike"),
    AssetType.DATABASE: ("aws_waf", "cloudflare_waf", "okta", "crowdstrike", "splunk", "openssh"),
    AssetType.OBJECT_STORAGE: ("aws_waf", "okta", "crowdstrike", "splunk", "openssh"),
    AssetType.EDR: ("postgres", "mysql", "nginx", "aws_alb", "aws_waf"),
    AssetType.SIEM: ("postgres", "mysql", "nginx", "aws_waf"),
    AssetType.IDP_SSO: ("postgres", "mysql", "crowdstrike", "aws_waf", "aws_s3"),
}

_NEGATION_ASSET_KEYWORDS: tuple[tuple[AssetType, tuple[str, ...]], ...] = (
    (AssetType.WAF, (r"\bwaf\b", r"웹\s*방화벽", r"web\s*application\s*firewall")),
    (AssetType.CDN, (r"\bcdn\b", r"cloudfront")),
    (AssetType.LOAD_BALANCER, (r"\balb\b", r"\belb\b", r"load\s*balancer", r"로드\s*밸런서")),
    (AssetType.API_GATEWAY, (r"api\s*gateway", r"api\s*게이트웨이", r"\bapigw\b")),
    (AssetType.FIREWALL, (r"(?<!웹\s)(?<!웹)방화벽", r"\bfirewall\b")),
    (AssetType.VPN, (r"\bvpn\b",)),
    (AssetType.KUBERNETES, (r"\bk8s\b", r"\beks\b", r"\baks\b", r"\bgke\b", r"kubernetes", r"쿠버네티스")),
    (AssetType.DATABASE, (r"\brds\b", r"\bdb\b", r"database", r"데이터베이스", r"postgres", r"mysql")),
    (AssetType.OBJECT_STORAGE, (r"\bs3\b", r"object\s*storage", r"오브젝트\s*스토리지")),
    (AssetType.EDR, (r"\bedr\b", r"crowdstrike", r"단말\s*보안")),
    (AssetType.SIEM, (r"\bsiem\b", r"splunk")),
    (AssetType.DLP, (r"\bdlp\b", r"정보유출방지")),
    (AssetType.EMAIL_GATEWAY, (r"이메일\s*게이트웨이", r"email\s*gateway", r"proofpoint")),
    (AssetType.BASTION, (r"bastion", r"배스천", r"배스쳔", r"점프\s*서버")),
    (AssetType.CICD, (r"ci\s*/?\s*cd", r"github\s*actions", r"jenkins")),
    (AssetType.SECRETS_MANAGER, (r"\bvault\b", r"secrets?\s*manager", r"시크릿\s*매니저")),
    (AssetType.IDP_SSO, (r"\bokta\b", r"\bsso\b", r"\bidp\b")),
    (AssetType.ACTIVE_DIRECTORY, (r"active\s*directory", r"사내\s*ad", r"\bad\s*서버")),
    (AssetType.CACHE, (r"redis", r"캐시", r"memcached")),
    (AssetType.WEB_APP, (r"web\s*app", r"웹\s*앱", r"웹\s*서버", r"\bwas\b")),
    (AssetType.DNS, (r"\bdns\b", r"route\s*53")),
    (AssetType.VM_SERVER, (r"\bvm\b", r"\bec2\b", r"가상\s*머신", r"가상\s*서버")),
    (AssetType.SERVERLESS, (r"serverless", r"\blambda\b", r"서버리스", r"cloud\s*functions")),
    (AssetType.MICROSERVICE, (r"microservice", r"마이크로서비스", r"\bgrpc\b")),
    (AssetType.IAM, (r"\biam\b", r"권한\s*관리")),
    (AssetType.WORKSTATION, (r"workstation", r"워크스테이션", r"사내\s*pc", r"임직원\s*pc", r"노트북", r"laptop")),
    (AssetType.DATA_WAREHOUSE, (r"data\s*warehouse", r"snowflake", r"bigquery", r"redshift", r"데이터\s*웨어하우스")),
    (AssetType.GIT_REPO, (r"\bgit\s*repo", r"\bgithub\b", r"\bgitlab\b", r"소스\s*저장소", r"코드\s*저장소")),
    (AssetType.CONTAINER_REGISTRY, (r"container\s*registry", r"\becr\b", r"\bgcr\b", r"\bacr\b", r"harbor", r"컨테이너\s*레지스트리")),
)

_EN_NEGATION_PREFIX = re.compile(
    r"\b(?:no|without|exclude|excluding|missing|absent)\s+(?:a\s+|an\s+|the\s+|any\s+)?([a-z0-9_/\-,]+(?:\s+[a-z0-9_/\-,]+){0,6})",
    re.IGNORECASE,
)
_EN_NEGATION_SUFFIX = re.compile(
    r"([a-z0-9_/\-]+(?:\s+[a-z0-9_/\-]+){0,3})\s+(?:is\s+|are\s+)?(?:not\s+deployed|absent|disabled|excluded|missing|omitted)\b",
    re.IGNORECASE,
)
_KO_NEGATION_CLAUSE = re.compile(
    r"([가-힣a-z0-9_/\-]+(?:\s+[가-힣a-z0-9_/\-]+){0,4})\s*(?:은|는|이|가|도|을|를)?\s*(?:없이|없음|없고|없으며|없다|제외(?:하고|됨|하며)?|미사용|미적용|빼고|안\s*쓰고|안\s*씀)",
    re.IGNORECASE,
)


def extract_excluded_asset_types(prompt: str | None) -> set[AssetType]:
    """Extract asset types explicitly negated or excluded in Korean/English prompt text."""
    if not prompt or not prompt.strip():
        return set()
    segments: list[str] = []
    for pat in (_EN_NEGATION_PREFIX, _EN_NEGATION_SUFFIX, _KO_NEGATION_CLAUSE):
        for m in pat.finditer(prompt):
            seg = m.group(1).strip()
            # Restrict to the trailing sub-phrase after clause separators (keep list connectors like ','/'and'/'와')
            seg = re.split(r"[.;\n]|\S*(?:이고|이며|있는)\s+|\b(?:with|having)\s+", seg)[-1].strip()
            if seg:
                segments.append(seg.lower())

    excluded: set[AssetType] = set()
    for seg in segments:
        for asset_type, patterns in _NEGATION_ASSET_KEYWORDS:
            if any(re.search(p, seg, re.IGNORECASE) for p in patterns):
                excluded.add(asset_type)
    return excluded


def verify_topology(
    spec: ArchitectureSpec,
    user_prompt: str | None = None,
) -> VerificationReport:
    """Verify formal architectural invariants (T-INV-1..7) on an ArchitectureSpec."""
    errors: list[VerificationIssue] = []
    warnings: list[VerificationIssue] = []
    checks_total = 7
    failed_checks: set[str] = set()

    # T-INV-1: Graph integrity (non-empty components, unique IDs, no self-loops/dangling edges)
    if not spec.components:
        failed_checks.add("T-INV-1")
        errors.append(
            VerificationIssue(
                code="T-INV-1",
                severity="error",
                target="architecture",
                message="Architecture contains zero components.",
            )
        )
    seen_ids: set[str] = set()
    comp_by_id: dict[str, InfraComponent] = {}
    for comp in spec.components:
        if comp.id in seen_ids:
            failed_checks.add("T-INV-1")
            errors.append(
                VerificationIssue(
                    code="T-INV-1",
                    severity="error",
                    target=comp.id,
                    message=f"Duplicate component id '{comp.id}'.",
                )
            )
        seen_ids.add(comp.id)
        comp_by_id[comp.id] = comp

    topo_graph: nx.Graph = nx.Graph()
    topo_graph.add_nodes_from(comp_by_id)
    for edge in spec.edges:
        if edge.source == edge.target:
            failed_checks.add("T-INV-1")
            errors.append(
                VerificationIssue(
                    code="T-INV-1",
                    severity="error",
                    target=edge.source,
                    message=f"Self-loop edge on '{edge.source}'.",
                )
            )
            continue
        if edge.source not in comp_by_id or edge.target not in comp_by_id:
            failed_checks.add("T-INV-1")
            errors.append(
                VerificationIssue(
                    code="T-INV-1",
                    severity="error",
                    target=f"{edge.source}->{edge.target}",
                    message=f"Dangling edge '{edge.source} -> {edge.target}' references unknown component.",
                )
            )
            continue
        topo_graph.add_edge(edge.source, edge.target)

    # T-INV-2: Physically/architecturally forbidden edge type pairs
    for edge in spec.edges:
        src = comp_by_id.get(edge.source)
        dst = comp_by_id.get(edge.target)
        if src and dst and (src.type, dst.type) in FORBIDDEN_EDGE_TYPE_PAIRS:
            failed_checks.add("T-INV-2")
            errors.append(
                VerificationIssue(
                    code="T-INV-2",
                    severity="error",
                    target=f"{edge.source}->{edge.target}",
                    message=(
                        f"Forbidden architectural connection '{edge.source} ({src.type.value}) -> "
                        f"{edge.target} ({dst.type.value})' skips required application/proxy layer."
                    ),
                )
            )

    # T-INV-3: Cross-domain vendor compatibility sanity check (warning / repairable)
    for comp in spec.components:
        bad_tokens = _CROSS_DOMAIN_BAD_VENDORS.get(comp.type, ())
        v_low = (comp.vendor or "").lower()
        if v_low and any(tok in v_low for tok in bad_tokens):
            failed_checks.add("T-INV-3")
            warnings.append(
                VerificationIssue(
                    code="T-INV-3",
                    severity="warning",
                    target=comp.id,
                    message=f"Vendor '{comp.vendor}' appears incompatible with asset type '{comp.type.value}'.",
                )
            )

    # T-INV-4: Exposure security advisory (WARNING only — intentionally preserved for misconfig drills)
    for comp in spec.components:
        if comp.type in _SENSITIVE_DATA_TYPES and comp.exposure == "public":
            failed_checks.add("T-INV-4")
            warnings.append(
                VerificationIssue(
                    code="T-INV-4",
                    severity="warning",
                    target=comp.id,
                    message=(
                        f"Security advisory: sensitive asset '{comp.id}' ({comp.type.value}) has exposure='public'."
                    ),
                )
            )

    # T-INV-5: Connectivity check (isolated nodes when > 1 component exists)
    if len(spec.components) > 1:
        isolated = [str(cid) for cid in nx.isolates(topo_graph)]
        if isolated:
            failed_checks.add("T-INV-5")
            warnings.append(
                VerificationIssue(
                    code="T-INV-5",
                    severity="warning",
                    target=",".join(isolated),
                    message=f"Isolated component(s) with no topology edges: {', '.join(isolated)}.",
                )
            )

    # T-INV-6: Explicit prompt negation fidelity
    excluded = extract_excluded_asset_types(user_prompt)
    if excluded:
        for comp in spec.components:
            if comp.type in excluded:
                failed_checks.add("T-INV-6")
                errors.append(
                    VerificationIssue(
                        code="T-INV-6",
                        severity="error",
                        target=comp.id,
                        message=(
                            f"Component '{comp.id}' ({comp.type.value}) contradicts explicit exclusion in prompt."
                        ),
                    )
                )

    # T-INV-7: Zone/Exposure consistency & web ingress reachability
    _ingress_types = {
        AssetType.WAF,
        AssetType.CDN,
        AssetType.LOAD_BALANCER,
        AssetType.API_GATEWAY,
        AssetType.FIREWALL,
    }
    has_ingress = any(c.type in _ingress_types for c in spec.components)
    for comp in spec.components:
        if comp.zone in (NetworkZone.PRIVATE_APP, NetworkZone.CORPORATE, NetworkZone.MANAGEMENT, NetworkZone.DATA) and comp.exposure == "public":
            failed_checks.add("T-INV-7")
            warnings.append(
                VerificationIssue(
                    code="T-INV-7",
                    severity="warning",
                    target=comp.id,
                    message=(
                        f"Component '{comp.id}' is in '{comp.zone.value}' zone but marked exposure='public'. "
                        "Move to 'dmz' or set exposure='internal'."
                    ),
                )
            )
        elif comp.type == AssetType.WEB_APP and comp.zone == NetworkZone.PRIVATE_APP and not has_ingress:
            failed_checks.add("T-INV-7")
            warnings.append(
                VerificationIssue(
                    code="T-INV-7",
                    severity="warning",
                    target=comp.id,
                    message=(
                        f"Web app '{comp.id}' is in 'private_app' with no DMZ ingress (WAF/ALB/API GW). "
                        "Add a DMZ ingress tier or place it in 'dmz'."
                    ),
                )
            )

    hard_errors_count = len(errors)
    # Only hard errors fail `passed`; warnings still count against strict `checks_passed`
    return VerificationReport(
        passed=hard_errors_count == 0,
        checks_total=checks_total,
        checks_passed=max(0, checks_total - len(failed_checks)),
        errors=errors,
        warnings=warnings,
    )


def repair_topology_deterministic(
    spec: ArchitectureSpec,
    user_prompt: str | None = None,
) -> tuple[ArchitectureSpec, list[str]]:
    """Deterministically repair hard topology violations while preserving intentional advisories."""
    from archsim.parsers.base import enrich_architecture

    repaired = spec.model_copy(deep=True)
    repairs: list[str] = []

    excluded = extract_excluded_asset_types(user_prompt)
    if excluded and len(repaired.components) > 1:
        kept = [c for c in repaired.components if c.type not in excluded]
        if kept and len(kept) < len(repaired.components):
            removed_ids = {c.id for c in repaired.components if c.type in excluded}
            repaired.components = kept
            repaired.edges = [
                e for e in repaired.edges if e.source not in removed_ids and e.target not in removed_ids
            ]
            repairs.append(
                f"Removed negated component(s) matching prompt exclusions: {', '.join(sorted(removed_ids))}"
            )

    comp_by_id = {c.id: c for c in repaired.components}
    kept_edges: list[InfraEdge] = []
    for edge in repaired.edges:
        src = comp_by_id.get(edge.source)
        dst = comp_by_id.get(edge.target)
        if src and dst and (src.type, dst.type) in FORBIDDEN_EDGE_TYPE_PAIRS:
            repairs.append(f"Removed forbidden edge '{edge.source} -> {edge.target}' ({src.type.value} -> {dst.type.value})")
            continue
        kept_edges.append(edge)
    repaired.edges = kept_edges

    for comp in repaired.components:
        bad_tokens = _CROSS_DOMAIN_BAD_VENDORS.get(comp.type, ())
        v_low = (comp.vendor or "").lower()
        if v_low and any(tok in v_low for tok in bad_tokens):
            default_vendor = ASSET_CATALOG[comp.type].default_vendor
            repairs.append(f"Normalized incompatible vendor '{comp.vendor}' on '{comp.id}' -> '{default_vendor}'")
            comp.vendor = default_vendor

    before_edges = {(e.source, e.target) for e in repaired.edges}
    repaired = enrich_architecture(repaired)
    after_edges = {(e.source, e.target) for e in repaired.edges}
    inferred_count = len(after_edges - before_edges)
    if inferred_count > 0:
        repairs.append(f"Auto-inferred {inferred_count} security-tier connection(s) for isolated assets")

    return repaired, repairs


@dataclass(frozen=True)
class _ChainStepRecord:
    index: int
    actor_category: ActorCategory
    dst_component: str
    log_source: LogSourceType
    timestamp: datetime
    mitre_tactic: str
    mitre_technique: str
    outcome: str
    os_markers_text: str
    declared_os: str | None = None


def _is_externally_exposed(comp: InfraComponent) -> bool:
    return (
        comp.exposure == "public"
        or comp.zone in (NetworkZone.DMZ, NetworkZone.INTERNET)
        or comp.type in _PUBLIC_ENTRY_TYPES
    )


def _initial_footholds(category: ActorCategory, spec: ArchitectureSpec) -> tuple[set[str], set[str], bool]:
    if category == ActorCategory.COMPROMISED_ENDPOINT:
        ids = {c.id for c in spec.components if c.type in (AssetType.WORKSTATION, AssetType.EDR)}
        return ids, set(), True
    if category == ActorCategory.INSIDER_THREAT:
        ids = {
            c.id
            for c in spec.components
            if c.type in (AssetType.WORKSTATION, AssetType.EDR, AssetType.IDP_SSO, AssetType.ACTIVE_DIRECTORY)
        }
        return ids, {"corporate_identity"}, True
    if category == ActorCategory.COMPROMISED_SERVICE:
        ids = {
            c.id
            for c in spec.components
            if c.type
            in (
                AssetType.KUBERNETES,
                AssetType.MICROSERVICE,
                AssetType.VM_SERVER,
                AssetType.SERVERLESS,
                AssetType.WEB_APP,
                AssetType.CICD,
                AssetType.CONTAINER_REGISTRY,
                AssetType.GIT_REPO,
            )
        }
        return ids, set(), True
    return set(), set(), False


def _is_reachable_step(
    rec: _ChainStepRecord,
    comp: InfraComponent,
    spec: ArchitectureSpec,
    comp_by_id: dict[str, InfraComponent],
    topo_graph: nx.Graph,
    foothold_set: set[str],
    cred_set: set[str],
    seen_types: set[AssetType],
) -> tuple[bool, str]:
    if _is_externally_exposed(comp):
        return True, ""
    if comp.id in foothold_set:
        return True, ""
    if any(topo_graph.has_edge(fid, comp.id) for fid in foothold_set):
        return True, ""

    # Semantic pivot 1: Email phishing delivery / user execution on corporate endpoints
    if rec.mitre_technique.startswith("T1566") or (
        AssetType.EMAIL_GATEWAY in seen_types and comp.type in (AssetType.WORKSTATION, AssetType.EDR)
    ):
        return True, ""

    # Semantic pivot 2: Acquired credentials/identity session unlocking IAM/storage/DB/compute/vault
    if cred_set and comp.type in (
        AssetType.IAM,
        AssetType.IDP_SSO,
        AssetType.ACTIVE_DIRECTORY,
        AssetType.OBJECT_STORAGE,
        AssetType.DATABASE,
        AssetType.DATA_WAREHOUSE,
        AssetType.CACHE,
        AssetType.SECRETS_MANAGER,
        AssetType.KUBERNETES,
        AssetType.VM_SERVER,
        AssetType.SERVERLESS,
        AssetType.MICROSERVICE,
        AssetType.BASTION,
        AssetType.VPN,
        AssetType.CONTAINER_REGISTRY,
        AssetType.GIT_REPO,
        AssetType.WORKSTATION,
        AssetType.EDR,
        AssetType.SIEM,
    ):
        return True, ""

    # Semantic pivot 3: Supply chain (CI/CD / Git / Registry -> workload / registry / secrets)
    if (
        foothold_set
        and any(
            comp_by_id[fid].type in (AssetType.CICD, AssetType.GIT_REPO, AssetType.CONTAINER_REGISTRY)
            for fid in foothold_set
            if fid in comp_by_id
        )
        and comp.type
        in (
            AssetType.KUBERNETES,
            AssetType.MICROSERVICE,
            AssetType.VM_SERVER,
            AssetType.SERVERLESS,
            AssetType.CONTAINER_REGISTRY,
            AssetType.OBJECT_STORAGE,
            AssetType.SECRETS_MANAGER,
        )
    ):
        return True, ""

    # Semantic pivot 4: Compromised endpoint / host -> DNS / DLP / Firewall / SIEM / Bastion
    if foothold_set and comp.type in (AssetType.DNS, AssetType.DLP, AssetType.FIREWALL, AssetType.EDR):
        return True, ""

    # Semantic pivot 5: Blind probing (Reconnaissance/Discovery failure/blocked probes across present sensors)
    if rec.outcome in ("failure", "blocked") and rec.mitre_tactic in ("Reconnaissance", "Discovery"):
        return True, ""

    # Check 2-hop graph path if both ends are internal & we already hold a foothold
    if foothold_set and comp.id in topo_graph:
        for fid in foothold_set:
            if fid in topo_graph and nx.has_path(topo_graph, fid, comp.id):
                if nx.shortest_path_length(topo_graph, fid, comp.id) <= 2:
                    return True, ""

    return False, (
        f"Unreachable transition to non-public '{comp.id}' ({comp.type.value}, exposure={comp.exposure}) "
        f"with footholds={sorted(foothold_set) or ['none']} and creds={sorted(cred_set) or ['none']}."
    )


def _check_os_markers(rec: _ChainStepRecord) -> str | None:
    text = rec.os_markers_text.lower()
    if not text:
        return None
    os_name = (rec.declared_os or "").lower()
    if os_name == "windows":
        if any(m in text for m in (UNIX_ONLY_MARKERS + MACOS_ONLY_MARKERS + LINUX_ONLY_MARKERS)):
            return f"Unix/Linux/macOS command marker used on Windows target: {text[:120]}"
    elif os_name == "linux":
        if any(m in text for m in (WIN_ONLY_MARKERS + MACOS_ONLY_MARKERS)):
            return f"Windows/macOS command marker used on Linux target: {text[:120]}"
    elif os_name == "macos":
        if any(m in text for m in (WIN_ONLY_MARKERS + LINUX_ONLY_MARKERS)):
            return f"Windows/Linux command marker used on macOS target: {text[:120]}"
    return None


def _verify_chain_records(
    chain_id: str,
    records: list[_ChainStepRecord],
    spec: ArchitectureSpec,
    comp_by_id: dict[str, InfraComponent],
    topo_graph: nx.Graph,
    waf_downstream_targets: set[str],
    errors: list[VerificationIssue],
    warnings: list[VerificationIssue],
    failed_checks: set[str],
) -> None:
    if not records:
        return
    category = records[0].actor_category
    foothold_set, cred_set, has_access = _initial_footholds(category, spec)
    seen_types: set[AssetType] = set()
    prev_ts: datetime | None = None

    for idx, rec in enumerate(records):
        comp = comp_by_id.get(rec.dst_component)
        # S-INV-1: Closed-world asset & log-source binding
        if comp is None:
            failed_checks.add("S-INV-1")
            errors.append(
                VerificationIssue(
                    code="S-INV-1",
                    severity="error",
                    target=f"{chain_id}#step{idx + 1}",
                    message=f"Target component '{rec.dst_component}' does not exist in architecture.",
                )
            )
            continue
        if rec.log_source not in comp.log_sources:
            failed_checks.add("S-INV-1")
            errors.append(
                VerificationIssue(
                    code="S-INV-1",
                    severity="error",
                    target=f"{chain_id}#step{idx + 1}",
                    message=(
                        f"Component '{comp.id}' ({comp.type.value}) does not emit log_source '{rec.log_source.value}'."
                    ),
                )
            )

        # S-INV-2: Entry-point validity for external attackers
        if idx == 0 and category == ActorCategory.EXTERNAL_ATTACKER:
            if not _is_externally_exposed(comp):
                failed_checks.add("S-INV-2")
                errors.append(
                    VerificationIssue(
                        code="S-INV-2",
                        severity="error",
                        target=f"{chain_id}#step1",
                        message=(
                            f"External attacker step 1 targeted non-public asset '{comp.id}' "
                            f"(zone={comp.zone.value}, exposure={comp.exposure})."
                        ),
                    )
                )
        if (
            category == ActorCategory.EXTERNAL_ATTACKER
            and comp.id in waf_downstream_targets
            and rec.mitre_tactic in ("Reconnaissance", "Initial Access")
            and AssetType.WAF not in seen_types
            and AssetType.CDN not in seen_types
        ):
            failed_checks.add("S-INV-2")
            errors.append(
                VerificationIssue(
                    code="S-INV-2",
                    severity="error",
                    target=f"{chain_id}#step{idx + 1}",
                    message=(
                        f"External attacker hit downstream '{comp.id}' directly behind WAF before traversing perimeter WAF."
                    ),
                )
            )

        # S-INV-3: State-machine reachability & blocked-outcome causality
        reachable, reason = _is_reachable_step(
            rec, comp, spec, comp_by_id, topo_graph, foothold_set, cred_set, seen_types
        )
        if not reachable:
            failed_checks.add("S-INV-3")
            errors.append(
                VerificationIssue(
                    code="S-INV-3",
                    severity="error",
                    target=f"{chain_id}#step{idx + 1}",
                    message=reason,
                )
            )

        # S-INV-4: Time monotonicity & tactic ordering causality
        if prev_ts is not None and rec.timestamp < prev_ts:
            failed_checks.add("S-INV-4")
            errors.append(
                VerificationIssue(
                    code="S-INV-4",
                    severity="error",
                    target=f"{chain_id}#step{idx + 1}",
                    message="Event timestamp moves backwards relative to previous step in chain.",
                )
            )
        prev_ts = rec.timestamp

        if (
            rec.mitre_tactic in ("Exfiltration", "Impact")
            and not has_access
            and rec.outcome not in ("blocked", "failure")
        ):
            failed_checks.add("S-INV-4")
            errors.append(
                VerificationIssue(
                    code="S-INV-4",
                    severity="error",
                    target=f"{chain_id}#step{idx + 1}",
                    message=(
                        f"'{rec.mitre_tactic}' occurred without any prior non-blocked access or foothold."
                    ),
                )
            )

        # S-INV-5: OS marker consistency
        os_err = _check_os_markers(rec)
        if os_err:
            failed_checks.add("S-INV-5")
            errors.append(
                VerificationIssue(
                    code="S-INV-5",
                    severity="error",
                    target=f"{chain_id}#step{idx + 1}",
                    message=os_err,
                )
            )

        # Update state machine ONLY on non-blocked, non-failure outcomes
        seen_types.add(comp.type)
        if rec.outcome in ("success", "alert"):
            foothold_set.add(comp.id)
            has_access = True
            if (
                rec.mitre_technique.startswith(CREDENTIAL_TECHNIQUE_PREFIXES)
                or comp.type
                in (
                    AssetType.IDP_SSO,
                    AssetType.ACTIVE_DIRECTORY,
                    AssetType.IAM,
                    AssetType.SECRETS_MANAGER,
                    AssetType.BASTION,
                )
                or rec.mitre_tactic in ("Credential Access", "Initial Access", "Privilege Escalation")
            ):
                cred_set.add(comp.id)


def _prepare_graph_maps(
    spec: ArchitectureSpec,
) -> tuple[ArchitectureSpec, dict[str, InfraComponent], nx.Graph, set[str]]:
    from archsim.parsers.base import enrich_architecture

    enriched = enrich_architecture(spec.model_copy(deep=True))
    comp_by_id = {c.id: c for c in enriched.components}
    topo_graph: nx.Graph = nx.Graph()
    topo_graph.add_nodes_from(comp_by_id)
    waf_downstream: set[str] = set()
    for edge in enriched.edges:
        if edge.source in comp_by_id and edge.target in comp_by_id:
            topo_graph.add_edge(edge.source, edge.target)
            src_c = comp_by_id[edge.source]
            dst_c = comp_by_id[edge.target]
            if src_c.type in (AssetType.WAF, AssetType.CDN) and dst_c.type in (
                AssetType.LOAD_BALANCER,
                AssetType.WEB_APP,
                AssetType.API_GATEWAY,
            ):
                waf_downstream.add(dst_c.id)
    return enriched, comp_by_id, topo_graph, waf_downstream


def verify_custom_scenario(
    scenario: CustomAttackScenario,
    spec: ArchitectureSpec,
) -> VerificationReport:
    """Verify a CustomAttackScenario against target ArchitectureSpec using state-machine invariants."""
    enriched, comp_by_id, topo_graph, waf_downstream = _prepare_graph_maps(spec)
    topo = TopologyContext(enriched)
    errors: list[VerificationIssue] = []
    warnings: list[VerificationIssue] = []
    failed_checks: set[str] = set()

    cur_ts = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)
    records: list[_ChainStepRecord] = []
    for idx, st in enumerate(scenario.steps):
        cur_ts = cur_ts + timedelta(seconds=st.delay_seconds)
        resolved_comp: InfraComponent | None = None
        if st.target_component:
            cand = comp_by_id.get(st.target_component)
            if cand is None or st.log_source not in cand.log_sources:
                failed_checks.add("S-INV-1")
                errors.append(
                    VerificationIssue(
                        code="S-INV-1",
                        severity="error",
                        target=f"{scenario.id}#step{idx + 1}",
                        message=(
                            f"target_component '{st.target_component}' missing or incompatible with "
                            f"log_source '{st.log_source.value}'."
                        ),
                    )
                )
                continue
            resolved_comp = cand
        else:
            pref = tuple(st.preferred_asset_types)
            comp, _, _, _ = topo.resolve_threat_target(
                st.log_source,
                "custom_sensor",
                "custom_target",
                "10.30.0.10",
                preferred_asset_types=pref,
            )
            if comp is None:
                failed_checks.add("S-INV-1")
                errors.append(
                    VerificationIssue(
                        code="S-INV-1",
                        severity="error",
                        target=f"{scenario.id}#step{idx + 1}",
                        message=(
                            f"Architecture has no component supporting log_source '{st.log_source.value}'."
                        ),
                    )
                )
                continue
            resolved_comp = comp

        markers_parts = [
            str(st.details.get(k, ""))
            for k in ("command_line", "file_path", "process_name", "parent_process")
            if k in st.details
        ]
        records.append(
            _ChainStepRecord(
                index=idx,
                actor_category=scenario.actor_category,
                dst_component=resolved_comp.id,
                log_source=st.log_source,
                timestamp=cur_ts,
                mitre_tactic=st.mitre_tactic,
                mitre_technique=st.mitre_technique,
                outcome=st.outcome,
                os_markers_text=" ".join(markers_parts),
                declared_os=None if st.os_filter == "any" else st.os_filter,
            )
        )

    _verify_chain_records(
        scenario.id,
        records,
        enriched,
        comp_by_id,
        topo_graph,
        waf_downstream,
        errors,
        warnings,
        failed_checks,
    )
    checks_total = 5
    return VerificationReport(
        passed=len(errors) == 0,
        checks_total=checks_total,
        checks_passed=max(0, checks_total - len(failed_checks)),
        errors=errors,
        warnings=warnings,
    )


def verify_attack_events(
    spec: ArchitectureSpec,
    events: Sequence[SecurityEvent],
) -> VerificationReport:
    """Verify all malicious attack chains (grouped by correlation_id) emitted by a simulation."""
    enriched, comp_by_id, topo_graph, waf_downstream = _prepare_graph_maps(spec)
    errors: list[VerificationIssue] = []
    warnings: list[VerificationIssue] = []
    failed_checks: set[str] = set()

    by_chain: dict[str, list[SecurityEvent]] = {}
    for ev in events:
        if ev.labels.get("is_malicious"):
            cid = ev.correlation_id or ev.actor_id
            by_chain.setdefault(cid, []).append(ev)

    for chain_id, chain_events in by_chain.items():
        sorted_evs = sorted(chain_events, key=lambda e: e.timestamp)
        records: list[_ChainStepRecord] = []
        for idx, ev in enumerate(sorted_evs):
            markers_parts = [
                str(ev.details.get(k, ""))
                for k in ("command_line", "file_path", "process_name", "parent_process")
                if k in ev.details
            ]
            declared_os = str(ev.details.get("os_type", "")).strip().lower() or None
            records.append(
                _ChainStepRecord(
                    index=idx,
                    actor_category=ev.actor_category,
                    dst_component=ev.dst_component,
                    log_source=ev.log_source,
                    timestamp=ev.timestamp,
                    mitre_tactic=str(ev.labels.get("mitre_tactic") or ""),
                    mitre_technique=str(ev.labels.get("mitre_technique") or ""),
                    outcome=str(ev.outcome),
                    os_markers_text=" ".join(markers_parts),
                    declared_os=declared_os,
                )
            )
        _verify_chain_records(
            chain_id,
            records,
            enriched,
            comp_by_id,
            topo_graph,
            waf_downstream,
            errors,
            warnings,
            failed_checks,
        )

    checks_total = 5
    return VerificationReport(
        passed=len(errors) == 0,
        checks_total=checks_total,
        checks_passed=max(0, checks_total - len(failed_checks)),
        errors=errors,
        warnings=warnings,
    )
