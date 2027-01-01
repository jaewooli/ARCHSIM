from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Literal

import networkx as nx
from pydantic import BaseModel, Field

from archsim.catalog import ASSET_CATALOG
from archsim.llm.guardrails import (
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
    r"([가-힣a-z0-9_/\-,]+(?:\s+[가-힣a-z0-9_/\-,]+){0,5})\s*(?:은|는|이|가|도|을|를)?\s*(?:없이|없음|없고|없으며|없다|제외(?:하고|됨|하며)?|미사용|미적용|빼고|안\s*쓰고|안\s*씀)",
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
            seg = re.split(r"[.;\n]|\S*(?:이고|이며|있는)\s+|\b(?:with|having)\s+", seg)[-1].strip()
            if seg:
                seg_low = seg.lower()
                # Separate Korean particles/conjunctions attached directly to ASCII tokens so \b matches
                seg_low = re.sub(
                    r"([a-z0-9])(?:와|과|랑|이랑|은|는|이|가|을|를|도|이나|나)(?=\s|$|,|/)",
                    r"\1 ",
                    seg_low,
                )
                segments.append(seg_low)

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
    return VerificationReport(
        passed=hard_errors_count == 0,
        checks_total=checks_total,
        checks_passed=max(0, checks_total - len(failed_checks)),
        errors=errors,
        warnings=warnings,
    )


_EXTERNAL_SAAS_VENDORS_REPAIR: frozenset[str] = frozenset(
    {
        "okta",
        "crowdstrike_falcon",
        "github_actions",
        "github",
        "proofpoint",
        "azure_ad",
        "entra_id",
        "google_workspace",
        "microsoft_365",
    }
)

_PROTOCOL_DEFAULT_PORTS: dict[str, list[int]] = {
    "https": [443],
    "http": [80],
    "ssh": [22],
    "rdp": [3389],
    "dns": [53],
    "smtp": [25],
    "smtps": [465, 587],
    "imaps": [993],
    "ldap": [389],
    "ldaps": [636],
    "saml/oidc": [443],
    "oidc": [443],
    "tls": [443],
}


def _infer_ports_from_protocol(protocol: str) -> list[int]:
    p = (protocol or "").strip().lower()
    if not p:
        return []
    if p in _PROTOCOL_DEFAULT_PORTS:
        return list(_PROTOCOL_DEFAULT_PORTS[p])
    m = re.search(r"(\d{2,5})", p)
    if m:
        port = int(m.group(1))
        if 1 <= port <= 65535:
            return [port]
    return []


def _repair_topology_realism(repaired: ArchitectureSpec, repairs: list[str]) -> None:
    """Auto-correct common unrealistic protocols, cloud SaaS zoning, and missing core links."""
    comp_by_id = {c.id: c for c in repaired.components}

    # 1. Cloud SaaS zoning normalization
    for comp in repaired.components:
        if comp.type == AssetType.WORKSTATION:
            continue
        v_low = (comp.vendor or "").lower()
        if v_low in _EXTERNAL_SAAS_VENDORS_REPAIR and comp.zone in (
            NetworkZone.CORPORATE,
            NetworkZone.MANAGEMENT,
            NetworkZone.PRIVATE_APP,
        ):
            new_zone = NetworkZone.INTERNET if v_low == "proofpoint" else NetworkZone.CLOUD_CONTROL_PLANE
            repairs.append(f"Moved cloud SaaS '{comp.id}' ({comp.vendor}) from '{comp.zone.value}' -> '{new_zone.value}'")
            comp.zone = new_zone
            comp.ip_address = None
            comp.fqdn = None

    # 2. Protocol & direction realism fixes + allowed_ports inference
    for edge in repaired.edges:
        src = comp_by_id.get(edge.source)
        dst = comp_by_id.get(edge.target)
        if src is None or dst is None:
            continue
        proto = (edge.protocol or "").lower()
        ports = set(edge.allowed_ports or [])

        if src.type == AssetType.EMAIL_GATEWAY and dst.type == AssetType.WORKSTATION and ("smtp" in proto or 25 in ports):
            edge.source, edge.target = dst.id, src.id
            edge.protocol = "https"
            edge.allowed_ports = [443]
            repairs.append(f"Normalized unrealistic SMTP edge -> '{edge.source} -> {edge.target}' (https/443)")
        elif src.type == AssetType.VPN and dst.type == AssetType.BASTION and ("443" in proto or (443 in ports and 22 not in ports)):
            edge.protocol = "ssh"
            edge.allowed_ports = [22]
            repairs.append(f"Normalized VPN->Bastion protocol on '{edge.source} -> {edge.target}' -> ssh (22)")
        elif src.type == AssetType.BASTION and dst.type == AssetType.KUBERNETES and ("ssh" in proto or 22 in ports):
            edge.protocol = "https"
            edge.allowed_ports = [443]
            repairs.append(f"Normalized Bastion->Kubernetes protocol on '{edge.source} -> {edge.target}' -> https (443, kubectl)")

        if not edge.allowed_ports:
            inferred = _infer_ports_from_protocol(edge.protocol)
            if inferred:
                edge.allowed_ports = inferred

    # 3. Missing realistic core connections (workstation -> SSO/VPN, cicd -> registry -> k8s)
    existing_pairs = {(e.source, e.target) for e in repaired.edges}
    ws_comps = [c for c in repaired.components if c.type == AssetType.WORKSTATION]
    sso_comps = [c for c in repaired.components if c.type == AssetType.IDP_SSO]
    vpn_comps = [c for c in repaired.components if c.type == AssetType.VPN]
    if ws_comps and sso_comps:
        if not any((w.id, s.id) in existing_pairs or (s.id, w.id) in existing_pairs for w in ws_comps for s in sso_comps):
            repaired.edges.append(InfraEdge(source=ws_comps[0].id, target=sso_comps[0].id, protocol="https", allowed_ports=[443]))
            existing_pairs.add((ws_comps[0].id, sso_comps[0].id))
            repairs.append(f"Connected workstation '{ws_comps[0].id}' -> IdP/SSO '{sso_comps[0].id}' (https/443)")
    if ws_comps and vpn_comps:
        if not any((w.id, v.id) in existing_pairs or (v.id, w.id) in existing_pairs for w in ws_comps for v in vpn_comps):
            repaired.edges.append(InfraEdge(source=ws_comps[0].id, target=vpn_comps[0].id, protocol="https", allowed_ports=[443]))
            existing_pairs.add((ws_comps[0].id, vpn_comps[0].id))
            repairs.append(f"Connected workstation '{ws_comps[0].id}' -> VPN '{vpn_comps[0].id}' (https/443)")

    cicd_comps = [c for c in repaired.components if c.type == AssetType.CICD]
    reg_comps = [c for c in repaired.components if c.type == AssetType.CONTAINER_REGISTRY]
    k8s_comps = [c for c in repaired.components if c.type == AssetType.KUBERNETES]
    if cicd_comps and reg_comps and (cicd_comps[0].id, reg_comps[0].id) not in existing_pairs:
        repaired.edges.append(InfraEdge(source=cicd_comps[0].id, target=reg_comps[0].id, protocol="https", allowed_ports=[443]))
        existing_pairs.add((cicd_comps[0].id, reg_comps[0].id))
        repairs.append(f"Connected CI/CD '{cicd_comps[0].id}' -> registry '{reg_comps[0].id}' (https/443)")
    if k8s_comps and reg_comps and (k8s_comps[0].id, reg_comps[0].id) not in existing_pairs:
        repaired.edges.append(InfraEdge(source=k8s_comps[0].id, target=reg_comps[0].id, protocol="https", allowed_ports=[443]))
        existing_pairs.add((k8s_comps[0].id, reg_comps[0].id))
        repairs.append(f"Connected Kubernetes '{k8s_comps[0].id}' -> registry '{reg_comps[0].id}' (https/443)")

    # 4. Identity / Cloud Trust edges (BloodHound / Wiz model: IRSA, OIDC, AD)
    iam_comps = [c for c in repaired.components if c.type == AssetType.IAM]
    if iam_comps:
        iam_id = iam_comps[0].id
        if k8s_comps and (k8s_comps[0].id, iam_id) not in existing_pairs:
            repaired.edges.append(
                InfraEdge(
                    source=k8s_comps[0].id,
                    target=iam_id,
                    protocol="irsa/oidc",
                    edge_type="identity_trust",
                    allowed_ports=[443],
                    description="EKS/K8s Pod IRSA OIDC Role Trust",
                )
            )
            existing_pairs.add((k8s_comps[0].id, iam_id))
            repairs.append(f"Added identity_trust edge '{k8s_comps[0].id}' -> '{iam_id}' (irsa/oidc)")
        if sso_comps and (sso_comps[0].id, iam_id) not in existing_pairs:
            repaired.edges.append(
                InfraEdge(
                    source=sso_comps[0].id,
                    target=iam_id,
                    protocol="saml/oidc",
                    edge_type="identity_trust",
                    allowed_ports=[443],
                    description="IdP SAML/OIDC federation to Cloud IAM",
                )
            )
            existing_pairs.add((sso_comps[0].id, iam_id))
            repairs.append(f"Added identity_trust edge '{sso_comps[0].id}' -> '{iam_id}' (saml/oidc)")
        if cicd_comps and (cicd_comps[0].id, iam_id) not in existing_pairs:
            repaired.edges.append(
                InfraEdge(
                    source=cicd_comps[0].id,
                    target=iam_id,
                    protocol="oidc",
                    edge_type="identity_trust",
                    allowed_ports=[443],
                    description="CI/CD OIDC deployment role trust",
                )
            )
            existing_pairs.add((cicd_comps[0].id, iam_id))
            repairs.append(f"Added identity_trust edge '{cicd_comps[0].id}' -> '{iam_id}' (oidc)")
        for data_c in repaired.components:
            if data_c.type in (AssetType.OBJECT_STORAGE, AssetType.SECRETS_MANAGER) and (iam_id, data_c.id) not in existing_pairs:
                repaired.edges.append(
                    InfraEdge(
                        source=iam_id,
                        target=data_c.id,
                        protocol="iam-policy/https",
                        edge_type="identity_trust",
                        allowed_ports=[443],
                        description="Cloud IAM role/policy access to data plane",
                    )
                )
                existing_pairs.add((iam_id, data_c.id))
                repairs.append(f"Added identity_trust edge '{iam_id}' -> '{data_c.id}' (iam-policy/https)")
    ad_comps = [c for c in repaired.components if c.type == AssetType.ACTIVE_DIRECTORY]
    if ws_comps and ad_comps:
        if not any((w.id, a.id) in existing_pairs or (a.id, w.id) in existing_pairs for w in ws_comps for a in ad_comps):
            repaired.edges.append(
                InfraEdge(
                    source=ws_comps[0].id,
                    target=ad_comps[0].id,
                    protocol="kerberos/ldap",
                    edge_type="identity_trust",
                    allowed_ports=[88, 389, 636],
                    description="Corporate workstation Active Directory Kerberos/LDAP trust",
                )
            )
            existing_pairs.add((ws_comps[0].id, ad_comps[0].id))
            repairs.append(f"Added identity_trust edge '{ws_comps[0].id}' -> '{ad_comps[0].id}' (kerberos/ldap)")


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
        # Normalize accidental public exposure on strictly internal zones (keep DATA zone as T-INV-4 advisory)
        if comp.zone in (NetworkZone.PRIVATE_APP, NetworkZone.CORPORATE, NetworkZone.MANAGEMENT) and comp.exposure == "public":
            comp.exposure = "internal"
            repairs.append(f"Normalized exposure='public' -> 'internal' on '{comp.id}' (zone={comp.zone.value})")

    _repair_topology_realism(repaired, repairs)

    # Deduplicate duplicate (source, target, protocol, edge_type) edges while merging allowed_ports
    dedup_edges: dict[tuple[str, str, str, str], InfraEdge] = {}
    dup_removed = 0
    for edge in repaired.edges:
        ekey = (edge.source, edge.target, (edge.protocol or "").strip().lower(), edge.edge_type)
        prev = dedup_edges.get(ekey)
        if prev is None:
            dedup_edges[ekey] = edge.model_copy(update={"allowed_ports": sorted(set(edge.allowed_ports))})
        else:
            dup_removed += 1
            merged_ports = sorted(set(prev.allowed_ports) | set(edge.allowed_ports))
            prev.allowed_ports = merged_ports
            if not prev.description and edge.description:
                prev.description = edge.description
    if dup_removed > 0:
        repaired.edges = list(dedup_edges.values())
        repairs.append(f"Merged {dup_removed} duplicate topology edge(s)")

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

    if rec.mitre_technique.startswith("T1566") or (
        AssetType.EMAIL_GATEWAY in seen_types and comp.type in (AssetType.WORKSTATION, AssetType.EDR)
    ):
        return True, ""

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

    if foothold_set and comp.type in (AssetType.DNS, AssetType.DLP, AssetType.FIREWALL, AssetType.EDR):
        return True, ""

    if rec.outcome in ("failure", "blocked") and rec.mitre_tactic in ("Reconnaissance", "Discovery"):
        return True, ""

    if foothold_set and comp.id in topo_graph:
        for fid in foothold_set:
            if fid in topo_graph and nx.has_path(topo_graph, fid, comp.id):
                sp_len = nx.shortest_path_length(topo_graph, fid, comp.id)
                if sp_len == 1:
                    return True, ""
                if sp_len == 2:
                    if rec.actor_category == ActorCategory.EXTERNAL_ATTACKER and not cred_set:
                        mid_nodes = nx.shortest_path(topo_graph, fid, comp.id)[1:-1]
                        guard_types = (AssetType.WAF, AssetType.FIREWALL, AssetType.BASTION)
                        if any(
                            mid in comp_by_id
                            and comp_by_id[mid].type in guard_types
                            and comp_by_id[mid].type not in seen_types
                            for mid in mid_nodes
                        ):
                            continue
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

        reachable, reason = _is_reachable_step(
            rec, comp, comp_by_id, topo_graph, foothold_set, cred_set, seen_types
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
        failed_checks,
    )

    # S-INV-6: Anti-stalling — forbid 3+ consecutive steps stuck on the same component when multi-asset topology exists
    if len(spec.components) >= 3 and len(records) >= 3:
        cur_id: str | None = None
        cur_run = 0
        max_run = 0
        stalled_id = ""
        for rec in records:
            if rec.dst_component == cur_id:
                cur_run += 1
            else:
                cur_id = rec.dst_component
                cur_run = 1
            if cur_run > max_run:
                max_run = cur_run
                stalled_id = cur_id or ""
        if max_run >= 3:
            failed_checks.add("S-INV-6")
            errors.append(
                VerificationIssue(
                    code="S-INV-6",
                    severity="error",
                    target=scenario.id,
                    message=(
                        f"Scenario stalls on '{stalled_id}' for {max_run} consecutive steps without pivoting. "
                        "Allow at most 2 consecutive steps on one node (local vertical escalation), then pivot across a connected edge."
                    ),
                )
            )

    # S-INV-FACT: Non-blocking Fact-Chain Closure warning (dangling requires_facts)
    produced_facts: set[str] = set()
    for idx, st in enumerate(scenario.steps):
        for req in st.requires_facts:
            if req and req not in produced_facts:
                warnings.append(
                    VerificationIssue(
                        code="S-INV-FACT",
                        severity="warning",
                        target=f"{scenario.id}#step{idx + 1}",
                        message=f"Step requires fact '{req}' which was not produced by any earlier step.",
                    )
                )
        if st.outcome not in ("blocked", "failure"):
            produced_facts.update(f for f in st.produces_facts if f)

    # S-INV-PORT, S-INV-TELEM, S-INV-POSTURE: Non-blocking realism & telemetry diagnostics
    edge_lookup = {(e.source, e.target): e for e in enriched.edges}
    rev_edge_lookup = {(e.target, e.source): e for e in enriched.edges}
    for idx, st in enumerate(scenario.steps, start=1):
        target_label = f"{scenario.id}#step{idx}"
        details = st.details or {}
        blob = f"{st.event_type} {st.action} {st.movement_vector or ''} {details}".lower()

        # S-INV-PORT: Allowed-port compliance on traversed edge for non-blocked steps
        if st.source_component and st.target_component and st.outcome not in ("blocked", "failure"):
            edge = edge_lookup.get((st.source_component, st.target_component)) or rev_edge_lookup.get(
                (st.source_component, st.target_component)
            )
            raw_port = details.get("dst_port")
            if edge is not None and edge.allowed_ports and isinstance(raw_port, int) and not isinstance(raw_port, bool):
                if raw_port not in edge.allowed_ports:
                    warnings.append(
                        VerificationIssue(
                            code="S-INV-PORT",
                            severity="warning",
                            target=target_label,
                            message=(
                                f"dst_port {raw_port} is not permitted on edge '{edge.source}->{edge.target}' "
                                f"(allowed_ports={edge.allowed_ports})."
                            ),
                        )
                    )

        # S-INV-TELEM: TTP <-> observable log source attribution realism
        if st.log_source == LogSourceType.CLOUD_AUDIT and (
            "169.254.169.254" in blob or "latest/meta-data" in blob
        ):
            warnings.append(
                VerificationIssue(
                    code="S-INV-TELEM",
                    severity="warning",
                    target=target_label,
                    message=(
                        "IMDS link-local request (169.254.169.254) is not logged in CloudTrail (cloud_audit); "
                        "log IMDS access on host/EDR/HTTP telemetry and reserve cloud_audit for subsequent AWS API calls."
                    ),
                )
            )
        if (
            st.log_source == LogSourceType.WAF
            and st.outcome in ("alert", "success")
            and any(tok in blob for tok in ("jndi:", "cve-2021-44228", "union select", "or 1=1"))
            and not any(tok in blob for tok in ("bypass", "evasion", "monitor", "encoded", "obfuscat"))
        ):
            warnings.append(
                VerificationIssue(
                    code="S-INV-TELEM",
                    severity="warning",
                    target=target_label,
                    message=(
                        "Unobfuscated exploit payload passed WAF with outcome='alert'/'success'; "
                        "prefer outcome='blocked' + evasion/alternate vector or justify with waf_mode='monitor_only'."
                    ),
                )
            )

        # S-INV-POSTURE: Respect hardened topology controls (IMDSv2, MFA)
        comp = comp_by_id.get(st.target_component or "")
        if comp is not None and st.outcome in ("alert", "success"):
            cmeta = comp.metadata or {}
            cvulns = {str(v).lower() for v in comp.vulnerabilities}
            imds_hardened = (
                cmeta.get("imds_v2_required") is True
                or cmeta.get("imdsv2_required") is True
                or cmeta.get("imds_v2_enforced") is True
                or (cmeta.get("security_posture") == "hardened" and "imds_v1" not in cvulns)
            )
            if imds_hardened and ("imds_v1" in blob or "imdsv1" in blob or "169.254.169.254" in blob):
                warnings.append(
                    VerificationIssue(
                        code="S-INV-POSTURE",
                        severity="warning",
                        target=target_label,
                        message=(
                            f"Target '{comp.id}' enforces IMDSv2/hardened posture; IMDSv1 theft should be blocked or pivoted."
                        ),
                    )
                )
            if (
                (cmeta.get("mfa_enforced") is True or cmeta.get("mfa_enabled") is True)
                and st.log_source in (LogSourceType.IDP_AUTH, LogSourceType.VPN_AUTH)
                and any(tok in blob for tok in ("stuffing", "brute", "password_login", "valid_accounts"))
                and not any(tok in blob for tok in ("fatigue", "push", "cookie", "token", "mfa_bypass", "session_hijack"))
            ):
                warnings.append(
                    VerificationIssue(
                        code="S-INV-POSTURE",
                        severity="warning",
                        target=target_label,
                        message=(
                            f"Target '{comp.id}' enforces MFA; password-only login should not succeed without MFA-fatigue/token vector."
                        ),
                    )
                )

    # S-INV-CRED: Credential-mechanism conflation & blocked-to-evasion continuity
    scenario_blobs = [
        f"{st.event_type} {st.action} {st.movement_vector or ''} {st.details or {}}".lower()
        for st in scenario.steps
    ]
    has_imds = any(
        any(tok in b for tok in ("169.254.169.254", "imds_v1", "imdsv1", "latest/meta-data"))
        for b in scenario_blobs
    )
    has_imds_success = any(
        st.outcome in ("alert", "success")
        and any(tok in b for tok in ("169.254.169.254", "imds_v1", "imdsv1", "latest/meta-data"))
        for st, b in zip(scenario.steps, scenario_blobs, strict=False)
    )
    has_irsa_webid = any("assumerolewithwebidentity" in b for b in scenario_blobs)
    has_sa_token = any("serviceaccount/token" in b for b in scenario_blobs)
    if (has_imds_success and has_irsa_webid) or (has_imds and has_irsa_webid and not has_sa_token):
        warnings.append(
            VerificationIssue(
                code="S-INV-CRED",
                severity="warning",
                target=scenario.id,
                message=(
                    "Scenario conflates EC2 IMDS (169.254.169.254/imds_v1) with EKS IRSA "
                    "AssumeRoleWithWebIdentity (use ONE coherent credential mechanism, or mark an IMDS probe blocked before pivoting to IRSA)."
                ),
            )
        )
    _evasion_tokens = (
        "evas",
        "bypass",
        "alternate",
        "obfuscat",
        "monitor",
        "encoded",
        "fallback",
        "waf_mode",
        "nested",
        "lower:",
        "upper:",
        "split",
    )
    for idx in range(len(scenario.steps) - 1):
        prev_st = scenario.steps[idx]
        next_st = scenario.steps[idx + 1]
        if prev_st.outcome == "blocked" and next_st.outcome in ("alert", "success"):
            same_or_downstream = (
                next_st.target_component == prev_st.target_component
                or next_st.source_component == prev_st.target_component
                or (
                    prev_st.target_component is not None
                    and next_st.target_component is not None
                    and (
                        (prev_st.target_component, next_st.target_component) in edge_lookup
                        or (prev_st.target_component, next_st.target_component) in rev_edge_lookup
                    )
                )
            )
            next_ev_blob = (
                f"{next_st.movement_type or ''} {next_st.movement_vector or ''} {next_st.details or {}}".lower()
            )
            if same_or_downstream and not any(tok in next_ev_blob for tok in _evasion_tokens):
                warnings.append(
                    VerificationIssue(
                        code="S-INV-CRED",
                        severity="warning",
                        target=f"{scenario.id}#step{idx + 2}",
                        message=(
                            f"Step {idx + 2} succeeds immediately after blocked step {idx + 1} "
                            "without explicit evasion/bypass/alternate-path justification."
                        ),
                    )
                )

    checks_total = 6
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
