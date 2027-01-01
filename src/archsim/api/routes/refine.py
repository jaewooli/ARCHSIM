from __future__ import annotations

import json
import re
from collections import deque
from typing import Any, Literal

import yaml
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from archsim.catalog import ASSET_CATALOG
from archsim.exporters import ExportFormat, event_to_record, export_events, export_extension
from archsim.exporters.siem_native import to_wazuh_syslog_line
from archsim.llm.client import LLMConfig, LLMError, OpenAICompatibleLLMClient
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
    ScaleConfig,
    ScalePreset,
    SecurityEvent,
    Severity,
    VolumeProfile,
)
from archsim.parsers import InputFormat, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.parsers.natural_language import apply_security_posture
from archsim.parsers.topology import parse_topology_dict
from archsim.security.audit import (
    FailOnLevel,
    format_audit_markdown,
    format_audit_sarif,
    run_architecture_audit,
)
from archsim.security.rules_gen import RuleFormat, evaluate_scenario_detection_coverage, generate_detection_rules
from archsim.security.scoring import score_scenario_candidate
from archsim.security.threat_model import analyze_scenario_threat_frameworks, analyze_topology_threat_model
from archsim.security.verifier import (
    extract_excluded_asset_types,
    repair_topology_deterministic,
    verify_custom_scenario,
    verify_topology,
)
from archsim.simulator import stream_telemetry
from archsim.simulator.dsl import (
    CustomAttackScenario,
    CustomScenarioStep,
    _infer_missing_movement_fields,
    load_custom_scenarios_yaml,
)

router = APIRouter(prefix="/api/v1", tags=["refine-preview"])

_FALLBACK_TOPOLOGY_YAML = (
    "name: DefaultTarget\n"
    "components:\n"
    "  - id: edge-waf\n    type: waf\n"
    "  - id: web-app\n    type: web_app\n"
    "  - id: prod-db\n    type: database\n"
    "  - id: prod-s3\n    type: object_storage\n"
    "  - id: okta-sso\n    type: idp_sso\n"
    "  - id: corp-edr\n    type: edr\n"
)

_ASSET_RULE_ALIASES: tuple[tuple[tuple[str, ...], AssetType, NetworkZone, str, str, list[int]], ...] = (
    (("redis", "memcached", "cache", "캐시"), AssetType.CACHE, NetworkZone.DATA, "internal", "redis", [6379]),
    (("waf", "방화벽 웹"), AssetType.WAF, NetworkZone.DMZ, "public", "aws_waf", [443]),
    (("siem", "wazuh", "splunk", "elastic"), AssetType.SIEM, NetworkZone.MANAGEMENT, "internal", "wazuh", [1514, 1515]),
    (("edr", "crowdstrike", "sentinelone", "defender"), AssetType.EDR, NetworkZone.CORPORATE, "internal", "crowdstrike", [443]),
    (("vault", "secrets", "secret manager", "시크릿", "볼트"), AssetType.SECRETS_MANAGER, NetworkZone.DATA, "restricted", "hashicorp_vault", [8200]),
    (("bastion", "jumpbox", "배스천", "점프서버"), AssetType.BASTION, NetworkZone.MANAGEMENT, "restricted", "linux", [22]),
    (("vpn",), AssetType.VPN, NetworkZone.DMZ, "public", "openvpn", [1194, 443]),
    (("idp", "okta", "sso"), AssetType.IDP_SSO, NetworkZone.CLOUD_CONTROL_PLANE, "internal", "okta", [443]),
    (("active directory", "ad ", "domain controller"), AssetType.ACTIVE_DIRECTORY, NetworkZone.CORPORATE, "internal", "microsoft_ad", [389, 636]),
    (("postgres", "postgresql", "mysql", "mariadb", "rds", "database", "db", "데이터베이스"), AssetType.DATABASE, NetworkZone.DATA, "restricted", "postgresql", [5432]),
    (("s3", "bucket", "object storage", "버킷", "스토리지"), AssetType.OBJECT_STORAGE, NetworkZone.DATA, "restricted", "aws_s3", [443]),
    (("kubernetes", "k8s", "eks", "gke", "aks", "쿠버네티스"), AssetType.KUBERNETES, NetworkZone.PRIVATE_APP, "internal", "aws_eks", [443]),
    (("cicd", "ci/cd", "jenkins", "github actions", "gitlab"), AssetType.CICD, NetworkZone.MANAGEMENT, "internal", "github_actions", [443]),
    (("dns",), AssetType.DNS, NetworkZone.DMZ, "public", "route53", [53]),
    (("firewall", "palo alto", "fortinet", "방화벽"), AssetType.FIREWALL, NetworkZone.DMZ, "public", "palo_alto", [443]),
    (("dlp",), AssetType.DLP, NetworkZone.CORPORATE, "internal", "generic", [443]),
)

_REMOVE_VERBS = ("remove", "delete", "drop", "제거", "삭제", "빼줘", "빼고", "빼")
_ADD_VERBS = ("add", "include", "insert", "append", "create", "추가", "넣어", "넣고", "붙여", "배치", "생성")
_PORT_LIST_RE = re.compile(
    r"(?:(?:ports?|포트)\s*[:=]?\s*(\d{1,5}(?:\s*[,/]\s*\d{1,5})*)|(\d{2,5}(?:\s*[,/]\s*\d{2,5})*)\s*(?:번|포트|ports?))",
    re.IGNORECASE,
)
_CLAUSE_SPLIT_RE = re.compile(
    r"(?:\s*(?:[.;\n]|(?<!\d),(?!\s*\d)|하고|으며|고\s+|그리고|및|\band\b|\bthen\b)\s*)",
    re.IGNORECASE,
)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_STEP_NUM_RE = re.compile(r"(?:(?:step|단계)\s*#?(\d+)|(\d+)\s*(?:번|번째)?\s*단계)", re.IGNORECASE)


class TopologyRefineRequest(BaseModel):
    content: str = Field(..., min_length=1)
    format: InputFormat = "auto"
    instruction: str = Field(..., min_length=1, max_length=2000)
    use_llm: bool = True
    strict_llm: bool = False
    lang: str = "en"


class ScenarioRefineRequest(BaseModel):
    yaml_content: str = Field(..., min_length=1)
    instruction: str = Field(..., min_length=1, max_length=2000)
    content: str | None = None
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    use_llm: bool = True
    strict_llm: bool = False
    lang: str = "en"


class ScenarioCompatibilityRequest(BaseModel):
    yaml_content: str = Field(..., min_length=1)
    content: str | None = None
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    lang: str = "en"


class ExportPreviewRequest(BaseModel):
    content: str | None = None
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    scale: ScaleConfig = Field(
        default_factory=lambda: ScaleConfig(
            preset=ScalePreset.TINY,
            total_actors=10,
            threat_ratio=0.2,
            events_per_actor=2.0,
            volume_profile=VolumeProfile.COMPACT,
            seed=42,
        )
    )
    custom_scenarios_yaml: str | None = None
    custom_scenarios_yaml_list: list[str] = Field(default_factory=list)
    export_format: ExportFormat | Literal["wazuh_raw"] = "json"
    strip_labels: bool = False
    sample_count: int = Field(default=3, ge=1, le=5)
    use_llm: bool = False


def _serialize_architecture_yaml(spec: ArchitectureSpec) -> str:
    comps_out: list[dict[str, Any]] = []
    for c in spec.components:
        item: dict[str, Any] = {
            "id": c.id,
            "name": c.name,
            "type": c.type.value if hasattr(c.type, "value") else str(c.type),
            "zone": c.zone.value if hasattr(c.zone, "value") else str(c.zone),
            "vendor": c.vendor,
            "exposure": str(c.exposure),
        }
        if c.criticality:
            item["criticality"] = c.criticality
        if c.vulnerabilities:
            item["vulnerabilities"] = list(c.vulnerabilities)
        if c.metadata:
            item["metadata"] = dict(c.metadata)
        if c.tags:
            item["tags"] = dict(c.tags)
        if c.ip_address:
            item["ip_address"] = c.ip_address
        if c.fqdn:
            item["fqdn"] = c.fqdn
        comps_out.append(item)

    edges_out: list[dict[str, Any]] = []
    for e in spec.edges:
        edge_item: dict[str, Any] = {
            "source": e.source,
            "target": e.target,
            "protocol": e.protocol,
        }
        if e.edge_type != "network":
            edge_item["edge_type"] = e.edge_type
        if e.allowed_ports:
            edge_item["allowed_ports"] = list(e.allowed_ports)
        if e.description:
            edge_item["description"] = e.description
        edges_out.append(edge_item)

    doc: dict[str, Any] = {
        "name": spec.name,
        "description": spec.description,
        "environments": list(spec.environments),
        "components": comps_out,
        "edges": edges_out,
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def _compute_topology_diff(before: ArchitectureSpec, after: ArchitectureSpec) -> dict[str, list[str]]:
    b_comps = {c.id: c for c in before.components}
    a_comps = {c.id: c for c in after.components}
    added_comps = sorted(set(a_comps) - set(b_comps))
    removed_comps = sorted(set(b_comps) - set(a_comps))
    modified_comps: list[str] = []
    for cid in sorted(set(b_comps) & set(a_comps)):
        bc, ac = b_comps[cid], a_comps[cid]
        if (
            bc.zone != ac.zone
            or bc.exposure != ac.exposure
            or bc.criticality != ac.criticality
            or sorted(bc.vulnerabilities) != sorted(ac.vulnerabilities)
            or bc.metadata != ac.metadata
            or bc.vendor != ac.vendor
        ):
            modified_comps.append(cid)

    def _edge_key(e: InfraEdge) -> str:
        ports = ",".join(str(p) for p in sorted(e.allowed_ports))
        return f"{e.source}->{e.target}({e.edge_type}:{e.protocol}{':' + ports if ports else ''})"

    b_edges = {_edge_key(e) for e in before.edges}
    a_edges = {_edge_key(e) for e in after.edges}
    return {
        "added_components": added_comps,
        "removed_components": removed_comps,
        "modified_components": modified_comps,
        "added_edges": sorted(a_edges - b_edges),
        "removed_edges": sorted(b_edges - a_edges),
    }


def _format_diff_summary(diff: dict[str, list[str]], lang: str) -> str:
    parts: list[str] = []
    is_ko = lang == "ko"
    if diff["added_components"]:
        lbl = "추가" if is_ko else "Added"
        parts.append(f"{lbl}: {', '.join(diff['added_components'])}")
    if diff["removed_components"]:
        lbl = "제거" if is_ko else "Removed"
        parts.append(f"{lbl}: {', '.join(diff['removed_components'])}")
    if diff["modified_components"]:
        lbl = "수정" if is_ko else "Modified"
        parts.append(f"{lbl}: {', '.join(diff['modified_components'])}")
    if diff["added_edges"]:
        lbl = "연결 변경/추가" if is_ko else "Edges+"
        parts.append(f"{lbl}: {len(diff['added_edges'])}")
    if not parts:
        return "변경 사항이 감지되지 않았습니다." if is_ko else "No structural changes detected."
    return " · ".join(parts)


def _unique_comp_id(base: str, existing_ids: set[str]) -> str:
    if base not in existing_ids:
        return base
    i = 2
    while f"{base}-{i}" in existing_ids:
        i += 1
    return f"{base}-{i}"


def _wire_new_component(spec: ArchitectureSpec, comp: InfraComponent, default_ports: list[int]) -> None:
    app_types = {AssetType.WEB_APP, AssetType.API_GATEWAY, AssetType.KUBERNETES, AssetType.MICROSERVICE, AssetType.VM_SERVER}
    edge_types = {AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP}
    existing_pairs = {(e.source, e.target) for e in spec.edges}

    if comp.type in (AssetType.CACHE, AssetType.DATABASE, AssetType.OBJECT_STORAGE, AssetType.SECRETS_MANAGER):
        sources = [c for c in spec.components if c.id != comp.id and c.type in app_types]
        if sources:
            src = sources[0]
            if (src.id, comp.id) not in existing_pairs:
                spec.edges.append(
                    InfraEdge(source=src.id, target=comp.id, protocol="tcp", allowed_ports=list(default_ports))
                )
    elif comp.type in (AssetType.WAF, AssetType.FIREWALL, AssetType.CDN):
        targets = [c for c in spec.components if c.id != comp.id and c.type in edge_types]
        if targets:
            tgt = targets[0]
            if (comp.id, tgt.id) not in existing_pairs:
                spec.edges.append(
                    InfraEdge(source=comp.id, target=tgt.id, protocol="https", allowed_ports=list(default_ports))
                )
    elif comp.type in (AssetType.IAM, AssetType.IDP_SSO):
        sources = [
            c
            for c in spec.components
            if c.id != comp.id and c.type in (AssetType.KUBERNETES, AssetType.CICD, AssetType.WORKSTATION, AssetType.IDP_SSO)
        ]
        if sources:
            src = sources[0]
            if (src.id, comp.id) not in existing_pairs:
                spec.edges.append(
                    InfraEdge(
                        source=src.id,
                        target=comp.id,
                        protocol="irsa/oidc" if comp.type == AssetType.IAM else "https",
                        edge_type="identity_trust" if comp.type == AssetType.IAM else "network",
                        allowed_ports=list(default_ports),
                    )
                )
    elif comp.type == AssetType.ACTIVE_DIRECTORY:
        sources = [c for c in spec.components if c.id != comp.id and c.type in (AssetType.WORKSTATION, AssetType.EDR, AssetType.VPN)]
        if sources:
            src = sources[0]
            if (src.id, comp.id) not in existing_pairs:
                spec.edges.append(
                    InfraEdge(
                        source=src.id,
                        target=comp.id,
                        protocol="kerberos/ldap",
                        edge_type="identity_trust",
                        allowed_ports=list(default_ports),
                    )
                )
    elif comp.type in (AssetType.SIEM, AssetType.EDR):
        sources = [c for c in spec.components if c.id != comp.id and c.type in (app_types | {AssetType.WORKSTATION})]
        if sources:
            src = sources[0]
            if (src.id, comp.id) not in existing_pairs:
                spec.edges.append(
                    InfraEdge(source=src.id, target=comp.id, protocol="tls", allowed_ports=list(default_ports))
                )
    elif spec.components:
        peer = next((c for c in spec.components if c.id != comp.id), None)
        if peer and (peer.id, comp.id) not in existing_pairs:
            spec.edges.append(
                InfraEdge(source=peer.id, target=comp.id, protocol="https", allowed_ports=list(default_ports))
            )


def _refine_topology_rules(base_spec: ArchitectureSpec, instruction: str, lang: str) -> tuple[ArchitectureSpec, str]:
    spec = base_spec.model_copy(deep=True)
    low = instruction.lower()
    clauses = [c.strip() for c in _CLAUSE_SPLIT_RE.split(instruction) if c.strip()] or [instruction]

    to_remove: set[str] = set()
    for clause in clauses:
        cl_low = clause.lower()
        if not any(v in cl_low for v in _REMOVE_VERBS):
            continue
        clause_matched = False
        for c in spec.components:
            if c.id.lower() in cl_low or (len(c.name) >= 3 and c.name.lower() in cl_low):
                to_remove.add(c.id)
                clause_matched = True
        if not clause_matched:
            for keywords, atype, *_ in _ASSET_RULE_ALIASES:
                if any(kw in cl_low for kw in keywords):
                    for c in spec.components:
                        if c.type == atype:
                            to_remove.add(c.id)
                            break
    if to_remove and len(to_remove) < len(spec.components):
        spec.components = [c for c in spec.components if c.id not in to_remove]
        spec.edges = [e for e in spec.edges if e.source not in to_remove and e.target not in to_remove]

    existing_ids = {c.id for c in spec.components}
    for clause in clauses:
        cl_low = clause.lower()
        if not any(v in cl_low for v in _ADD_VERBS) or any(v in cl_low for v in _REMOVE_VERBS):
            continue
        for keywords, atype, zone, exposure, vendor, ports in _ASSET_RULE_ALIASES:
            if not any(kw in cl_low for kw in keywords):
                continue
            if any(c.type == atype for c in spec.components) and not any(
                w in cl_low for w in ("new ", "another ", "새 ", "신규")
            ):
                continue
            base_id = f"{vendor.split('_')[0]}-{atype.value.replace('_', '-')}"
            cid = _unique_comp_id(base_id, existing_ids)
            existing_ids.add(cid)
            comp = InfraComponent(
                id=cid,
                name=f"{vendor.title().replace('_', ' ')} {atype.value.replace('_', ' ').title()}",
                type=atype,
                zone=zone,
                vendor=vendor,
                exposure=exposure,  # type: ignore[arg-type]
                log_sources=list(ASSET_CATALOG[atype].log_sources),
            )
            spec.components.append(comp)
            _wire_new_component(spec, comp, ports)

    for clause in clauses:
        cl_low = clause.lower()
        ports_found: list[int] = []
        for m in _PORT_LIST_RE.finditer(clause):
            raw_list = m.group(1) or m.group(2) or ""
            for tok in re.split(r"[,/]", raw_list):
                tok = tok.strip()
                if tok.isdigit():
                    ports_found.append(int(tok))
        valid_ports = sorted({p for p in ports_found if 1 <= p <= 65535})
        if not valid_ports:
            continue
        target_ids: set[str] = {c.id for c in spec.components if c.id.lower() in cl_low}
        if not target_ids:
            for keywords, atype, *_ in _ASSET_RULE_ALIASES:
                if any(kw in cl_low for kw in keywords):
                    target_ids.update(c.id for c in spec.components if c.type == atype)
        if not target_ids:
            if 5432 in valid_ports or 3306 in valid_ports:
                target_ids.update(c.id for c in spec.components if c.type == AssetType.DATABASE)
            elif 6379 in valid_ports:
                target_ids.update(c.id for c in spec.components if c.type == AssetType.CACHE)
            elif 22 in valid_ports:
                target_ids.update(c.id for c in spec.components if c.type == AssetType.BASTION)
            elif 443 in valid_ports or 80 in valid_ports:
                target_ids.update(c.id for c in spec.components if c.type in (AssetType.WEB_APP, AssetType.LOAD_BALANCER))
        if target_ids:
            for e in spec.edges:
                if e.target in target_ids:
                    e.allowed_ports = list(valid_ports)

    if "imdsv2" in low.replace("_", "").replace("-", "").replace(" ", ""):
        for c in spec.components:
            if c.type in (AssetType.KUBERNETES, AssetType.VM_SERVER, AssetType.WEB_APP, AssetType.MICROSERVICE):
                c.metadata["imds_v2_required"] = True
                c.vulnerabilities = [v for v in c.vulnerabilities if v != "imds_v1"]
    elif "imdsv1" in low.replace("_", "").replace("-", "").replace(" ", ""):
        for c in spec.components:
            if c.type in (AssetType.KUBERNETES, AssetType.VM_SERVER, AssetType.WEB_APP, AssetType.MICROSERVICE):
                c.metadata["imds_v2_required"] = False
                if "imds_v1" not in c.vulnerabilities:
                    c.vulnerabilities.append("imds_v1")

    if "mfa" in low:
        disable_mfa = any(w in low for w in ("disable", "off", "해제", "비활성", "끄"))
        for c in spec.components:
            if c.type in (AssetType.IDP_SSO, AssetType.VPN, AssetType.IAM):
                c.metadata["mfa_enforced"] = not disable_mfa
                if disable_mfa:
                    if "mfa_disabled" not in c.vulnerabilities:
                        c.vulnerabilities.append("mfa_disabled")
                else:
                    c.vulnerabilities = [v for v in c.vulnerabilities if v != "mfa_disabled"]

    if any(w in low for w in ("crown jewel", "핵심 자산", "tier0", "tier-0")):
        matched = [c for c in spec.components if c.id.lower() in low]
        if not matched:
            matched = [c for c in spec.components if c.type in (AssetType.DATABASE, AssetType.OBJECT_STORAGE, AssetType.IDP_SSO)]
        for c in matched:
            c.criticality = "tier0_crown_jewel"

    cves = [m.group(0).upper() for m in _CVE_RE.finditer(instruction)]
    if cves:
        targets = [c for c in spec.components if c.id.lower() in low] or [
            c for c in spec.components if c.type in (AssetType.WEB_APP, AssetType.API_GATEWAY, AssetType.KUBERNETES)
        ]
        if targets:
            for cve in cves:
                if cve not in targets[0].vulnerabilities:
                    targets[0].vulnerabilities.append(cve)

    # Exposure, Zone, and explicit Edge Connect/Disconnect adjustments per clause
    for clause in clauses:
        cl_low = clause.lower()
        mentioned = [
            c for c in spec.components
            if c.id.lower() in cl_low or (len(c.name) >= 3 and c.name.lower() in cl_low)
        ]
        if not mentioned:
            for keywords, atype, *_ in _ASSET_RULE_ALIASES:
                if any(kw in cl_low for kw in keywords):
                    mentioned.extend(c for c in spec.components if c.type == atype)

        # Exposure changes
        if mentioned:
            new_exp: Literal["public", "internal", "restricted"] | None = None
            if any(w in cl_low for w in ("exposure=public", "public", "외부 공개", "퍼블릭", "공개")):
                new_exp = "public"
            elif any(w in cl_low for w in ("exposure=restricted", "restricted", "제한", "격리")):
                new_exp = "restricted"
            elif any(w in cl_low for w in ("exposure=internal", "internal", "내부")):
                new_exp = "internal"
            if new_exp is not None and any(
                w in cl_low for w in ("exposure", "노출", "변경", "바꿔", "set", "make", "공개", "내부", "제한")
            ):
                for c in mentioned:
                    c.exposure = new_exp

            # Zone changes
            zone_map: tuple[tuple[tuple[str, ...], NetworkZone], ...] = (
                (("dmz",), NetworkZone.DMZ),
                (("private_app", "private app", "프라이빗"), NetworkZone.PRIVATE_APP),
                (("corporate", "사내망", "코퍼레이트"), NetworkZone.CORPORATE),
                (("management", "mgmt", "관리망"), NetworkZone.MANAGEMENT),
                (("cloud_control_plane", "control_plane"), NetworkZone.CLOUD_CONTROL_PLANE),
                (("zone=data", "data zone", "데이터 존"), NetworkZone.DATA),
            )
            for z_kws, z_val in zone_map:
                if any(zk in cl_low for zk in z_kws):
                    for c in mentioned:
                        c.zone = z_val
                    break

        # Connect / Disconnect two mentioned components
        if len(mentioned) >= 2:
            src_c, dst_c = mentioned[0], mentioned[1]
            if any(w in cl_low for w in ("disconnect", "unlink", "연결 해제", "끊")):
                spec.edges = [
                    e for e in spec.edges
                    if not ((e.source == src_c.id and e.target == dst_c.id) or (e.source == dst_c.id and e.target == src_c.id))
                ]
            elif any(w in cl_low for w in ("connect", "link", "연결", "이어")):
                if not any(e.source == src_c.id and e.target == dst_c.id for e in spec.edges):
                    spec.edges.append(InfraEdge(source=src_c.id, target=dst_c.id, protocol="https", allowed_ports=[443]))

    # Security posture instructions (hardened / realistic / vulnerable_lab)
    if any(w in low for w in ("hardened", "하드닝", "강화 보안", "보안 강화")):
        spec = apply_security_posture(spec, "hardened")
    elif any(w in low for w in ("vulnerable_lab", "vulnerable lab", "취약점 실습", "취약 랩", "취약 환경")):
        spec = apply_security_posture(spec, "vulnerable_lab")
    elif any(w in low for w in ("realistic posture", "현실 모드", "현실적 보안")):
        spec = apply_security_posture(spec, "realistic")

    enriched = enrich_architecture(spec)
    diff = _compute_topology_diff(base_spec, enriched)
    return enriched, _format_diff_summary(diff, lang)


def _summarize_paths_and_chokes(spec: ArchitectureSpec) -> dict[str, Any]:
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
        paths_out.append(
            {
                "id": f"path_{idx + 1}",
                "hops": hop_ids,
                "target": hop_ids[-1],
                "choke_point": inter[0],
                "label": " → ".join(hop_ids),
            }
        )
    chokes_out = [{"component_id": cid, "path_count": cnt} for cid, cnt in choke_counter.most_common(5)]
    return {"attack_paths": paths_out, "choke_points": chokes_out}


@router.post("/topology/refine")
def api_refine_topology(req: TopologyRefineRequest) -> dict[str, Any]:
    """Surgically refine an existing topology YAML via LLM or offline deterministic rules."""
    try:
        base_spec = enrich_architecture(parse_architecture_text(req.content, fmt=req.format, use_llm=False))
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    cfg: LLMConfig | None = None
    if req.use_llm:
        try:
            cfg = LLMConfig.from_env()
        except (LLMError, ValueError, TypeError) as exc:
            if req.strict_llm:
                raise HTTPException(status_code=502, detail=f"LLM configuration invalid: {exc}") from exc
            cfg = None
        if cfg is None and req.strict_llm:
            raise HTTPException(status_code=502, detail="LLM topology refine requested in strict mode, but no LLM is configured.")

    refined_spec: ArchitectureSpec | None = None
    diff_summary = ""
    used_llm = False
    llm_warnings: list[str] = []

    if cfg is not None:
        lang_name = "Korean" if req.lang == "ko" else "English"
        topo_payload = {
            "name": base_spec.name,
            "description": base_spec.description,
            "environments": list(base_spec.environments),
            "components": [
                {
                    "id": c.id,
                    "name": c.name,
                    "type": c.type.value,
                    "zone": c.zone.value,
                    "vendor": c.vendor,
                    "exposure": c.exposure,
                    "criticality": c.criticality,
                    "vulnerabilities": list(c.vulnerabilities),
                    "metadata": dict(c.metadata),
                    "tags": dict(c.tags),
                    "ip_address": c.ip_address,
                    "fqdn": c.fqdn,
                }
                for c in base_spec.components
            ],
            "edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "protocol": e.protocol,
                    "edge_type": e.edge_type,
                    "allowed_ports": list(e.allowed_ports),
                    "description": e.description,
                }
                for e in base_spec.edges
            ],
        }
        sys_prompt = (
            "You are a senior security architect performing a surgical edit on an existing ArchSim topology. "
            "Apply ONLY the requested changes and preserve all unrelated components, IDs, edges, edge_type ('network' vs 'identity_trust'), and metadata. "
            f"Respond ONLY with raw JSON (write 'diff_summary' in {lang_name}): "
            '{"topology": {"name": "...", "description": "...", "environments": [...], '
            '"components": [...], "edges": [...]}, "diff_summary": "concise change summary"}.'
        )
        try:
            client = OpenAICompatibleLLMClient(cfg)
            data = client.complete_json(
                sys_prompt,
                f"Current topology:\n{json.dumps(topo_payload, ensure_ascii=False)}\n\nInstruction:\n{req.instruction}",
            )
            topo_dict = data.get("topology") if isinstance(data, dict) else None
            if not isinstance(topo_dict, dict) or not topo_dict.get("components"):
                raise LLMError("LLM refine returned missing or empty 'topology'.")
            _allow_ws = AssetType.WORKSTATION not in extract_excluded_asset_types(req.instruction)
            refined_spec = enrich_architecture(
                parse_topology_dict(topo_dict, infer_workstation=_allow_ws)
            )
            diff_summary = str(data.get("diff_summary") or "").strip()
            used_llm = True
        except (LLMError, ValueError, yaml.YAMLError) as exc:
            if req.strict_llm:
                raise HTTPException(status_code=502, detail=f"LLM topology refine failed: {exc}") from exc
            llm_warnings.append(f"LLM refine fell back to deterministic rules: {exc}")

    if refined_spec is None:
        refined_spec, diff_summary = _refine_topology_rules(base_spec, req.instruction, req.lang)
    else:
        pre_report = verify_topology(refined_spec, user_prompt=req.instruction)
        if not pre_report.passed and cfg is not None:
            try:
                err_lines = "; ".join(f"[{e.code}] {e.target}: {e.message}" for e in pre_report.errors[:6])
                repair_client = OpenAICompatibleLLMClient(cfg)
                rep_data = repair_client.complete_json(
                    "You are a senior security architect fixing invariant violations in a refined topology. "
                    "Return ONLY raw JSON: {\"topology\": {...}, \"diff_summary\": \"...\"}.",
                    f"Instruction: {req.instruction}\nPrevious topology YAML:\n{_serialize_architecture_yaml(refined_spec)}\n"
                    f"Invariant errors: {err_lines}",
                )
                rep_topo = rep_data.get("topology") if isinstance(rep_data, dict) else None
                if isinstance(rep_topo, dict) and rep_topo.get("components"):
                    _allow_ws_r = AssetType.WORKSTATION not in extract_excluded_asset_types(req.instruction)
                    rep_spec = enrich_architecture(
                        parse_topology_dict(rep_topo, infer_workstation=_allow_ws_r)
                    )
                    if verify_topology(rep_spec, user_prompt=req.instruction).passed:
                        refined_spec = rep_spec
                        if rep_data.get("diff_summary"):
                            diff_summary = str(rep_data["diff_summary"]).strip()
            except (LLMError, ValueError, yaml.YAMLError):
                pass
        refined_spec, _ = repair_topology_deterministic(refined_spec, user_prompt=req.instruction)

    diff = _compute_topology_diff(base_spec, refined_spec)
    if not diff_summary:
        diff_summary = _format_diff_summary(diff, req.lang)
    topo_report = verify_topology(refined_spec, user_prompt=req.instruction)
    path_info = _summarize_paths_and_chokes(refined_spec)
    return {
        "yaml": _serialize_architecture_yaml(refined_spec),
        "architecture": refined_spec.model_dump(mode="json"),
        "diff": diff,
        "diff_summary": diff_summary,
        "used_llm": used_llm,
        "llm_warnings": llm_warnings,
        "component_count": len(refined_spec.components),
        "edge_count": len(refined_spec.edges),
        "verification": topo_report.model_dump(mode="json"),
        "threat_model": analyze_topology_threat_model(refined_spec),
        **path_info,
    }


def _resolve_target_spec(
    architecture: ArchitectureSpec | None,
    content: str | None,
    fmt: InputFormat,
    require_explicit: bool = False,
) -> ArchitectureSpec:
    if architecture is not None:
        return enrich_architecture(architecture.model_copy(deep=True))
    if content and content.strip():
        try:
            return enrich_architecture(parse_architecture_text(content, fmt=fmt, use_llm=False))
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    if require_explicit:
        raise HTTPException(status_code=400, detail="Provide either 'content' or 'architecture'.")
    return enrich_architecture(parse_architecture_text(_FALLBACK_TOPOLOGY_YAML, fmt="topology", use_llm=False))


def _pick_component_for_types(
    spec: ArchitectureSpec,
    preferred_types: list[AssetType],
    preferred_source: LogSourceType | None = None,
) -> InfraComponent | None:
    if preferred_source is not None:
        for c in spec.components:
            if c.type in preferred_types and preferred_source in c.log_sources:
                return c
        for c in spec.components:
            if preferred_source in c.log_sources:
                return c
    for c in spec.components:
        if c.type in preferred_types:
            return c
    return spec.components[0] if spec.components else None


_TERMINAL_TACTICS = frozenset({"Exfiltration", "Impact"})

_DATA_TIER_TYPES = frozenset(
    {
        AssetType.OBJECT_STORAGE,
        AssetType.DATABASE,
        AssetType.DATA_WAREHOUSE,
        AssetType.SECRETS_MANAGER,
        AssetType.CACHE,
    }
)

_LOG_SOURCE_FALLBACKS: dict[LogSourceType, tuple[LogSourceType, ...]] = {
    LogSourceType.WAF: (LogSourceType.WAF, LogSourceType.HTTP_ACCESS, LogSourceType.FIREWALL),
    LogSourceType.HTTP_ACCESS: (LogSourceType.HTTP_ACCESS, LogSourceType.WAF, LogSourceType.FIREWALL),
    LogSourceType.STORAGE_ACCESS: (
        LogSourceType.STORAGE_ACCESS,
        LogSourceType.DB_AUDIT,
        LogSourceType.CLOUD_AUDIT,
        LogSourceType.HTTP_ACCESS,
    ),
    LogSourceType.DB_AUDIT: (
        LogSourceType.DB_AUDIT,
        LogSourceType.STORAGE_ACCESS,
        LogSourceType.CLOUD_AUDIT,
        LogSourceType.HTTP_ACCESS,
    ),
    LogSourceType.EDR_PROCESS: (
        LogSourceType.EDR_PROCESS,
        LogSourceType.EDR_FILE,
        LogSourceType.K8S_AUDIT,
        LogSourceType.SSH_AUTH,
        LogSourceType.HTTP_ACCESS,
    ),
    LogSourceType.EDR_FILE: (
        LogSourceType.EDR_FILE,
        LogSourceType.EDR_PROCESS,
        LogSourceType.K8S_AUDIT,
        LogSourceType.SSH_AUTH,
        LogSourceType.HTTP_ACCESS,
    ),
    LogSourceType.EDR_NETWORK: (
        LogSourceType.EDR_NETWORK,
        LogSourceType.EDR_PROCESS,
        LogSourceType.FIREWALL,
        LogSourceType.HTTP_ACCESS,
    ),
    LogSourceType.EDR_DNS: (
        LogSourceType.EDR_DNS,
        LogSourceType.DNS_QUERY,
        LogSourceType.FIREWALL,
        LogSourceType.HTTP_ACCESS,
    ),
    LogSourceType.IDP_AUTH: (LogSourceType.IDP_AUTH, LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT, LogSourceType.SSH_AUTH),
    LogSourceType.IAM_AUDIT: (LogSourceType.IAM_AUDIT, LogSourceType.IDP_AUTH, LogSourceType.CLOUD_AUDIT, LogSourceType.SSH_AUTH),
    LogSourceType.K8S_AUDIT: (LogSourceType.K8S_AUDIT, LogSourceType.CLOUD_AUDIT, LogSourceType.HTTP_ACCESS),
}


def _is_public_comp(comp: InfraComponent) -> bool:
    return comp.exposure == "public" or comp.zone == NetworkZone.DMZ


def _bfs_reachable_ids(spec: ArchitectureSpec, seeds: set[str]) -> set[str]:
    if not seeds:
        return set()
    adj: dict[str, set[str]] = {}
    for e in spec.edges:
        adj.setdefault(e.source, set()).add(e.target)
        adj.setdefault(e.target, set()).add(e.source)
    visited = set(seeds)
    q = deque(seeds)
    while q:
        cur = q.popleft()
        for nxt in adj.get(cur, ()):
            if nxt not in visited:
                visited.add(nxt)
                q.append(nxt)
    return visited


def _source_candidates_for(src: LogSourceType) -> tuple[LogSourceType, ...]:
    return _LOG_SOURCE_FALLBACKS.get(src, (src, LogSourceType.HTTP_ACCESS, LogSourceType.CLOUD_AUDIT))


def _pick_compatible_component(
    spec: ArchitectureSpec,
    step: CustomScenarioStep,
    *,
    is_external_entry: bool = False,
    reachable_ids: set[str] | None = None,
    preferred_source: LogSourceType | None = None,
) -> InfraComponent | None:
    if not spec.components:
        return None
    src_chain = _source_candidates_for(preferred_source or step.log_source)
    pref_types = list(step.preferred_asset_types)
    expand_data = any(t in _DATA_TIER_TYPES for t in pref_types)

    def _select_from(pool: list[InfraComponent]) -> InfraComponent | None:
        if not pool:
            return None
        for s in src_chain:
            for c in pool:
                if c.type in pref_types and s in c.log_sources:
                    return c
        if expand_data:
            for s in src_chain:
                for c in pool:
                    if c.type in _DATA_TIER_TYPES and s in c.log_sources:
                        return c
        for s in src_chain:
            for c in pool:
                if s in c.log_sources:
                    return c
        for c in pool:
            if c.type in pref_types:
                return c
        return pool[0]

    if is_external_entry:
        public_pool = [c for c in spec.components if c.exposure == "public"]
        if not public_pool:
            public_pool = [c for c in spec.components if c.zone == NetworkZone.DMZ]
        if public_pool:
            picked = _select_from(public_pool)
            if picked is not None:
                return picked

    if reachable_ids:
        reach_pool = [c for c in spec.components if c.id in reachable_ids]
        picked = _select_from(reach_pool)
        if picked is not None:
            return picked

    return _select_from(list(spec.components))


def _pick_log_source(spec: ArchitectureSpec, candidates: tuple[LogSourceType, ...], comp: InfraComponent | None) -> LogSourceType:
    if comp is not None:
        for s in candidates:
            if s in comp.log_sources:
                return s
    detected = set(spec.detected_log_sources)
    for s in candidates:
        if s in detected:
            return s
    if comp is not None and comp.log_sources:
        return comp.log_sources[0]
    if spec.detected_log_sources:
        return spec.detected_log_sources[0]
    return candidates[0]


def _refine_scenarios_rules(
    scenarios: list[CustomAttackScenario],
    spec: ArchitectureSpec,
    instruction: str,
    lang: str,
) -> tuple[list[CustomAttackScenario], str]:
    low = instruction.lower()
    is_ko = lang == "ko"
    updated = [sc.model_copy(deep=True) for sc in scenarios]
    primary = updated[0]
    changes: list[str] = []

    has_remove = any(v in low for v in _REMOVE_VERBS)
    step_matches = [int(m.group(1) or m.group(2)) for m in _STEP_NUM_RE.finditer(instruction)]
    if has_remove and step_matches and len(primary.steps) > 1:
        idx = step_matches[0] - 1
        if 0 <= idx < len(primary.steps):
            removed_ev = primary.steps.pop(idx)
            changes.append(f"단계 #{idx + 1}({removed_ev.event_type}) 제거" if is_ko else f"Removed step #{idx + 1} ({removed_ev.event_type})")

    orig_last_idx = len(primary.steps) - 1 if primary.steps else None
    pending_terminal: list[tuple[CustomScenarioStep, bool]] = []

    def _insert_step(step: CustomScenarioStep, replace_last: bool = False) -> None:
        if step.mitre_tactic in _TERMINAL_TACTICS:
            pending_terminal.append((step, replace_last))
            return
        if step_matches and not has_remove:
            pos = max(0, min(len(primary.steps), step_matches[0] - 1))
            primary.steps.insert(pos, step)
            return
        first_term = next(
            (i for i, st in enumerate(primary.steps) if st.mitre_tactic in _TERMINAL_TACTICS),
            None,
        )
        if first_term is not None:
            primary.steps.insert(first_term, step)
        else:
            primary.steps.append(step)

    if any(k in low for k in ("edr", "evasion", "탐지 회피", "회피", "impair")):
        ev_sources: tuple[LogSourceType, ...]
        if primary.actor_category == ActorCategory.EXTERNAL_ATTACKER:
            ev_types = [AssetType.KUBERNETES, AssetType.VM_SERVER, AssetType.WEB_APP, AssetType.API_GATEWAY, AssetType.WORKSTATION, AssetType.EDR]
            ev_sources = (LogSourceType.EDR_PROCESS, LogSourceType.K8S_AUDIT, LogSourceType.SSH_AUTH, LogSourceType.HTTP_ACCESS)
        else:
            ev_types = [AssetType.WORKSTATION, AssetType.EDR, AssetType.VM_SERVER, AssetType.KUBERNETES]
            ev_sources = (LogSourceType.EDR_PROCESS, LogSourceType.SSH_AUTH, LogSourceType.K8S_AUDIT)
        comp = _pick_component_for_types(spec, ev_types, LogSourceType.EDR_PROCESS)
        if primary.actor_category == ActorCategory.EXTERNAL_ATTACKER and comp and comp.zone == NetworkZone.CORPORATE:
            alt = _pick_component_for_types(
                spec,
                [AssetType.KUBERNETES, AssetType.VM_SERVER, AssetType.WEB_APP, AssetType.API_GATEWAY],
                None,
            )
            if alt and alt.zone != NetworkZone.CORPORATE:
                comp = alt
        src = _pick_log_source(spec, ev_sources, comp)
        step = CustomScenarioStep(
            log_source=src,
            mitre_tactic="Defense Evasion",
            mitre_technique="T1562.001",
            event_type="edr_tamper_evasion",
            action="impair_defenses",
            outcome="alert",
            severity=Severity.HIGH,
            delay_seconds=45,
            target_component=comp.id if comp else None,
            preferred_asset_types=ev_types[:4],
            os_filter="linux" if src.value.startswith("edr_") else "any",
            details={"technique_note": "agent_telemetry_suppression", "command_line": "systemctl stop falcon-sensor"}
            if src.value.startswith("edr_")
            else {"technique_note": "agent_telemetry_suppression"},
        )
        _insert_step(step, replace_last=False)
        changes.append("EDR 탐지 회피(T1562.001) 단계 추가" if is_ko else "Added Defense Evasion (T1562.001)")

    if any(k in low for k in ("s3", "bucket", "storage", "버킷", "유출", "exfil")):
        comp = _pick_component_for_types(
            spec,
            [AssetType.OBJECT_STORAGE, AssetType.DATA_WAREHOUSE, AssetType.DATABASE],
            LogSourceType.STORAGE_ACCESS,
        )
        src = _pick_log_source(spec, (LogSourceType.STORAGE_ACCESS, LogSourceType.CLOUD_AUDIT, LogSourceType.DB_AUDIT), comp)
        replace_tail = any(k in low for k in ("마지막", "final", "last", "바꿔", "change", "replace"))
        step = CustomScenarioStep(
            log_source=src,
            mitre_tactic="Exfiltration",
            mitre_technique="T1537",
            event_type="bulk_object_exfil",
            action="copy_object_external",
            outcome="alert",
            severity=Severity.CRITICAL,
            delay_seconds=90,
            target_component=comp.id if comp else None,
            preferred_asset_types=[AssetType.OBJECT_STORAGE, AssetType.DATA_WAREHOUSE],
            os_filter="any",
            details={"bytes_out": 524288000, "destination": "external-staging-bucket"},
        )
        _insert_step(step, replace_last=replace_tail)
        changes.append("S3/스토리지 유출(T1537) 단계 반영" if is_ko else "Updated Exfiltration step (T1537)")

    if any(k in low for k in ("dns", "tunnel", "터널")):
        comp = _pick_component_for_types(spec, [AssetType.DNS, AssetType.WORKSTATION, AssetType.VM_SERVER], LogSourceType.DNS_QUERY)
        src = _pick_log_source(spec, (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS, LogSourceType.FIREWALL), comp)
        step = CustomScenarioStep(
            log_source=src,
            mitre_tactic="Exfiltration",
            mitre_technique="T1048.003",
            event_type="dns_tunnel_exfil",
            action="dns_txt_query",
            outcome="alert",
            severity=Severity.HIGH,
            delay_seconds=60,
            target_component=comp.id if comp else None,
            preferred_asset_types=[AssetType.DNS, AssetType.WORKSTATION],
            os_filter="any",
            details={"query_name": "cdn-sync.telemetry-edge.example", "record_type": "TXT"},
        )
        _insert_step(step, replace_last=False)
        changes.append("DNS 터널링(T1048.003) 단계 추가" if is_ko else "Added DNS Tunneling (T1048.003)")

    if any(k in low for k in ("ransomware", "랜섬웨어", "암호화", "encrypt")):
        comp = _pick_component_for_types(spec, [AssetType.VM_SERVER, AssetType.DATABASE, AssetType.WORKSTATION], LogSourceType.EDR_FILE)
        src = _pick_log_source(spec, (LogSourceType.EDR_FILE, LogSourceType.EDR_PROCESS, LogSourceType.DB_AUDIT), comp)
        step = CustomScenarioStep(
            log_source=src,
            mitre_tactic="Impact",
            mitre_technique="T1486",
            event_type="mass_file_encrypt",
            action="encrypt_data",
            outcome="alert",
            severity=Severity.CRITICAL,
            delay_seconds=120,
            target_component=comp.id if comp else None,
            preferred_asset_types=[AssetType.VM_SERVER, AssetType.WORKSTATION],
            os_filter="linux" if src.value.startswith("edr_") else "any",
            details={"files_affected": 4200},
        )
        _insert_step(step, replace_last=False)
        changes.append("랜섬웨어 암호화(T1486) 단계 추가" if is_ko else "Added Ransomware Impact (T1486)")

    if any(k in low for k in ("credential", "자격증명", "계정 탈취", "lateral", "측면 이동")):
        is_lat = any(k in low for k in ("lateral", "측면 이동"))
        comp = _pick_component_for_types(
            spec,
            [AssetType.VM_SERVER, AssetType.BASTION, AssetType.IDP_SSO, AssetType.ACTIVE_DIRECTORY],
            LogSourceType.SSH_AUTH if is_lat else LogSourceType.IDP_AUTH,
        )
        src = _pick_log_source(
            spec,
            (LogSourceType.SSH_AUTH, LogSourceType.EDR_NETWORK) if is_lat else (LogSourceType.IDP_AUTH, LogSourceType.IAM_AUDIT),
            comp,
        )
        step = CustomScenarioStep(
            log_source=src,
            mitre_tactic="Lateral Movement" if is_lat else "Credential Access",
            mitre_technique="T1021" if is_lat else "T1078",
            event_type="lateral_ssh_pivot" if is_lat else "valid_account_abuse",
            action="remote_session" if is_lat else "token_replay",
            outcome="success",
            severity=Severity.HIGH,
            delay_seconds=60,
            target_component=comp.id if comp else None,
            preferred_asset_types=[AssetType.VM_SERVER, AssetType.BASTION] if is_lat else [AssetType.IDP_SSO, AssetType.ACTIVE_DIRECTORY],
            os_filter="any",
            details={},
        )
        _insert_step(step, replace_last=False)
        changes.append(
            ("측면 이동(T1021)" if is_lat else "자격증명 악용(T1078)") + " 단계 추가"
            if is_ko
            else f"Added {'Lateral Movement (T1021)' if is_lat else 'Credential Access (T1078)'}"
        )

    for term_step, replace_last in pending_terminal:
        if replace_last and primary.steps:
            term_idx = next(
                (i for i in range(len(primary.steps) - 1, -1, -1) if primary.steps[i].mitre_tactic in _TERMINAL_TACTICS),
                None,
            )
            if term_idx is not None:
                primary.steps.pop(term_idx)
                primary.steps.append(term_step)
            elif orig_last_idx is not None and orig_last_idx < len(primary.steps):
                primary.steps.pop(orig_last_idx)
                primary.steps.append(term_step)
            else:
                primary.steps.append(term_step)
        else:
            primary.steps.append(term_step)

    if any(k in low for k in ("stealth", "은밀", "느리게", "slow")):
        for sc in updated:
            for st in sc.steps:
                st.delay_seconds = min(1800, max(10, st.delay_seconds * 2))
        changes.append("단계 간 지연 2배(은밀화)" if is_ko else "Doubled step delays (stealth pacing)")
    elif any(k in low for k in ("fast", "noisy", "빠르게", "공격적")):
        for sc in updated:
            for st in sc.steps:
                st.delay_seconds = max(5, st.delay_seconds // 2)
        changes.append("단계 간 지연 단축(고속화)" if is_ko else "Halved step delays (fast pacing)")

    validated = [CustomAttackScenario.model_validate(sc.model_dump(mode="json")) for sc in updated]
    if not changes:
        summary = "일치하는 규칙 패치가 없어 기존 시나리오를 유지했습니다." if is_ko else "No rule patch matched; scenario unchanged."
    else:
        summary = " · ".join(changes)
    return validated, summary


@router.post("/scenarios/refine")
def api_refine_scenarios(req: ScenarioRefineRequest) -> dict[str, Any]:
    """Surgically refine custom attack scenario YAML via LLM or deterministic rule patching."""
    try:
        loaded = load_custom_scenarios_yaml(req.yaml_content)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scenarios = list(loaded.values())
    step_count_before = sum(len(sc.steps) for sc in scenarios)
    spec = _resolve_target_spec(req.architecture, req.content, req.format, require_explicit=False)

    cfg: LLMConfig | None = None
    if req.use_llm:
        try:
            cfg = LLMConfig.from_env()
        except (LLMError, ValueError, TypeError) as exc:
            if req.strict_llm:
                raise HTTPException(status_code=502, detail=f"LLM configuration invalid: {exc}") from exc
            cfg = None
        if cfg is None and req.strict_llm:
            raise HTTPException(status_code=502, detail="LLM scenario refine requested in strict mode, but no LLM is configured.")

    refined: list[CustomAttackScenario] | None = None
    diff_summary = ""
    used_llm = False
    llm_warnings: list[str] = []

    if cfg is not None:
        lang_name = "Korean" if req.lang == "ko" else "English"
        topo_brief = {
            "components": [
                {
                    "id": c.id,
                    "type": c.type.value,
                    "zone": c.zone.value,
                    "exposure": c.exposure,
                    "vulnerabilities": list(c.vulnerabilities),
                    "log_sources": [s.value for s in c.log_sources],
                }
                for c in spec.components
            ],
            "edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "protocol": e.protocol,
                    "edge_type": e.edge_type,
                    "allowed_ports": list(e.allowed_ports),
                }
                for e in spec.edges
            ],
            "detected_log_sources": [s.value for s in spec.detected_log_sources],
        }
        sys_prompt = (
            "You are a purple-team attack scenario engineer performing a surgical edit on ArchSim custom scenario YAML. "
            "Keep valid MITRE technique IDs (Txxxx or Txxxx.xxx), use only log_sources/component IDs present in the topology, "
            "preserve untouched steps, and keep/populate source_component, movement_type, movement_vector, burst_count, "
            "requires_facts, and produces_facts on every step. "
            f"Respond ONLY with raw JSON (write 'diff_summary' in {lang_name}): "
            '{"scenarios": [...], "diff_summary": "concise change summary"}.'
        )
        try:
            client = OpenAICompatibleLLMClient(cfg)
            data = client.complete_json(
                sys_prompt,
                f"Topology:\n{json.dumps(topo_brief, ensure_ascii=False)}\n\n"
                f"Current scenarios:\n{json.dumps([s.model_dump(mode='json') for s in scenarios], ensure_ascii=False)}\n\n"
                f"Instruction:\n{req.instruction}",
            )
            raw_list = data.get("scenarios") if isinstance(data, dict) else None
            if not isinstance(raw_list, list) or not raw_list:
                raise LLMError("LLM scenario refine returned empty 'scenarios'.")
            cand_refined = [CustomAttackScenario.model_validate(item) for item in raw_list]
            cand_norm = [
                sc.model_copy(update={"steps": _infer_missing_movement_fields(sc.steps, spec, actor_category=sc.actor_category)})
                for sc in cand_refined
            ]
            base_err_keys = (
                {(e.code, e.target) for e in verify_custom_scenario(scenarios[0], spec).errors}
                if scenarios
                else set()
            )
            rep_check = verify_custom_scenario(cand_norm[0], spec)
            new_errs = [e for e in rep_check.errors if (e.code, e.target) not in base_err_keys]
            if new_errs:
                err_txt = "; ".join(f"[{e.code}] {e.target}: {e.message}" for e in new_errs[:6])
                rep_data = client.complete_json(
                    sys_prompt,
                    f"Topology:\n{json.dumps(topo_brief, ensure_ascii=False)}\n\n"
                    f"Previous invalid refined scenario:\n{json.dumps([s.model_dump(mode='json') for s in cand_norm], ensure_ascii=False)}\n\n"
                    f"Verification errors to fix: {err_txt}\nInstruction:\n{req.instruction}",
                )
                rep_list = rep_data.get("scenarios") if isinstance(rep_data, dict) else None
                if isinstance(rep_list, list) and rep_list:
                    repaired_sc = [CustomAttackScenario.model_validate(item) for item in rep_list]
                    repaired_norm = [
                        sc.model_copy(update={"steps": _infer_missing_movement_fields(sc.steps, spec, actor_category=sc.actor_category)})
                        for sc in repaired_sc
                    ]
                    rep_new_errs = [
                        e
                        for e in verify_custom_scenario(repaired_norm[0], spec).errors
                        if (e.code, e.target) not in base_err_keys
                    ]
                    if not rep_new_errs:
                        cand_norm = repaired_norm
                        if rep_data.get("diff_summary"):
                            data = rep_data
                    else:
                        raise LLMError(f"Refined scenario still introduced verification errors after 1-shot repair: {err_txt}")
                else:
                    raise LLMError(f"Refined scenario failed verification: {err_txt}")
            refined = cand_norm
            diff_summary = str(data.get("diff_summary") or "").strip()
            used_llm = True
        except (LLMError, ValueError) as exc:
            if req.strict_llm:
                raise HTTPException(status_code=502, detail=f"LLM scenario refine failed: {exc}") from exc
            llm_warnings.append(f"LLM scenario refine fell back to deterministic rules: {exc}")

    if refined is None:
        refined, diff_summary = _refine_scenarios_rules(scenarios, spec, req.instruction, req.lang)

    normalized: list[CustomAttackScenario] = []
    for sc in refined:
        fixed_steps = _infer_missing_movement_fields(sc.steps, spec, actor_category=sc.actor_category)
        normalized.append(sc.model_copy(update={"steps": fixed_steps}))
    refined = normalized

    dumped = [sc.model_dump(mode="json") for sc in refined]
    yaml_text = yaml.safe_dump({"scenarios": dumped}, sort_keys=False, allow_unicode=True)
    out: dict[str, Any] = {
        "count": len(dumped),
        "scenarios": dumped,
        "yaml": yaml_text,
        "diff_summary": diff_summary,
        "step_count_before": step_count_before,
        "step_count_after": sum(len(sc.steps) for sc in refined),
        "used_llm": used_llm,
        "llm_warnings": llm_warnings,
    }
    if refined:
        primary_rep = verify_custom_scenario(refined[0], spec)
        out["verification"] = primary_rep.model_dump(mode="json")
        out["score"] = score_scenario_candidate(refined[0], spec, primary_rep, prompt=req.instruction).model_dump(mode="json")
        out["detection_coverage"] = evaluate_scenario_detection_coverage(refined[0], spec)
        out["threat_frameworks"] = analyze_scenario_threat_frameworks(refined[0], spec)
    return out


def _strip_incompatible_os_details(details: dict[str, Any], new_source: LogSourceType, os_filter: str) -> dict[str, Any]:
    if new_source.value.startswith("edr_") and os_filter != "any":
        return dict(details)
    os_fields = ("command_line", "file_path", "process_name", "parent_process")
    all_markers = WIN_ONLY_MARKERS + UNIX_ONLY_MARKERS + MACOS_ONLY_MARKERS + LINUX_ONLY_MARKERS
    cleaned = dict(details)
    for k in os_fields:
        if k in cleaned and any(m in str(cleaned[k]).lower() for m in all_markers):
            cleaned.pop(k, None)
    return cleaned


@router.post("/scenarios/compatibility")
def api_scenario_compatibility(req: ScenarioCompatibilityRequest) -> dict[str, Any]:
    """Check custom scenario compatibility against the active topology and synthesize an auto-remapped YAML."""
    spec = _resolve_target_spec(req.architecture, req.content, req.format, require_explicit=True)
    try:
        loaded = load_custom_scenarios_yaml(req.yaml_content)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    is_ko = req.lang == "ko"
    comp_by_id = {c.id: c for c in spec.components}
    detected_sources = set(spec.detected_log_sources)

    missing_components: list[str] = []
    missing_log_sources: list[str] = []
    issues: list[dict[str, Any]] = []
    suggestions: list[str] = []
    remapped_scenarios: list[CustomAttackScenario] = []
    total_steps = 0
    compatible_steps = 0
    any_remapped = False

    for sc in loaded.values():
        new_steps: list[CustomScenarioStep] = []
        foothold_ids: set[str] = set()
        for idx, st in enumerate(sc.steps, start=1):
            total_steps += 1
            step_ok = True
            new_target = st.target_component
            new_source = st.log_source
            new_os = st.os_filter
            new_details = dict(st.details)
            new_pref_types = list(st.preferred_asset_types)

            is_ext = sc.actor_category == ActorCategory.EXTERNAL_ATTACKER
            is_ext_entry = is_ext and idx == 1
            reachable_ids = _bfs_reachable_ids(spec, foothold_ids) if foothold_ids else set()

            cur_comp = comp_by_id.get(new_target) if new_target else None
            target_missing = bool(st.target_component and cur_comp is None)
            entry_not_public = bool(is_ext_entry and cur_comp is not None and not _is_public_comp(cur_comp))
            hop_unreachable = bool(
                is_ext
                and not is_ext_entry
                and cur_comp is not None
                and not _is_public_comp(cur_comp)
                and reachable_ids
                and cur_comp.id not in reachable_ids
            )
            source_missing = st.log_source not in detected_sources

            if target_missing or entry_not_public or hop_unreachable:
                step_ok = False
                any_remapped = True
                old_target_val = st.target_component or "(unset)"
                if target_missing and st.target_component and st.target_component not in missing_components:
                    missing_components.append(st.target_component)
                repl = _pick_compatible_component(
                    spec,
                    st,
                    is_external_entry=is_ext_entry,
                    reachable_ids=None if is_ext_entry else reachable_ids,
                    preferred_source=st.log_source,
                )
                new_target = repl.id if repl else None
                cur_comp = repl
                if repl and repl.type not in new_pref_types:
                    new_pref_types = [repl.type]
                kind = "missing_component" if target_missing else ("non_public_entry" if entry_not_public else "unreachable_target")
                if target_missing:
                    msg = (
                        f"단계 #{idx} 대상 컴포넌트 '{old_target_val}'가 현재 토폴로지에 없습니다."
                        if is_ko
                        else f"Step #{idx} target component '{old_target_val}' is missing from the active topology."
                    )
                elif entry_not_public:
                    msg = (
                        f"단계 #{idx} 외부 공격 진입점 '{old_target_val}'이 공개 자산이 아닙니다."
                        if is_ko
                        else f"Step #{idx} external attacker entry '{old_target_val}' is not public-facing."
                    )
                else:
                    msg = (
                        f"단계 #{idx} 대상 '{old_target_val}'이 진입점에서 도달할 수 없습니다."
                        if is_ko
                        else f"Step #{idx} target '{old_target_val}' is unreachable from prior foothold."
                    )
                issues.append(
                    {
                        "scenario_id": sc.id,
                        "step_index": idx,
                        "kind": kind,
                        "value": old_target_val,
                        "replacement": new_target,
                        "message": msg,
                    }
                )
                if repl:
                    suggestions.append(
                        f"'{old_target_val}' → '{repl.id}' ({repl.type.value}) 자동 매핑 가능"
                        if is_ko
                        else f"Remap '{old_target_val}' → '{repl.id}' ({repl.type.value})"
                    )

            if source_missing or (cur_comp is not None and new_source not in cur_comp.log_sources):
                step_ok = False
                any_remapped = True
                if source_missing and st.log_source.value not in missing_log_sources:
                    missing_log_sources.append(st.log_source.value)
                if cur_comp is None:
                    cur_comp = _pick_compatible_component(
                        spec,
                        st,
                        is_external_entry=is_ext_entry,
                        reachable_ids=None if is_ext_entry else reachable_ids,
                        preferred_source=st.log_source,
                    )
                    if cur_comp is not None:
                        new_target = cur_comp.id
                        if cur_comp.type not in new_pref_types:
                            new_pref_types = [cur_comp.type]
                fallback_src = _pick_log_source(spec, _source_candidates_for(st.log_source), cur_comp)
                if fallback_src not in detected_sources and spec.detected_log_sources:
                    fallback_src = spec.detected_log_sources[0]
                new_source = fallback_src
                if not new_source.value.startswith("edr_") and new_os != "any":
                    new_os = "any"
                new_details = _strip_incompatible_os_details(new_details, new_source, new_os)
                msg = (
                    f"단계 #{idx} 로그 소스 '{st.log_source.value}'를 현재 토폴로지가 생성하지 않습니다."
                    if is_ko
                    else f"Step #{idx} log_source '{st.log_source.value}' is not emitted by the active topology."
                )
                issues.append(
                    {
                        "scenario_id": sc.id,
                        "step_index": idx,
                        "kind": "missing_log_source",
                        "value": st.log_source.value,
                        "replacement": new_source.value,
                        "message": msg,
                    }
                )
                suggestions.append(
                    f"'{st.log_source.value}' → '{new_source.value}' 대체 가능"
                    if is_ko
                    else f"Switch '{st.log_source.value}' → '{new_source.value}'"
                )

            if step_ok:
                compatible_steps += 1
            if new_target:
                foothold_ids.add(new_target)

            step_data = st.model_dump(mode="json")
            step_data["target_component"] = new_target
            src_c = step_data.get("source_component")
            if src_c and src_c not in ("external", "endpoint") and src_c not in comp_by_id:
                step_data["source_component"] = None
            step_data["log_source"] = new_source.value
            step_data["os_filter"] = new_os
            step_data["details"] = new_details
            step_data["preferred_asset_types"] = [t.value if hasattr(t, "value") else str(t) for t in new_pref_types]
            new_steps.append(CustomScenarioStep.model_validate(step_data))

        repaired_steps = _infer_missing_movement_fields(new_steps, spec, actor_category=sc.actor_category)
        sc_data = sc.model_dump(mode="json")
        sc_data["steps"] = [s.model_dump(mode="json") for s in repaired_steps]
        remapped_scenarios.append(CustomAttackScenario.model_validate(sc_data))

    score = round(100 * compatible_steps / max(1, total_steps))
    compatible = len(issues) == 0
    auto_remapped_yaml: str | None = None
    if any_remapped and remapped_scenarios:
        cand_yaml = yaml.safe_dump(
            {"scenarios": [s.model_dump(mode="json") for s in remapped_scenarios]},
            sort_keys=False,
            allow_unicode=True,
        )
        load_custom_scenarios_yaml(cand_yaml)
        auto_remapped_yaml = cand_yaml

    return {
        "compatible": compatible,
        "score": score,
        "total_steps": total_steps,
        "compatible_steps": compatible_steps,
        "missing_components": missing_components,
        "missing_log_sources": missing_log_sources,
        "issues": issues,
        "suggestions": list(dict.fromkeys(suggestions)),
        "auto_remapped_yaml": auto_remapped_yaml,
    }


def _select_diverse_samples(events: list[SecurityEvent], count: int) -> list[SecurityEvent]:
    if len(events) <= count:
        return events
    chosen: list[SecurityEvent] = []
    used_idx: set[int] = set()
    used_sources: set[str] = set()

    for i, ev in enumerate(events):
        if ev.labels.get("is_malicious") or ev.outcome in ("alert", "blocked"):
            chosen.append(ev)
            used_idx.add(i)
            used_sources.add(ev.log_source.value)
            break

    for i, ev in enumerate(events):
        if len(chosen) >= count:
            break
        if i in used_idx or ev.log_source.value in used_sources:
            continue
        chosen.append(ev)
        used_idx.add(i)
        used_sources.add(ev.log_source.value)

    for i, ev in enumerate(events):
        if len(chosen) >= count:
            break
        if i in used_idx:
            continue
        chosen.append(ev)
        used_idx.add(i)

    return chosen


class AuditRequest(BaseModel):
    content: str | None = None
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    fail_on: FailOnLevel = "high"
    output_format: Literal["json", "markdown", "sarif"] = "json"
    include_markdown: bool = False
    include_sarif: bool = False
    use_llm: bool = False
    artifact_uri: str = "architecture"


@router.post("/audit")
def api_audit(req: AuditRequest) -> dict[str, Any]:
    """Run Shift-Left architecture security audit and return JSON, Markdown, or SARIF v2.1.0."""
    if req.architecture is None and not (req.content and req.content.strip()):
        raise HTTPException(status_code=422, detail="Provide either 'content' or 'architecture'.")
    spec = _resolve_target_spec(req.architecture, req.content, req.format, require_explicit=True)
    report = run_architecture_audit(
        spec,
        fail_on=req.fail_on,
        use_llm=req.use_llm,
        source_file=req.artifact_uri,
    )
    payload: dict[str, Any] = {
        "architecture_name": report.architecture_name,
        "source_format": report.source_format,
        "component_count": report.component_count,
        "edge_count": report.edge_count,
        "risk_score": report.risk_score,
        "fail_on": report.fail_on,
        "passed": report.passed,
        "summary": report.summary,
        "findings": [f.model_dump() for f in report.findings],
        "attack_paths": [p.model_dump() for p in report.attack_paths],
        "llm_review": report.llm_review,
    }
    if req.output_format == "markdown" or req.include_markdown:
        payload["markdown"] = format_audit_markdown(report)
    if req.output_format == "sarif" or req.include_sarif:
        payload["sarif"] = format_audit_sarif(report, artifact_uri=req.artifact_uri)
    return payload


class RulesGenerateRequest(BaseModel):
    content: str | None = None
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    scenario_ids: list[str] = Field(default_factory=list)
    custom_scenarios_yaml: str | None = None
    custom_scenarios_yaml_list: list[str] = Field(default_factory=list)
    rule_format: RuleFormat = "both"
    base_rule_id: int = Field(default=100600, ge=100000, le=120000)
    parent_rule_id: int | None = Field(default=None, ge=100000, le=120000)


@router.post("/rules/generate")
def api_rules_generate(req: RulesGenerateRequest) -> dict[str, Any]:
    """Generate topology- & scenario-tailored Wazuh Custom Rules XML and Sigma YAML."""
    if req.architecture is None and not (req.content and req.content.strip()):
        raise HTTPException(status_code=422, detail="Provide either 'content' or 'architecture'.")
    spec = _resolve_target_spec(req.architecture, req.content, req.format, require_explicit=True)
    custom_map: dict[str, CustomAttackScenario] = {}
    yaml_sources = [y for y in (req.custom_scenarios_yaml, *req.custom_scenarios_yaml_list) if y and y.strip()]
    for ytext in yaml_sources:
        try:
            custom_map.update(load_custom_scenarios_yaml(ytext))
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    res = generate_detection_rules(
        spec,
        scenario_ids=req.scenario_ids or None,
        custom_scenarios=custom_map or None,
        base_rule_id=req.base_rule_id,
        parent_rule_id=req.parent_rule_id,
    )
    payload: dict[str, Any] = {
        "architecture_name": res.architecture_name,
        "rule_count": res.rule_count,
        "scenarios_covered": res.scenarios_covered,
        "base_rule_id": res.base_rule_id,
        "rules": [r.model_dump() for r in res.rules],
    }
    if req.rule_format in ("wazuh", "both"):
        payload["wazuh_xml"] = res.wazuh_xml
    if req.rule_format in ("sigma", "both"):
        payload["sigma_yaml"] = res.sigma_yaml
    return payload


@router.post("/export/preview")
def api_export_preview(req: ExportPreviewRequest) -> dict[str, Any]:
    """Generate 1-5 real formatted telemetry sample records for pre-export/replay inspection."""
    spec = _resolve_target_spec(req.architecture, req.content, req.format, require_explicit=False)
    custom_map: dict[str, CustomAttackScenario] = {}
    yaml_sources = [y for y in (req.custom_scenarios_yaml, *req.custom_scenarios_yaml_list) if y and y.strip()]
    for ytext in yaml_sources:
        try:
            custom_map.update(load_custom_scenarios_yaml(ytext))
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    preview_scale = req.scale.model_copy(
        update={
            "total_actors": min(req.scale.total_actors or 12, 12),
            "events_per_actor": min(req.scale.events_per_actor, 2.0),
            "volume_profile": VolumeProfile.COMPACT,
        }
    )
    pool_limit = max(24, req.sample_count * 8)
    collected: list[SecurityEvent] = []
    stream = stream_telemetry(
        spec,
        preview_scale,
        use_llm=False,
        custom_scenarios=custom_map or None,
        sort_events=False,
    )
    try:
        for ev in stream:
            collected.append(ev)
            if len(collected) >= pool_limit:
                break
    finally:
        stream.close()

    picked = _select_diverse_samples(collected, req.sample_count)
    samples: list[str] = []
    if req.export_format == "wazuh_raw":
        ext = ".log"
        for ev in picked:
            samples.append(to_wazuh_syslog_line(ev, strip_labels=req.strip_labels))
    elif req.export_format == "json":
        ext = export_extension("json")
        for ev in picked:
            samples.append(
                json.dumps(event_to_record(ev, fmt="json", strip_labels=req.strip_labels), indent=2, ensure_ascii=False)
            )
    else:
        ext = export_extension(req.export_format)
        for ev in picked:
            samples.append(export_events([ev], fmt=req.export_format, strip_labels=req.strip_labels))

    return {
        "format": req.export_format,
        "extension": ext,
        "strip_labels": req.strip_labels,
        "sample_count": len(samples),
        "samples": samples,
        "preview_text": "\n".join(samples),
    }


class RulesCompatBenchmarkRequest(BaseModel):
    content: str | None = None
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    scale_preset: ScalePreset = ScalePreset.SMALL
    seed: int = 42
    strip_labels: bool = True
    sigma_yaml: str | None = Field(default=None, max_length=512_000)


@router.post("/benchmark/rules-compat")
def api_benchmark_rules_compat(req: RulesCompatBenchmarkRequest) -> dict[str, Any]:
    """Benchmark telemetry against real Sigma YAML rules or 12 emulated external rules."""
    from archsim.security.benchmark import format_benchmark_markdown, run_external_rules_benchmark
    from archsim.security.sigma_eval import load_sigma_rules_from_yaml

    spec = _resolve_target_spec(req.architecture, req.content, req.format, require_explicit=False)
    sigma_rules: list[dict[str, Any]] | None = None
    if req.sigma_yaml and req.sigma_yaml.strip():
        try:
            sigma_rules = load_sigma_rules_from_yaml(req.sigma_yaml)
        except yaml.YAMLError as exc:
            raise HTTPException(status_code=422, detail=f"Invalid Sigma YAML: {exc}") from exc
        if not sigma_rules:
            raise HTTPException(status_code=422, detail="No valid Sigma rules (with 'detection' block) found.")
    report = run_external_rules_benchmark(
        spec,
        seed=req.seed,
        scale_preset=req.scale_preset,
        strip_labels=req.strip_labels,
        sigma_rules=sigma_rules,
    )
    report["markdown"] = format_benchmark_markdown(report)
    return report
