from __future__ import annotations

import uuid
from collections import Counter, deque
from datetime import datetime, timezone
from itertools import combinations
from typing import TYPE_CHECKING, Any

from archsim.models import ArchitectureSpec, AssetType, InfraComponent, InfraEdge, NetworkZone
from archsim.simulator.context import TopologyContext
from archsim.simulator.threats.graph_path import find_attack_paths

if TYPE_CHECKING:
    from archsim.simulator.dsl import CustomAttackScenario

# Formal DFD + NIST SP 800-207 Zero-Trust element classification
DFD_ROLE_BY_ASSET: dict[AssetType, str] = {
    AssetType.WORKSTATION: "external_entity",
    AssetType.EMAIL_GATEWAY: "external_entity",
    AssetType.CDN: "pep",
    AssetType.WAF: "pep",
    AssetType.FIREWALL: "pep",
    AssetType.LOAD_BALANCER: "pep",
    AssetType.API_GATEWAY: "pep",
    AssetType.VPN: "pep",
    AssetType.BASTION: "pep",
    AssetType.DLP: "pep",
    AssetType.EDR: "pep",
    AssetType.IDP_SSO: "pdp",
    AssetType.IAM: "pdp",
    AssetType.ACTIVE_DIRECTORY: "pdp",
    AssetType.SIEM: "pdp",
    AssetType.KUBERNETES: "process",
    AssetType.WEB_APP: "process",
    AssetType.MICROSERVICE: "process",
    AssetType.VM_SERVER: "process",
    AssetType.SERVERLESS: "process",
    AssetType.CICD: "process",
    AssetType.DNS: "process",
    AssetType.DATABASE: "data_store",
    AssetType.DATA_WAREHOUSE: "data_store",
    AssetType.OBJECT_STORAGE: "data_store",
    AssetType.CACHE: "data_store",
    AssetType.SECRETS_MANAGER: "data_store",
    AssetType.GIT_REPO: "data_store",
    AssetType.CONTAINER_REGISTRY: "data_store",
}

# Purdue / Zero-Trust concentric trust levels (L0 untrusted -> L4 crown-jewel/control)
TRUST_LEVEL_BY_ZONE: dict[NetworkZone, int] = {
    NetworkZone.INTERNET: 0,
    NetworkZone.DMZ: 1,
    NetworkZone.CORPORATE: 2,
    NetworkZone.PRIVATE_APP: 3,
    NetworkZone.MANAGEMENT: 4,
    NetworkZone.CLOUD_CONTROL_PLANE: 4,
    NetworkZone.DATA: 4,
}

_STRIDE_LABELS: dict[str, tuple[str, str]] = {
    "S": ("Spoofing", "위장(Spoofing)"),
    "T": ("Tampering", "변조(Tampering)"),
    "R": ("Repudiation", "부인(Repudiation)"),
    "I": ("Information Disclosure", "정보 유출(Info Disclosure)"),
    "D": ("Denial of Service", "서비스 거부(DoS)"),
    "E": ("Elevation of Privilege", "권한 상승(EoP)"),
}

# MITRE ATT&CK -> MITRE D3FEND Countermeasure Mapping (Attack-Defense Trees, Kordy et al.)
_D3FEND_BY_TECH_PREFIX: dict[str, tuple[dict[str, str], ...]] = {
    "T1190": (
        {"id": "D3-ITF", "name": "Inbound Traffic Filtering (WAF / Virtual Patching)"},
        {"id": "D3-SICA", "name": "Software Inventory & Vulnerability Hardening"},
    ),
    "T1566": (
        {"id": "D3-SFA", "name": "Sender Reputation & Attachment Sandboxing"},
        {"id": "D3-HBPI", "name": "Host-Based Process Isolation (EDR)"},
    ),
    "T1078": (
        {"id": "D3-MFA", "name": "Multi-Factor Authentication (FIDO2 / Number Matching)"},
        {"id": "D3-UAB", "name": "User Behavior & Impossible-Travel Analytics"},
    ),
    "T1552": (
        {"id": "D3-CS", "name": "Credential Scrubbing & IMDSv2 Hop-Limit Enforcement"},
        {"id": "D3-LPM", "name": "Least-Privilege IAM / Short-Lived STS Tokens"},
    ),
    "T1609": (
        {"id": "D3-CI", "name": "Container Isolation & PodSecurity Admission"},
        {"id": "D3-NI", "name": "Kubernetes NetworkPolicy Micro-Segmentation"},
    ),
    "T1530": (
        {"id": "D3-DLP", "name": "Cloud Storage Bucket Policy & VPC Endpoint Lock"},
        {"id": "D3-DE", "name": "Data Encryption & KMS Access Guardrails"},
    ),
    "T1005": (
        {"id": "D3-DAC", "name": "Database Access Control & Query Row-Limit Guard"},
        {"id": "D3-DLP", "name": "Sensitive Data Exfiltration Monitoring"},
    ),
    "T1021": (
        {"id": "D3-NI", "name": "Network Segmentation & Allowed-Port Enforcement"},
        {"id": "D3-MAN", "name": "Mutual TLS / Zero-Trust Identity-Aware Proxy"},
    ),
    "T1558": (
        {"id": "D3-KDC", "name": "Kerberos Armoring / gMSA & Tiered AD Admin"},
        {"id": "D3-UAB", "name": "Active Directory Ticket Anomaly Detection"},
    ),
    "T1195": (
        {"id": "D3-SBOM", "name": "Signed Artifact Provenance & CI/CD OIDC Pinning"},
        {"id": "D3-FIM", "name": "Pipeline Branch Protection & Registry Immutability"},
    ),
    "T1059": (
        {"id": "D3-EAL", "name": "Execution Allowlisting & Constrained Language Mode"},
        {"id": "D3-HBPI", "name": "EDR Behavioral Process Termination"},
    ),
    "T1525": (
        {"id": "D3-SBOM", "name": "Cosign Container Image Signature Verification"},
        {"id": "D3-FIM", "name": "Immutable Container Registry Tags"},
    ),
    "T1555": (
        {"id": "D3-LPM", "name": "Vault Dynamic Short-TTL Secrets & Audit Logging"},
        {"id": "D3-MFA", "name": "Step-Up Authentication for Secret Reads"},
    ),
    "T1110": (
        {"id": "D3-AL", "name": "Account Lockout & Rate Limiting"},
        {"id": "D3-MFA", "name": "Phishing-Resistant MFA Enforcement"},
    ),
    "T1486": (
        {"id": "D3-HBPI", "name": "EDR Ransomware Behavioral Kill & Immutable Backups"},
        {"id": "D3-NI", "name": "Lateral SMB/RPC Containment"},
    ),
    "T1027": (
        {"id": "D3-ITF", "name": "WAF Normalization & Deep Payload Inspection"},
    ),
    "T1046": (
        {"id": "D3-NI", "name": "Security Group / NetworkPolicy Egress Deny"},
    ),
    "T1098": (
        {"id": "D3-LPM", "name": "Least-Privilege IAM Policy & Role Review"},
        {"id": "D3-UAB", "name": "Privilege Escalation & Policy Tamper Analytics"},
    ),
    "T1562": (
        {"id": "D3-FIM", "name": "Immutable Audit Logging & Tamper Protection"},
        {"id": "D3-SYSC", "name": "Sensor Health & Telemetry Continuity Monitoring"},
    ),
    "T1610": (
        {"id": "D3-CI", "name": "Admission Controller & Signed Container Deployment"},
        {"id": "D3-SBOM", "name": "Image Integrity Verification"},
    ),
    "T1611": (
        {"id": "D3-CI", "name": "Container Isolation & Seccomp/AppArmor Enforcement"},
        {"id": "D3-PH", "name": "Privilege Dropping & Non-Root PodSecurity Standard"},
    ),
    "T1071": (
        {"id": "D3-NTA", "name": "Network Traffic Analysis & C2 Beaconing Detection"},
        {"id": "D3-OTF", "name": "Outbound Egress Proxy & Domain Allowlisting"},
    ),
    "T1048": (
        {"id": "D3-OTF", "name": "Outbound Traffic Filtering & Protocol Inspection"},
        {"id": "D3-DLP", "name": "Egress Data Loss Prevention Monitoring"},
    ),
    "T1041": (
        {"id": "D3-OTF", "name": "C2 Channel Egress Filtering"},
        {"id": "D3-DLP", "name": "Sensitive Payload Exfiltration Inspection"},
    ),
    "T1567": (
        {"id": "D3-OTF", "name": "Cloud Service Egress Restriction (CASB/Proxy)"},
        {"id": "D3-DLP", "name": "DLP Inspection for External Web Uploads"},
    ),
    "T1003": (
        {"id": "D3-CH", "name": "Credential Hardening (Credential Guard / LSASS PPL)"},
        {"id": "D3-CS", "name": "Credential Scrubbing & Short-Lived Tokens"},
    ),
    "T1490": (
        {"id": "D3-BKP", "name": "Immutable Off-Host Backups & Recovery Verification"},
        {"id": "D3-HBPI", "name": "EDR Tamper & Shadow Copy Deletion Prevention"},
    ),
    "T1485": (
        {"id": "D3-BKP", "name": "Air-Gapped / Object-Lock Immutable Backups"},
        {"id": "D3-DAC", "name": "Destructive API & Delete-Permission Guardrails"},
    ),
    "T1087": (
        {"id": "D3-UAB", "name": "Account Enumeration & LDAP Query Anomaly Detection"},
        {"id": "D3-LPM", "name": "Directory Read-Access Scoped Least Privilege"},
    ),
    "T1526": (
        {"id": "D3-LPM", "name": "Cloud Control-Plane Discovery API Least Privilege"},
        {"id": "D3-UAB", "name": "CloudTrail Recon Burst Analytics"},
    ),
    "T1595": (
        {"id": "D3-ITF", "name": "Edge Rate Limiting & Active Scanner Blocking"},
        {"id": "D3-DECOY", "name": "Network Decoy / Honeypot Reconnaissance Detection"},
    ),
    "T1213": (
        {"id": "D3-DAC", "name": "Repository & Wiki Access Control"},
        {"id": "D3-DLP", "name": "Bulk Data Access & Download Rate Alerts"},
    ),
    "T1648": (
        {"id": "D3-LPM", "name": "Serverless Execution Role Least Privilege"},
        {"id": "D3-CI", "name": "Function Integrity & Invocation Guardrails"},
    ),
}

_MITRE_TACTIC_IDS: dict[str, str] = {
    "Reconnaissance": "TA0043",
    "Resource Development": "TA0042",
    "Initial Access": "TA0001",
    "Execution": "TA0002",
    "Persistence": "TA0003",
    "Privilege Escalation": "TA0004",
    "Defense Evasion": "TA0005",
    "Credential Access": "TA0006",
    "Discovery": "TA0007",
    "Lateral Movement": "TA0008",
    "Collection": "TA0009",
    "Command and Control": "TA0011",
    "Exfiltration": "TA0010",
    "Impact": "TA0040",
}

_CYBER_KILL_CHAIN_STAGES: tuple[tuple[str, str, frozenset[str]], ...] = (
    ("Reconnaissance", "정찰", frozenset({"Reconnaissance", "Discovery"})),
    ("Weaponization", "무기화", frozenset({"Resource Development"})),
    ("Delivery", "전달", frozenset({"Initial Access"})),
    ("Exploitation", "익스플로잇", frozenset({"Execution", "Initial Access"})),
    ("Installation", "설치·지속성", frozenset({"Persistence", "Privilege Escalation", "Defense Evasion"})),
    ("Command & Control", "명령·제어", frozenset({"Command and Control", "Lateral Movement", "Credential Access"})),
    ("Actions on Objectives", "목표 달성", frozenset({"Collection", "Exfiltration", "Impact"})),
)


def map_technique_to_d3fend(mitre_technique: str) -> list[dict[str, str]]:
    """Return MITRE D3FEND countermeasures matching a MITRE ATT&CK technique ID."""
    base = (mitre_technique or "").split(".", 1)[0].strip().upper()
    entries = _D3FEND_BY_TECH_PREFIX.get(base)
    if entries:
        return [dict(item) for item in entries]
    return [{"id": "D3-NI", "name": "Zero-Trust Micro-Segmentation & Telemetry Monitoring"}]


def _compute_blast_radius_and_depth(spec: ArchitectureSpec) -> tuple[list[dict[str, Any]], dict[str, int], list[str]]:
    """Compute per-node Blast Radius and Defense-in-Depth min hops from L0/L1 edge to Crown Jewels."""
    comp_by_id = {c.id: c for c in spec.components}
    adj: dict[str, list[str]] = {}
    for e in spec.edges:
        if e.source in comp_by_id and e.target in comp_by_id:
            adj.setdefault(e.source, []).append(e.target)
            src_c = comp_by_id[e.source]
            dst_c = comp_by_id[e.target]
            if (
                (src_c.type == AssetType.WORKSTATION and dst_c.type == AssetType.EMAIL_GATEWAY)
                or (src_c.type == AssetType.KUBERNETES and dst_c.type == AssetType.CONTAINER_REGISTRY)
                or (src_c.type == AssetType.WORKSTATION and dst_c.type in (AssetType.ACTIVE_DIRECTORY, AssetType.IDP_SSO, AssetType.EDR))
                or (src_c.type == AssetType.CICD and dst_c.type == AssetType.GIT_REPO)
            ):
                adj.setdefault(e.target, []).append(e.source)

    crown_ids = {c.id for c in spec.components if c.criticality == "tier0_crown_jewel"}
    total_non_siem = max(1, sum(1 for c in spec.components if c.type != AssetType.SIEM))

    blast_rows: list[dict[str, Any]] = []
    for c in spec.components:
        if c.type == AssetType.SIEM:
            continue
        visited: set[str] = {c.id}
        q: deque[str] = deque([c.id])
        while q:
            cur = q.popleft()
            for nxt in adj.get(cur, []):
                if nxt not in visited and comp_by_id[nxt].type != AssetType.SIEM:
                    visited.add(nxt)
                    q.append(nxt)
        downstream = visited - {c.id}
        cj_hit = sorted(downstream & crown_ids)
        blast_rows.append(
            {
                "component_id": c.id,
                "type": c.type.value,
                "zone": c.zone.value,
                "reachable_assets": len(downstream),
                "reachable_crown_jewels": cj_hit,
                "crown_jewel_count": len(cj_hit),
                "blast_radius_pct": round(100 * len(downstream) / total_non_siem),
            }
        )
    blast_rows.sort(
        key=lambda r: (r["crown_jewel_count"], r["reachable_assets"], r["component_id"]),
        reverse=True,
    )

    perimeter_starts = [
        c.id
        for c in spec.components
        if TRUST_LEVEL_BY_ZONE.get(c.zone, 2) <= 1 or c.exposure == "public"
    ]
    dist: dict[str, int] = {}
    dq: deque[str] = deque()
    for pid in perimeter_starts:
        dist[pid] = 0
        dq.append(pid)
    while dq:
        cur = dq.popleft()
        for nxt in adj.get(cur, []):
            if nxt not in dist:
                dist[nxt] = dist[cur] + 1
                dq.append(nxt)

    cj_min_hops: dict[str, int] = {}
    depth_violations: list[str] = []
    for cid in sorted(crown_ids):
        comp = comp_by_id[cid]
        if comp.type == AssetType.IDP_SSO:
            continue
        if cid in dist:
            cj_min_hops[cid] = dist[cid]
            if dist[cid] <= 1:
                depth_violations.append(
                    f"[Defense-in-Depth] Crown jewel '{cid}' is only {dist[cid]} hop(s) from public/DMZ perimeter (recommended >= 2-3)."
                )
    return blast_rows[:5], cj_min_hops, depth_violations


def analyze_topology_threat_model(spec: ArchitectureSpec) -> dict[str, Any]:
    """Evaluate a topology using DFD Trust Boundaries, STRIDE, NIST SP 800-207 Zero-Trust & Blast Radius."""
    comp_by_id = {c.id: c for c in spec.components}
    dfd_counts: Counter[str] = Counter()
    for c in spec.components:
        dfd_counts[DFD_ROLE_BY_ASSET.get(c.type, "process")] += 1

    boundary_crossings: list[dict[str, Any]] = []
    unmediated_crossings: list[dict[str, Any]] = []
    for e in spec.edges:
        src = comp_by_id.get(e.source)
        dst = comp_by_id.get(e.target)
        if src is None or dst is None:
            continue
        src_lvl = TRUST_LEVEL_BY_ZONE.get(src.zone, 2)
        dst_lvl = TRUST_LEVEL_BY_ZONE.get(dst.zone, 2)
        crosses = src.zone != dst.zone or e.edge_type == "identity_trust"
        if not crosses:
            continue
        src_role = DFD_ROLE_BY_ASSET.get(src.type, "process")
        dst_role = DFD_ROLE_BY_ASSET.get(dst.type, "process")
        level_jump = dst_lvl - src_lvl
        downward_egress = src_lvl >= 3 and dst.zone == NetworkZone.INTERNET and (src_lvl - dst_lvl) >= 2
        if downward_egress:
            mediated = (
                src_role in ("pep", "pdp")
                or dst_role in ("pep", "pdp")
                or e.edge_type == "identity_trust"
            )
        else:
            mediated = (
                src_role in ("pep", "pdp")
                or dst_role in ("pep", "pdp")
                or e.edge_type == "identity_trust"
                or level_jump <= 1
            )
        if e.edge_type == "identity_trust":
            stride_tags = ["S", "E"]
        elif dst_role == "data_store":
            stride_tags = ["I", "T"]
        elif src_lvl <= 1:
            stride_tags = ["S", "T", "D"]
        else:
            stride_tags = ["E", "I"]

        crossing = {
            "source": src.id,
            "target": dst.id,
            "boundary": f"{src.zone.value} (L{src_lvl}) -> {dst.zone.value} (L{dst_lvl})",
            "edge_type": e.edge_type,
            "protocol": e.protocol,
            "allowed_ports": list(e.allowed_ports),
            "mediated": mediated,
            "stride": stride_tags,
        }
        boundary_crossings.append(crossing)
        if not mediated and (level_jump >= 2 or downward_egress):
            unmediated_crossings.append(crossing)

    types_present = {c.type for c in spec.components}
    has_pep = dfd_counts["pep"] > 0
    # Zero-Trust PDP credit requires an identity/policy engine (NOT passive SIEM)
    has_pdp = any(
        c.type in (AssetType.IDP_SSO, AssetType.IAM, AssetType.ACTIVE_DIRECTORY)
        for c in spec.components
    )
    has_siem = AssetType.SIEM in types_present
    siem_ids = {c.id for c in spec.components if c.type == AssetType.SIEM}
    siem_fed = any(e.target in siem_ids for e in spec.edges) if siem_ids else False
    has_trust_edges = any(e.edge_type == "identity_trust" for e in spec.edges)
    has_waf_or_fw = bool(types_present & {AssetType.WAF, AssetType.CDN, AssetType.FIREWALL, AssetType.API_GATEWAY})
    public_data_stores = [
        c.id
        for c in spec.components
        if DFD_ROLE_BY_ASSET.get(c.type) == "data_store" and c.exposure == "public"
    ]
    data_store_direct_dmz = [
        f"{x['source']}->{x['target']}"
        for x in unmediated_crossings
        if DFD_ROLE_BY_ASSET.get(comp_by_id[x["target"]].type) == "data_store"
    ]

    stride_status: dict[str, dict[str, Any]] = {
        "S": {
            "label": _STRIDE_LABELS["S"][0],
            "label_ko": _STRIDE_LABELS["S"][1],
            "covered": has_pdp and has_trust_edges,
            "note": "IdP/IAM/AD PDP with explicit identity_trust edges" if (has_pdp and has_trust_edges) else "Missing PDP or explicit identity_trust federation edges",
        },
        "T": {
            "label": _STRIDE_LABELS["T"][0],
            "label_ko": _STRIDE_LABELS["T"][1],
            "covered": has_pep and not unmediated_crossings,
            "note": "Trust boundaries mediated by PEP/port policies" if (has_pep and not unmediated_crossings) else f"{len(unmediated_crossings)} unmediated multi-tier boundary crossing(s)",
        },
        "R": {
            "label": _STRIDE_LABELS["R"][0],
            "label_ko": _STRIDE_LABELS["R"][1],
            "covered": has_siem and siem_fed,
            "note": "Central SIEM receives telemetry ingestion edges" if (has_siem and siem_fed) else "SIEM absent or missing incoming log-ingestion edges",
        },
        "I": {
            "label": _STRIDE_LABELS["I"][0],
            "label_ko": _STRIDE_LABELS["I"][1],
            "covered": not public_data_stores and not data_store_direct_dmz,
            "note": "All data stores restricted behind app/PEP tier" if (not public_data_stores and not data_store_direct_dmz) else f"Exposed data store(s): {', '.join(public_data_stores + data_store_direct_dmz)}",
        },
        "D": {
            "label": _STRIDE_LABELS["D"][0],
            "label_ko": _STRIDE_LABELS["D"][1],
            "covered": has_waf_or_fw,
            "note": "Edge WAF/Firewall/API GW rate-limiting layer present" if has_waf_or_fw else "No perimeter WAF/Firewall/API GW protection",
        },
        "E": {
            "label": _STRIDE_LABELS["E"][0],
            "label_ko": _STRIDE_LABELS["E"][1],
            "covered": has_pdp and has_pep and not unmediated_crossings,
            "note": "Segmented PEP + PDP privilege boundaries" if (has_pdp and has_pep and not unmediated_crossings) else "Privilege boundary lacks PDP/PEP separation",
        },
    }

    blast_radius_top, cj_min_hops, depth_violations = _compute_blast_radius_and_depth(spec)
    stride_covered = sum(1 for v in stride_status.values() if v["covered"])

    _weak_meta_flags = (
        "imds_v1",
        "mfa_disabled",
        "public_bucket",
        "ssh_password_auth",
        "overprivileged_irsa",
        "unencrypted_exports",
    )
    posture_gap_count = 0
    for c in spec.components:
        seen_gaps = {str(v).lower() for v in c.vulnerabilities}
        cmeta = c.metadata or {}
        for wf in _weak_meta_flags:
            if cmeta.get(wf) is True:
                seen_gaps.add(wf)
        posture_gap_count += len(seen_gaps)
    zt_score = 0
    zt_score += 25 if has_pep else 0
    zt_score += 25 if (has_pdp and has_trust_edges) else (12 if has_pdp else 0)
    zt_score += 20 if (has_siem and siem_fed) else (8 if has_siem else 0)
    zt_score += 15 if (not public_data_stores and not data_store_direct_dmz) else 0
    zt_score += 15 if not unmediated_crossings else max(0, 15 - 5 * len(unmediated_crossings))
    zt_score -= min(20, 4 * posture_gap_count)
    zt_score = max(0, min(100, zt_score))

    recommendations: list[str] = []
    for code, st in stride_status.items():
        if not st["covered"]:
            recommendations.append(f"[STRIDE-{code}] {st['note']}")
    recommendations.extend(depth_violations)

    return {
        "framework": "DFD Trust Boundaries + STRIDE + NIST SP 800-207 Zero-Trust + Blast Radius",
        "zero_trust_score": zt_score,
        "stride_covered": stride_covered,
        "stride_total": 6,
        "dfd_summary": {
            "external_entities": dfd_counts["external_entity"],
            "pep_controls": dfd_counts["pep"],
            "pdp_identity_siem": dfd_counts["pdp"],
            "processes": dfd_counts["process"],
            "data_stores": dfd_counts["data_store"],
        },
        "trust_boundary_crossings_count": len(boundary_crossings),
        "unmediated_crossings_count": len(unmediated_crossings),
        "trust_boundary_crossings": boundary_crossings[:20],
        "stride": stride_status,
        "blast_radius_top": blast_radius_top,
        "crown_jewel_min_hops": cj_min_hops,
        "defense_in_depth_violations": depth_violations,
        "recommendations": recommendations,
    }


def _infer_leaf_tactic_tech(
    comp: InfraComponent,
    edge: InfraEdge | None,
    idx: int,
    total: int,
) -> tuple[str, str, str, str]:
    if idx == 0:
        if comp.type == AssetType.EMAIL_GATEWAY:
            return ("Initial Access", "T1566.001", "S", "Spearphishing attachment/link delivery")
        if comp.type in (AssetType.IDP_SSO, AssetType.VPN):
            return ("Initial Access", "T1078", "S", "Valid account / SSO credential entry")
        if comp.type in (AssetType.GIT_REPO, AssetType.CICD):
            return ("Initial Access", "T1195.002", "T", "Supply-chain repo/pipeline compromise")
        if comp.type == AssetType.WORKSTATION:
            return ("Execution", "T1059", "E", "Endpoint payload execution")
        return ("Initial Access", "T1190", "T", "Public-facing edge exploitation")

    if idx == total - 1:
        if comp.type in (AssetType.DATABASE, AssetType.DATA_WAREHOUSE):
            return ("Exfiltration", "T1005", "I", "Bulk database query & exfiltration")
        if comp.type == AssetType.OBJECT_STORAGE:
            return ("Exfiltration", "T1530", "I", "Cloud object storage bulk download")
        if comp.type == AssetType.SECRETS_MANAGER:
            return ("Credential Access", "T1555", "I", "Secrets vault credential extraction")
        if comp.type in (AssetType.IAM, AssetType.ACTIVE_DIRECTORY):
            return ("Privilege Escalation", "T1078.004", "E", "Control-plane privilege takeover")

    if edge is not None and edge.edge_type == "identity_trust":
        if comp.type == AssetType.IAM:
            return ("Privilege Escalation", "T1552.005", "E", f"Trust assumption ({edge.protocol}) -> sts:AssumeRole")
        if comp.type == AssetType.ACTIVE_DIRECTORY:
            return ("Lateral Movement", "T1558.003", "E", f"Directory trust ({edge.protocol}) Kerberos escalation")
        return ("Credential Access", "T1078.004", "S", f"Identity trust pivot ({edge.protocol})")

    if comp.type == AssetType.KUBERNETES:
        return ("Execution", "T1609", "E", "Container/Pod workload execution & escape")
    if comp.type == AssetType.BASTION:
        return ("Lateral Movement", "T1021.004", "S", "SSH jump-host lateral pivot")
    if comp.type == AssetType.CONTAINER_REGISTRY:
        return ("Persistence", "T1525", "T", "Container image tampering / push")
    return ("Lateral Movement", "T1021", "E", f"Lateral pivot via {edge.protocol if edge else 'internal'}")


def _leaf_difficulty_and_defense(comp: InfraComponent) -> tuple[str, list[str]]:
    meta = comp.metadata or {}
    defenses: list[str] = []
    if comp.type == AssetType.WAF:
        defenses.append("WAF inspection")
    if meta.get("imds_v2_required") or meta.get("imds_v2_enforced"):
        defenses.append("IMDSv2 enforced")
    if meta.get("mfa_enforced") is True:
        defenses.append("MFA enforced")
    if meta.get("security_posture") == "hardened":
        defenses.append("Hardened posture")
    if comp.vulnerabilities:
        return ("low", defenses)
    if defenses:
        return ("high", defenses)
    return ("medium", defenses)


def _branch_surface_label(first_comp: InfraComponent) -> tuple[str, str]:
    t = first_comp.type
    if t in (AssetType.EMAIL_GATEWAY, AssetType.WORKSTATION):
        return ("Phishing & Endpoint Pivot", "피싱·단말 침투 경로")
    if t in (AssetType.IDP_SSO, AssetType.ACTIVE_DIRECTORY):
        return ("Identity & Cloud Trust Escalation", "계정·신뢰 관계 권한상승 경로")
    if t in (AssetType.GIT_REPO, AssetType.CICD, AssetType.CONTAINER_REGISTRY):
        return ("CI/CD Supply Chain Compromise", "CI/CD 공급망 침투 경로")
    if t in (AssetType.VPN, AssetType.BASTION):
        return ("Remote Access & Ops Plane Pivot", "VPN·운영망 경유 침투 경로")
    return ("External Perimeter Exploitation", "외부 경계(DMZ) 침투 경로")


def build_attack_tree(
    spec: ArchitectureSpec,
    *,
    objective: str | None = None,
    max_branches: int = 6,
    lang: str = "en",
) -> dict[str, Any]:
    """Construct a formal Attack-Defense Tree (AND/OR + MITRE D3FEND + Cut-Sets) from ArchitectureSpec."""
    topo = TopologyContext(spec)
    raw_paths = find_attack_paths(topo, max_hops=5, include_internal=True)

    crown_jewels = [c.id for c in spec.components if c.criticality == "tier0_crown_jewel"]
    if not crown_jewels:
        crown_jewels = [
            c.id for c in spec.components if DFD_ROLE_BY_ASSET.get(c.type) == "data_store"
        ][:4]

    obj_text = (objective or "").strip()
    obj_low = obj_text.lower()
    is_ko = lang == "ko"

    def _obj_relevance(path: list[tuple[InfraComponent, InfraEdge | None]]) -> int:
        if not obj_low:
            return 0
        blob = " ".join(
            f"{c.id} {c.type.value} {c.vendor} {' '.join(c.vulnerabilities)}"
            for c, _ in path
        ).lower()
        score = 0
        for tok in ("phish", "피싱", "email", "이메일", "ransom", "랜섬", "s3", "rds", "db", "k8s", "eks", "iam", "imds", "okta", "sso", "vpn", "bastion", "ci/cd", "cicd", "github", "ad", "kerberos", "log4", "cve"):
            if tok in obj_low and tok in blob:
                score += 2
        if any(c.id.lower() in obj_low for c, _ in path):
            score += 4
        return score

    if obj_low:
        raw_paths = sorted(raw_paths, key=_obj_relevance, reverse=True)

    branches: list[dict[str, Any]] = []
    cut_counter: Counter[str] = Counter()
    cut_d3fend: dict[str, dict[str, str]] = {}
    seen_hop_keys: set[tuple[str, ...]] = set()

    for path in raw_paths:
        if len(branches) >= max_branches:
            break
        hop_ids = tuple(c.id for c, _ in path)
        if len(hop_ids) < 2 or hop_ids in seen_hop_keys:
            continue
        seen_hop_keys.add(hop_ids)

        first_comp = path[0][0]
        last_comp = path[-1][0]
        surf_en, surf_ko = _branch_surface_label(first_comp)

        and_steps: list[dict[str, Any]] = []
        boundary_cnt = 0
        difficulty_rank = {"low": 1, "medium": 2, "high": 3}
        max_diff = 1

        for s_idx, (comp, edge) in enumerate(path):
            prev_comp = path[s_idx - 1][0] if s_idx > 0 else None
            tactic, tech, stride_code, action_desc = _infer_leaf_tactic_tech(comp, edge, s_idx, len(path))
            diff, defenses = _leaf_difficulty_and_defense(comp)
            d3_list = map_technique_to_d3fend(tech)
            max_diff = max(max_diff, difficulty_rank[diff])

            crosses = bool(
                prev_comp is not None
                and (prev_comp.zone != comp.zone or (edge is not None and edge.edge_type == "identity_trust"))
            )
            if crosses:
                boundary_cnt += 1
            boundary_label = (
                f"{prev_comp.zone.value} -> {comp.zone.value}" if (prev_comp is not None and crosses) else ""
            )
            precond = f"foothold_{prev_comp.id}" if prev_comp is not None else "external_reachability"
            postcond = (
                "temp_cloud_creds"
                if comp.type in (AssetType.IAM, AssetType.IDP_SSO)
                else f"foothold_{comp.id}"
            )
            and_steps.append(
                {
                    "node_id": f"B{len(branches) + 1}_S{s_idx + 1}",
                    "gate": "LEAF",
                    "from_component": prev_comp.id if prev_comp is not None else "external",
                    "component_id": comp.id,
                    "component_type": comp.type.value,
                    "edge_type": edge.edge_type if edge is not None else "entry",
                    "protocol": edge.protocol if edge is not None else "https",
                    "allowed_ports": list(edge.allowed_ports) if edge is not None else [],
                    "trust_boundary_crossed": crosses,
                    "boundary": boundary_label,
                    "stride": stride_code,
                    "mitre_tactic": tactic,
                    "mitre_technique": tech,
                    "action": action_desc,
                    "precondition": precond,
                    "postcondition": postcond,
                    "vulnerabilities": list(comp.vulnerabilities),
                    "defenses": defenses,
                    "d3fend": d3_list,
                    "difficulty": diff,
                }
            )
            if s_idx < len(path) - 1:
                cut_counter[comp.id] += 1
                if d3_list and comp.id not in cut_d3fend:
                    cut_d3fend[comp.id] = d3_list[0]

        inv_diff = {1: "low", 2: "medium", 3: "high"}[max_diff]
        branches.append(
            {
                "branch_id": f"OR_{len(branches) + 1}",
                "gate": "AND",
                "surface": surf_ko if is_ko else surf_en,
                "surface_en": surf_en,
                "hops": list(hop_ids),
                "target": last_comp.id,
                "trust_boundaries_crossed": boundary_cnt,
                "overall_difficulty": inv_diff,
                "subgoals": and_steps,
                "prompt_hint": (
                    f"[{surf_en}] Follow AND-subgoal chain {' -> '.join(hop_ids)} "
                    f"({', '.join(s['mitre_technique'] for s in and_steps)}) toward {last_comp.id}"
                ),
            }
        )

    minimal_cut_sets = [
        {
            "component_id": cid,
            "branches_disrupted": cnt,
            "coverage_pct": round(100 * cnt / max(1, len(branches))),
            "d3fend_control": cut_d3fend.get(cid, {"id": "D3-NI", "name": "Zero-Trust Micro-Segmentation"}),
        }
        for cid, cnt in cut_counter.most_common(5)
    ]

    # Exact Minimum Hitting Set across OR-branches (smallest subset disrupting 100% of branches)
    branch_sets: list[set[str]] = [
        set(b["hops"][:-1]) or set(b["hops"]) for b in branches if b.get("hops")
    ]
    cand_nodes = [cid for cid, _ in cut_counter.most_common()]
    best_set: list[str] = []
    if branch_sets and cand_nodes:
        found = False
        max_k = min(3, len(cand_nodes))
        for k in range(1, max_k + 1):
            for combo in combinations(cand_nodes, k):
                cset = set(combo)
                if all(bs & cset for bs in branch_sets):
                    best_set = list(combo)
                    found = True
                    break
            if found:
                break
        if not found:
            uncovered = list(branch_sets)
            pool = list(cand_nodes)
            while uncovered and pool:
                pick = max(pool, key=lambda node: sum(1 for bs in uncovered if node in bs))
                hits = sum(1 for bs in uncovered if pick in bs)
                if hits == 0:
                    break
                best_set.append(pick)
                pool.remove(pick)
                uncovered = [bs for bs in uncovered if pick not in bs]
    covered_opt = sum(1 for bs in branch_sets if bs & set(best_set))
    opt_d3_seen: dict[str, dict[str, str]] = {}
    for cid in best_set:
        ctrl = cut_d3fend.get(cid, {"id": "D3-NI", "name": "Zero-Trust Micro-Segmentation"})
        opt_d3_seen[ctrl["id"]] = ctrl
    optimal_cut_set = {
        "components": best_set,
        "size": len(best_set),
        "branches_disrupted": covered_opt,
        "total_branches": len(branch_sets),
        "coverage_pct": round(100 * covered_opt / max(1, len(branch_sets))) if branch_sets else 0,
        "d3fend_controls": list(opt_d3_seen.values()),
    }

    root_goal = (
        f"핵심 자산 침해 ({', '.join(crown_jewels[:3])})"
        if is_ko and crown_jewels
        else (
            f"Compromise Crown Jewels ({', '.join(crown_jewels[:3])})"
            if crown_jewels
            else ("목표 자산 침해" if is_ko else "Compromise Target Assets")
        )
    )
    return {
        "framework": "Attack-Defense Tree (AND/OR + MITRE D3FEND) -> MITRE Attack Flow",
        "root_goal": root_goal,
        "root_gate": "OR",
        "objective": obj_text or None,
        "crown_jewels": crown_jewels,
        "branch_count": len(branches),
        "branches": branches,
        "minimal_cut_sets": minimal_cut_sets,
        "optimal_cut_set": optimal_cut_set,
    }


def simulate_attack_defense_what_if(
    attack_tree: dict[str, Any],
    hardened_components: list[str],
) -> dict[str, Any]:
    """Evaluate Attack-Defense Tree counterfactual: how much attack surface drops if cut-set nodes are hardened."""
    hardened = {str(c).strip() for c in hardened_components if str(c).strip()}
    branches = list(attack_tree.get("branches") or [])
    mitigated_ids: list[str] = []
    residual_ids: list[str] = []
    d3_recs: dict[str, dict[str, str]] = {}

    for br in branches:
        hops = set(br.get("hops") or [])
        if hops & hardened:
            mitigated_ids.append(str(br.get("branch_id") or ""))
            for sg in br.get("subgoals") or []:
                if sg.get("component_id") in hardened:
                    for d3 in sg.get("d3fend") or []:
                        d3_recs[d3["id"]] = d3
        else:
            residual_ids.append(str(br.get("branch_id") or ""))

    total = len(branches)
    residual_pct = round(100 * len(residual_ids) / max(1, total)) if total else 0
    risk_reduction_pct = 100 - residual_pct if total else 0
    return {
        "hardened_components": sorted(hardened),
        "total_branches": total,
        "mitigated_branches": len(mitigated_ids),
        "residual_branches": len(residual_ids),
        "mitigated_branch_ids": mitigated_ids,
        "residual_branch_ids": residual_ids,
        "residual_risk_pct": residual_pct,
        "risk_reduction_pct": risk_reduction_pct,
        "applied_d3fend_controls": list(d3_recs.values()),
    }


def analyze_scenario_threat_frameworks(
    scenario: CustomAttackScenario,
    spec: ArchitectureSpec,
) -> dict[str, Any]:
    """Produce Diamond Model, Lockheed Martin 7-Stage Kill Chain, D3FEND map & MITRE Attack Flow v2 JSON."""
    comp_by_id = {c.id: c for c in spec.components}
    tactics = {st.mitre_tactic for st in scenario.steps if st.mitre_tactic}
    techniques = list(dict.fromkeys(st.mitre_technique for st in scenario.steps if st.mitre_technique))
    cves = list(
        dict.fromkeys(
            str(st.details["cve"])
            for st in scenario.steps
            if isinstance(st.details, dict) and st.details.get("cve")
        )
    )
    infra_nodes = list(dict.fromkeys(st.target_component for st in scenario.steps if st.target_component))
    zones = list(
        dict.fromkeys(
            comp_by_id[cid].zone.value for cid in infra_nodes if cid in comp_by_id
        )
    )
    crown_victims = [
        cid for cid in infra_nodes if cid in comp_by_id and comp_by_id[cid].criticality == "tier0_crown_jewel"
    ]

    diamond_model = {
        "adversary": scenario.actor_category.value,
        "capability": {
            "mitre_techniques": techniques,
            "cves": cves,
            "vectors": [st.movement_vector for st in scenario.steps if st.movement_vector][:6],
        },
        "infrastructure": {
            "traversed_components": infra_nodes,
            "zones": zones,
            "log_sources": list(dict.fromkeys(st.log_source.value for st in scenario.steps)),
        },
        "victim": {
            "architecture": spec.name,
            "crown_jewels_reached": crown_victims,
            "final_target": infra_nodes[-1] if infra_nodes else "",
        },
    }

    kill_chain_stages: list[dict[str, Any]] = []
    covered_stages = 0
    for en_name, ko_name, matched_tactics in _CYBER_KILL_CHAIN_STAGES:
        hit = bool(tactics & matched_tactics)
        if hit:
            covered_stages += 1
        kill_chain_stages.append({"stage": en_name, "stage_ko": ko_name, "covered": hit})

    d3_map: dict[str, dict[str, str]] = {}
    for tech in techniques:
        for item in map_technique_to_d3fend(tech):
            d3_map[item["id"]] = item

    flow_id = f"attack-flow--{uuid.uuid5(uuid.NAMESPACE_DNS, f'archsim:flow:{scenario.id}')}"
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    af_ext_id = "extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4"
    af_ext_meta = {af_ext_id: {"extension_type": "new-sdo"}}
    objects: list[dict[str, Any]] = []
    action_ids: list[str] = []

    for idx, st in enumerate(scenario.steps, start=1):
        act_id = f"attack-action--{uuid.uuid5(uuid.NAMESPACE_DNS, f'archsim:act:{scenario.id}:{idx}')}"
        action_ids.append(act_id)
        asset_id = f"attack-asset--{uuid.uuid5(uuid.NAMESPACE_DNS, f'archsim:asset:{st.target_component or st.log_source.value}')}"
        objects.append(
            {
                "type": "attack-asset",
                "spec_version": "2.1",
                "id": asset_id,
                "created": now_iso,
                "modified": now_iso,
                "name": st.target_component or st.log_source.value,
                "description": f"Log source: {st.log_source.value}",
                "extensions": af_ext_meta,
            }
        )
        act_obj: dict[str, Any] = {
            "type": "attack-action",
            "spec_version": "2.1",
            "id": act_id,
            "created": now_iso,
            "modified": now_iso,
            "name": f"Step {idx}: {st.event_type}",
            "tactic_id": _MITRE_TACTIC_IDS.get(st.mitre_tactic, st.mitre_tactic),
            "tactic_ref": st.mitre_tactic,
            "technique_id": st.mitre_technique,
            "description": st.movement_vector or st.action,
            "asset_refs": [asset_id],
            "effect_refs": [],
            "extensions": af_ext_meta,
        }
        objects.append(act_obj)
        if st.produces_facts:
            cond_id = f"attack-condition--{uuid.uuid5(uuid.NAMESPACE_DNS, f'archsim:cond:{scenario.id}:{idx}')}"
            objects.append(
                {
                    "type": "attack-condition",
                    "spec_version": "2.1",
                    "id": cond_id,
                    "created": now_iso,
                    "modified": now_iso,
                    "description": f"Produces facts: {', '.join(st.produces_facts)}",
                    "on_true_refs": [],
                    "extensions": af_ext_meta,
                }
            )
            act_obj["effect_refs"].append(cond_id)

    action_objs = [o for o in objects if o["type"] == "attack-action"]
    cond_by_id = {o["id"]: o for o in objects if o["type"] == "attack-condition"}
    for idx in range(len(action_objs) - 1):
        nxt_act_id = action_objs[idx + 1]["id"]
        effs = action_objs[idx]["effect_refs"]
        if effs and effs[0] in cond_by_id:
            cond_by_id[effs[0]]["on_true_refs"].append(nxt_act_id)
        else:
            effs.append(nxt_act_id)

    deduped_objects: list[dict[str, Any]] = []
    seen_obj_ids: set[str] = set()
    for o in objects:
        if o["id"] not in seen_obj_ids:
            seen_obj_ids.add(o["id"])
            deduped_objects.append(o)

    flow_root = {
        "type": "attack-flow",
        "spec_version": "2.1",
        "id": flow_id,
        "created": now_iso,
        "modified": now_iso,
        "name": scenario.name,
        "description": scenario.description or scenario.name,
        "scope": "incident",
        "start_refs": [action_ids[0]] if action_ids else [],
        "extensions": af_ext_meta,
    }
    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'archsim:identity')}"
    identity_obj = {
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now_iso,
        "modified": now_iso,
        "name": "ArchSim",
        "identity_class": "system",
    }
    ext_def_obj = {
        "type": "extension-definition",
        "spec_version": "2.1",
        "id": af_ext_id,
        "created_by_ref": identity_id,
        "created": now_iso,
        "modified": now_iso,
        "name": "Attack Flow",
        "description": "MITRE Attack Flow v2 STIX 2.1 extension definition.",
        "schema": "https://center-for-threat-informed-defense.github.io/attack-flow/stix/attack-flow-schema-2.0.0.json",
        "version": "2.0.0",
        "extension_types": ["new-sdo"],
    }
    attack_flow_v2 = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_DNS, f'archsim:bundle:{scenario.id}')}",
        "spec_version": "2.1",
        "objects": [flow_root, *deduped_objects, identity_obj, ext_def_obj],
    }

    return {
        "diamond_model": diamond_model,
        "cyber_kill_chain": {
            "stages_covered": covered_stages,
            "stages_total": len(_CYBER_KILL_CHAIN_STAGES),
            "coverage_pct": round(100 * covered_stages / len(_CYBER_KILL_CHAIN_STAGES)),
            "stages": kill_chain_stages,
        },
        "d3fend_countermeasures": list(d3_map.values()),
        "attack_flow_v2": attack_flow_v2,
    }
