from __future__ import annotations

import json
import re
from typing import Any

from archsim.llm.client import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.llm.guardrails import has_leak_marker
from archsim.models import ArchitectureSpec, AssetType
from archsim.simulator.context import TopologyContext
from archsim.simulator.threats.graph_path import find_attack_paths

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")

_PRODUCT_ASSET_RULES: tuple[tuple[str, tuple[str, ...], tuple[AssetType, ...]], ...] = (
    ("Kubernetes / EKS", ("kubernetes", "k8s", "eks", "aks", "gke", "ingress-nginx", "kubelet", "containerd", "runc", "pod"), (AssetType.KUBERNETES, AssetType.MICROSERVICE)),
    ("Web / App / Log4j", ("log4j", "log4shell", "spring", "tomcat", "nginx", "apache", "nextjs", "next.js", "struts", "weblogic", "webapp", "web app"), (AssetType.WEB_APP, AssetType.API_GATEWAY, AssetType.LOAD_BALANCER)),
    ("API Gateway", ("api gateway", "graphql", "rest api", "kong", "apigee"), (AssetType.API_GATEWAY, AssetType.WEB_APP)),
    ("IdP / SSO", ("okta", "entra", "azure ad", "sso", "saml", "oidc", "mfa", "identity provider"), (AssetType.IDP_SSO,)),
    ("AWS IAM / CloudTrail", ("aws iam", "iam role", "sts", "assumerole", "cloudtrail", "imds", "169.254.169.254", "lambda"), (AssetType.IAM, AssetType.SERVERLESS)),
    ("Database / SQL", ("postgres", "postgresql", "mysql", "mssql", "oracle", "rds", "sql injection", "sqli", "pg_dump"), (AssetType.DATABASE, AssetType.DATA_WAREHOUSE)),
    ("Cache / Redis", ("redis", "memcached", "elasticache"), (AssetType.CACHE,)),
    ("Object Storage / S3", ("s3", "bucket", "blob storage", "gcs", "object storage", "버킷"), (AssetType.OBJECT_STORAGE,)),
    ("CI/CD & Registry", ("github actions", "gitlab", "jenkins", "argocd", "ci/cd", "cicd", "ecr", "harbor", "container registry", "supply chain"), (AssetType.CICD, AssetType.GIT_REPO, AssetType.CONTAINER_REGISTRY)),
    ("VPN / Firewall", ("fortinet", "fortigate", "ivanti", "palo alto", "pan-os", "citrix", "netscaler", "vpn", "firewall", "방화벽"), (AssetType.VPN, AssetType.FIREWALL)),
    ("WAF / CDN", ("waf", "cloudflare", "akamai", "fastly", "cloudfront"), (AssetType.WAF, AssetType.CDN)),
    ("Active Directory", ("active directory", "kerberos", "ldap", "ntlm", "domain controller", "bloodhound", "mimikatz"), (AssetType.ACTIVE_DIRECTORY,)),
    ("Secrets / Vault", ("secrets manager", "vault", "kms", "credential"), (AssetType.SECRETS_MANAGER, AssetType.IAM)),
    ("Email / Phishing", ("exchange", "outlook", "phishing", "spearphishing", "피싱", "이메일"), (AssetType.EMAIL_GATEWAY, AssetType.WORKSTATION)),
    ("Endpoint / EDR / Ransomware", ("windows", "powershell", "ransomware", "랜섬웨어", "lockbit", "edr", "crowdstrike", "sentinelone", "workstation", "vssadmin"), (AssetType.EDR, AssetType.WORKSTATION, AssetType.VM_SERVER)),
    ("Bastion / SSH", ("bastion", "openssh", "sshd", "ssh", "jump host", "배스천"), (AssetType.BASTION, AssetType.VM_SERVER)),
)

_VALID_THREAT_GROUPS = ("scattered_spider", "teamtnt", "lockbit", "lazarus")


def _sanitize_no_leak_text(text: str, fallback: str, max_len: int = 400) -> str:
    cleaned = re.sub(r"[\r\n]+", " ", (text or "").strip())
    cleaned = re.sub(r"\battacker\b", "adversary", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\battackers\b", "adversaries", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\bmalicious\b", "suspicious", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\bcompromised\b", "affected", cleaned, flags=re.IGNORECASE)
    if not cleaned or has_leak_marker(cleaned):
        return fallback
    return cleaned[:max_len]


def _keyword_matches(kw: str, text_low: str) -> bool:
    if re.fullmatch(r"[a-z0-9._/\-\s]+", kw):
        return re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", text_low, re.ASCII) is not None
    return kw in text_low


def _infer_threat_group(text_low: str) -> str | None:
    if any(k in text_low for k in ("kubernetes", "k8s", "eks", "runc", "containerd", "imds", "teamtnt", "container escape")):
        return "teamtnt"
    if any(k in text_low for k in ("okta", "entra", "mfa", "push fatigue", "scattered spider", "sim swap", "sso")):
        return "scattered_spider"
    if any(k in text_low for k in ("ransomware", "랜섬웨어", "lockbit", "vssadmin", "ivanti", "fortinet", "active directory")):
        return "lockbit"
    if any(k in text_low for k in ("ci/cd", "cicd", "github actions", "supply chain", "공급망", "lazarus", "jenkins", "gitlab")):
        return "lazarus"
    return None


def _pick_best_attack_path(spec: ArchitectureSpec, matched_ids: set[str]) -> list[str]:
    topo_ctx = TopologyContext(spec)
    raw_paths = find_attack_paths(topo_ctx, max_hops=5, include_internal=True)
    best_hops: list[str] = []
    best_score = (-1, -1)
    for raw_path in raw_paths[:16]:
        hop_ids: list[str] = []
        for item in raw_path:
            node = item[0] if isinstance(item, tuple) else item
            nid = node.id if hasattr(node, "id") else str(node)
            if nid and (not hop_ids or hop_ids[-1] != nid):
                hop_ids.append(nid)
        if len(hop_ids) < 2:
            continue
        overlap = sum(1 for h in hop_ids if h in matched_ids)
        score = (overlap, 1 if len(hop_ids) >= 3 else 0)
        if score > best_score:
            best_score = score
            best_hops = hop_ids
    return best_hops


_CTI_SYSTEM_PROMPT = """You are a senior Threat Intelligence (CTI) analyst mapping a raw security advisory or CVE article onto a target infrastructure topology.
Return ONLY raw JSON without markdown fences:
{
  "title": "concise scenario title",
  "impact_summary": "1-2 sentences explaining realistic blast radius on this topology",
  "mapped_component_ids": ["exact_component_id_from_topology"],
  "recommended_threat_group": "scattered_spider | teamtnt | lockbit | lazarus | null",
  "synthesized_prompt": "single-line scenario compilation prompt referencing CVEs, MITRE TTPs, exact component IDs, and horizontal/vertical movement"
}
Rules:
- Only include IDs present in the provided topology components list.
- NEVER use the word 'attacker' in any output string (use 'adversary' or 'intrusion').
- Write 'title', 'impact_summary', and 'synthesized_prompt' in the requested `output_language`.
- Keep 'synthesized_prompt' to ONE concise line grounded strictly in the matched assets."""


def analyze_cti_text(
    cti_text: str,
    spec: ArchitectureSpec,
    *,
    use_llm: bool = True,
    lang: str = "en",
    llm_client: LLMClient | None = None,
) -> dict[str, Any]:
    """Extract CVEs/TTPs/products from raw CTI text and map them onto spec.components."""
    text = (cti_text or "").strip()
    if len(text) < 5:
        raise ValueError("CTI advisory text must be at least 5 characters.")
    text_low = text.lower()

    cves = list(dict.fromkeys(m.upper() for m in _CVE_RE.findall(text)))[:12]
    cve_set_low = {c.lower() for c in cves}
    techniques = list(dict.fromkeys(_MITRE_RE.findall(text)))[:15]

    matched_by_id: dict[str, dict[str, str]] = {}
    unmatched_products: list[str] = []

    # 1. Direct CVE & Vendor match against actual components
    for comp in spec.components:
        comp_vulns_low = {str(v).lower() for v in comp.vulnerabilities}
        cve_hit = sorted(c for c in cves if c.lower() in comp_vulns_low or any(c.lower() in v for v in comp_vulns_low))
        vendor_low = (comp.vendor or "").strip().lower()
        vendor_hit = bool(vendor_low and len(vendor_low) >= 4 and vendor_low not in ("generic", "unknown", "custom") and vendor_low in text_low)
        if cve_hit:
            matched_by_id[comp.id] = {
                "id": comp.id,
                "name": comp.name,
                "type": comp.type.value,
                "vendor": comp.vendor,
                "zone": comp.zone.value,
                "match_reason": f"CVE match: {', '.join(cve_hit[:3])}",
            }
        elif vendor_hit:
            matched_by_id[comp.id] = {
                "id": comp.id,
                "name": comp.name,
                "type": comp.type.value,
                "vendor": comp.vendor,
                "zone": comp.zone.value,
                "match_reason": f"Vendor match: {comp.vendor}",
            }

    # 2. Product / technology keyword mapping
    for label, keywords, asset_types in _PRODUCT_ASSET_RULES:
        matched_kw = next((kw for kw in keywords if _keyword_matches(kw, text_low)), None)
        if not matched_kw:
            continue
        comps = [c for c in spec.components if c.type in asset_types]
        if comps:
            for c in comps:
                if c.id not in matched_by_id:
                    matched_by_id[c.id] = {
                        "id": c.id,
                        "name": c.name,
                        "type": c.type.value,
                        "vendor": c.vendor,
                        "zone": c.zone.value,
                        "match_reason": f"Product/keyword: {label} ({matched_kw})",
                    }
        else:
            unmatched_products.append(label)

    matched_components = list(matched_by_id.values())[:10]
    matched_ids = {m["id"] for m in matched_components}
    rec_path = _pick_best_attack_path(spec, matched_ids)
    rec_tg = _infer_threat_group(text_low)

    is_ko = lang == "ko"
    cve_clause = f" ({', '.join(cves[:3])})" if cves else ""
    ttp_clause = f" [{', '.join(techniques[:4])}]" if techniques else ""
    target_clause = ", ".join(m["id"] for m in matched_components[:4]) or (
        rec_path[0] if rec_path else "perimeter"
    )
    path_clause = f" along path {' -> '.join(rec_path)}" if len(rec_path) >= 2 else ""

    if is_ko:
        title = f"CTI 기반 위협 시나리오{cve_clause}"[:96]
        if matched_components:
            impact_summary = (
                f"입력된 권고문에서 취약점 {len(cves)}건·TTP {len(techniques)}건을 추출했고, "
                f"현재 토폴로지 자산 {len(matched_components)}개({target_clause})가 영향권에 매핑되었습니다."
            )
        else:
            impact_summary = (
                f"입력된 권고문에서 취약점 {len(cves)}건·TTP {len(techniques)}건을 추출했으나 "
                "직접 일치하는 토폴로지 자산이 없어 대표 공격 경로 기준으로 시나리오를 제안합니다."
            )
        synthesized_prompt = (
            f"CTI 권고문 기반 침투 시나리오{cve_clause}{ttp_clause}: "
            f"영향 자산({target_clause})을 표적으로{path_clause} 초기 침투 후 권한 상승 및 핵심 자산 접근을 재현"
        )
    else:
        title = f"CTI Advisory Scenario{cve_clause}"[:96]
        if matched_components:
            impact_summary = (
                f"Extracted {len(cves)} CVE(s) and {len(techniques)} MITRE technique(s); "
                f"mapped {len(matched_components)} component(s) ({target_clause}) in active topology."
            )
        else:
            impact_summary = (
                f"Extracted {len(cves)} CVE(s) and {len(techniques)} MITRE technique(s); "
                "no direct asset match found, proposing closest topology path."
            )
        synthesized_prompt = (
            f"Adversary emulation from CTI advisory{cve_clause}{ttp_clause} targeting "
            f"{target_clause}{path_clause} with lateral movement and privilege escalation"
        )

    # Suppress unused variable warning for cve_set_low while keeping direct lookup available if expanded
    _ = cve_set_low

    used_llm = False
    llm_warnings: list[str] = []
    client = llm_client
    if client is None and use_llm:
        try:
            cfg = LLMConfig.from_env()
            if cfg is not None:
                client = OpenAICompatibleLLMClient(cfg)
        except (LLMError, ValueError, TypeError) as exc:
            llm_warnings.append(f"LLM configuration failed: {exc}")
            client = None

    if client is not None:
        lang_name = "Korean" if is_ko else "English"
        user_payload = {
            "output_language": lang_name,
            "cti_text": text[:4000],
            "extracted_cves": cves,
            "extracted_mitre_techniques": techniques,
            "recommended_attack_path": rec_path,
            "topology_components": [
                {
                    "id": c.id,
                    "type": c.type.value,
                    "vendor": c.vendor,
                    "zone": c.zone.value,
                    "exposure": c.exposure,
                    "criticality": c.criticality,
                    "vulnerabilities": list(c.vulnerabilities),
                }
                for c in spec.components[:30]
            ],
            "topology_edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "protocol": e.protocol,
                    "edge_type": e.edge_type,
                }
                for e in spec.edges[:50]
            ],
        }
        try:
            raw = client.complete_json(_CTI_SYSTEM_PROMPT, json.dumps(user_payload, ensure_ascii=False))
            if isinstance(raw, dict):
                used_llm = True
                if isinstance(raw.get("title"), str) and raw["title"].strip():
                    title = _sanitize_no_leak_text(raw["title"], title, max_len=110)
                if isinstance(raw.get("impact_summary"), str) and raw["impact_summary"].strip():
                    impact_summary = _sanitize_no_leak_text(raw["impact_summary"], impact_summary, max_len=400)
                if isinstance(raw.get("synthesized_prompt"), str) and raw["synthesized_prompt"].strip():
                    synthesized_prompt = _sanitize_no_leak_text(
                        raw["synthesized_prompt"], synthesized_prompt, max_len=360
                    )
                if "recommended_threat_group" in raw:
                    llm_tg = raw.get("recommended_threat_group")
                    if llm_tg is None or (isinstance(llm_tg, str) and llm_tg.strip().lower() in ("", "null", "none")):
                        rec_tg = None
                    elif isinstance(llm_tg, str) and llm_tg.strip().lower() in _VALID_THREAT_GROUPS:
                        rec_tg = llm_tg.strip().lower()
                comp_lookup = {c.id: c for c in spec.components}
                if isinstance(raw.get("mapped_component_ids"), list):
                    for cid_raw in raw["mapped_component_ids"]:
                        cid = str(cid_raw).strip()
                        if cid in comp_lookup and cid not in matched_by_id:
                            c = comp_lookup[cid]
                            matched_by_id[cid] = {
                                "id": c.id,
                                "name": c.name,
                                "type": c.type.value,
                                "vendor": c.vendor,
                                "zone": c.zone.value,
                                "match_reason": "LLM CTI mapping",
                            }
                    matched_components = list(matched_by_id.values())[:10]
                    rec_path = _pick_best_attack_path(spec, {m["id"] for m in matched_components})
        except LLMError as exc:
            used_llm = False
            llm_warnings.append(f"CTI LLM analysis fell back to deterministic rules: {exc}")

    return {
        "used_llm": used_llm,
        "llm_warnings": llm_warnings,
        "title": title,
        "impact_summary": impact_summary,
        "cves": cves,
        "mitre_techniques": techniques,
        "matched_components": matched_components,
        "unmatched_products": list(dict.fromkeys(unmatched_products))[:8],
        "recommended_attack_path": rec_path,
        "recommended_threat_group": rec_tg,
        "synthesized_prompt": synthesized_prompt,
    }
