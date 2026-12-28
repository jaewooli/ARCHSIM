"""Natural language (Korean & English) infrastructure architecture parser."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from archsim.catalog import ASSET_CATALOG
from archsim.llm import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import (
    ArchitectureSpec,
    AssetType,
    InfraComponent,
    InfraEdge,
    LogSourceType,
    NetworkZone,
)
from archsim.parsers.base import enrich_architecture
from archsim.parsers.topology import _coerce_asset_type, parse_topology_dict
from archsim.verifier import (
    FORBIDDEN_EDGE_TYPE_PAIRS,
    VerificationReport,
    extract_excluded_asset_types,
    repair_topology_deterministic,
    verify_topology,
)


@dataclass(frozen=True)
class NLPatternRule:
    asset_type: AssetType
    comp_id: str
    default_name: str
    default_vendor: str
    patterns: tuple[str, ...]
    vendor_hints: dict[str, str]


NL_RULES: tuple[NLPatternRule, ...] = (
    NLPatternRule(
        AssetType.WAF,
        "edge_waf",
        "Web Application Firewall",
        "aws_waf",
        (r"\bwaf\b", r"웹\s*방화벽|방화벽\s*웹", r"cloudflare\s*waf", r"aws\s*waf"),
        {"cloudflare": "cloudflare_waf", "aws": "aws_waf", "imperva": "imperva_waf"},
    ),
    NLPatternRule(
        AssetType.CDN,
        "edge_cdn",
        "CDN / Edge Distribution",
        "cloudflare",
        (r"\bcdn\b", r"cloudfront", r"cloudflare", r"akamai"),
        {"cloudfront": "aws_cloudfront", "cloudflare": "cloudflare", "akamai": "akamai"},
    ),
    NLPatternRule(
        AssetType.LOAD_BALANCER,
        "public_alb",
        "Application Load Balancer",
        "aws_alb",
        (r"\balb\b", r"\belb\b", r"\bnlb\b", r"load\s*balancer", r"로드\s*밸런서", r"l4/l7", r"l7\s*스위치"),
        {"nginx": "nginx_lb", "aws": "aws_alb", "haproxy": "haproxy"},
    ),
    NLPatternRule(
        AssetType.API_GATEWAY,
        "api_gateway",
        "API Gateway",
        "aws_apigw",
        (r"api\s*gateway", r"apigw", r"kong", r"api\s*게이트웨이"),
        {"kong": "kong", "aws": "aws_apigw", "apigee": "apigee"},
    ),
    NLPatternRule(
        AssetType.WEB_APP,
        "web_portal",
        "Customer Web Application",
        "nginx",
        (r"web\s*app", r"웹\s*서버", r"웹\s*서비스", r"웹\s*포털", r"쇼핑몰", r"포털", r"frontend", r"프론트엔드", r"사스|saas"),
        {"nginx": "nginx", "react": "nginx", "nextjs": "nextjs"},
    ),
    NLPatternRule(
        AssetType.FIREWALL,
        "perimeter_firewall",
        "Network Firewall",
        "paloalto",
        (r"(?<!웹\s)(?<!웹)방화벽", r"\bfirewall\b", r"\bfw\b", r"palo\s*alto", r"fortigate"),
        {"palo": "paloalto", "forti": "fortigate", "cisco": "cisco_ftd"},
    ),
    NLPatternRule(
        AssetType.VPN,
        "corp_vpn",
        "Corporate Remote Access VPN",
        "cisco_anyconnect",
        (r"\bvpn\b", r"원격\s*접속", r"재택\s*접속", r"wireguard", r"openvpn", r"globalprotect", r"anyconnect"),
        {"globalprotect": "paloalto_globalprotect", "openvpn": "openvpn", "wireguard": "wireguard"},
    ),
    NLPatternRule(
        AssetType.DNS,
        "corp_dns",
        "Internal/External DNS Resolver",
        "route53",
        (r"\bdns\b", r"route53", r"bind9", r"infoblox"),
        {"route53": "aws_route53", "infoblox": "infoblox"},
    ),
    NLPatternRule(
        AssetType.KUBERNETES,
        "k8s_cluster",
        "Kubernetes Cluster",
        "aws_eks",
        (r"\beks\b", r"\baks\b", r"\bgke\b", r"\bk8s\b", r"kubernetes", r"쿠버네티스"),
        {"eks": "aws_eks", "aks": "azure_aks", "gke": "gcp_gke"},
    ),
    NLPatternRule(
        AssetType.MICROSERVICE,
        "app_microservices",
        "Backend Microservices",
        "grpc_svc",
        (r"마이크로서비스", r"microservice", r"백엔드\s*서버", r"api\s*서버", r"\becs\b", r"컨테이너"),
        {"ecs": "aws_ecs", "spring": "spring_boot"},
    ),
    NLPatternRule(
        AssetType.VM_SERVER,
        "app_vm_servers",
        "Linux / Windows Application Servers",
        "linux_ec2",
        (r"\bec2\b", r"\bvm\b", r"가상\s*서버", r"리눅스\s*서버", r"온프레미스\s*서버", r"내부\s*서버"),
        {"ec2": "aws_ec2", "vmware": "vmware"},
    ),
    NLPatternRule(
        AssetType.SERVERLESS,
        "serverless_funcs",
        "Serverless Functions",
        "aws_lambda",
        (r"\blambda\b", r"서버리스", r"serverless", r"cloud\s*functions"),
        {"lambda": "aws_lambda"},
    ),
    NLPatternRule(
        AssetType.BASTION,
        "bastion_host",
        "SSH Bastion / Jump Server",
        "openssh",
        (r"bastion", r"배스천", r"배스쳔", r"점프\s*서버", r"jump\s*box", r"\bssh\b"),
        {"teleport": "teleport", "aws": "aws_ssm"},
    ),
    NLPatternRule(
        AssetType.IDP_SSO,
        "idp_sso",
        "Identity Provider (SSO / MFA)",
        "okta",
        (r"\bokta\b", r"\bsso\b", r"\bidp\b", r"entra\s*id", r"azure\s*ad", r"keycloak", r"google\s*workspace", r"싱글\s*사인온"),
        {"okta": "okta", "entra": "microsoft_entra", "keycloak": "keycloak", "google": "google_workspace"},
    ),
    NLPatternRule(
        AssetType.IAM,
        "cloud_iam",
        "Cloud IAM Control Plane",
        "aws_iam",
        (r"\biam\b", r"\baws\b", r"\bgcp\b", r"\bazure\b", r"클라우드\s*권한"),
        {"aws": "aws_iam", "gcp": "gcp_iam", "azure": "azure_rbac"},
    ),
    NLPatternRule(
        AssetType.ACTIVE_DIRECTORY,
        "corp_ad",
        "On-Prem Active Directory",
        "microsoft_ad",
        (r"active\s*directory", r"\bad\s*서버", r"사내\s*ad", r"도메인\s*컨트롤러", r"\bldap\b", r"kerberos"),
        {"microsoft": "microsoft_ad"},
    ),
    NLPatternRule(
        AssetType.SECRETS_MANAGER,
        "secrets_vault",
        "Secrets Manager / Vault",
        "hashicorp_vault",
        (r"\bvault\b", r"secrets?\s*manager", r"시크릿\s*매니저", r"key\s*vault", r"\bkms\b"),
        {"vault": "hashicorp_vault", "aws": "aws_secretsmanager", "azure": "azure_keyvault"},
    ),
    NLPatternRule(
        AssetType.WORKSTATION,
        "corp_workstations",
        "Corporate Employee Workstations",
        "corporate_endpoint",
        (r"임직원", r"사내\s*pc", r"노트북", r"업무용\s*pc", r"단말", r"워크스테이션", r"workstation", r"laptop", r"endpoint", r"내부\s*사용자"),
        {"mac": "macos_fleet", "windows": "windows_fleet"},
    ),
    NLPatternRule(
        AssetType.EDR,
        "corp_edr",
        "Endpoint Detection & Response (EDR)",
        "crowdstrike_falcon",
        (r"\bedr\b", r"crowdstrike", r"크라우드스트라이크", r"sentinelone", r"defender", r"sysmon", r"carbon\s*black", r"단말\s*보안"),
        {
            "crowdstrike": "crowdstrike_falcon",
            "sentinel": "sentinelone",
            "defender": "microsoft_defender",
            "sysmon": "windows_sysmon",
        },
    ),
    NLPatternRule(
        AssetType.SIEM,
        "secops_siem",
        "SIEM / Security Operations Platform",
        "splunk",
        (r"\bsiem\b", r"\bsplunk\b", r"elastic\s*siem", r"(?<!one)\bsentinel\b(?!one)", r"\bqradar\b", r"\bwazuh\b", r"로그\s*수집"),
        {"splunk": "splunk", "elastic": "elastic_siem", "wazuh": "wazuh", "qradar": "ibm_qradar"},
    ),
    NLPatternRule(
        AssetType.DLP,
        "corp_dlp",
        "Data Loss Prevention (DLP)",
        "symantec_dlp",
        (r"\bdlp\b", r"정보유출방지", r"유출\s*차단"),
        {"symantec": "symantec_dlp", "purview": "microsoft_purview"},
    ),
    NLPatternRule(
        AssetType.EMAIL_GATEWAY,
        "email_gateway",
        "Corporate Email Security Gateway",
        "proofpoint",
        (r"메일", r"이메일", r"\bemail\b", r"\bproofpoint\b", r"\bmimecast\b", r"microsoft\s*exchange", r"\bm365\b"),
        {"proofpoint": "proofpoint", "mimecast": "mimecast", "m365": "microsoft_defender_o365"},
    ),
    NLPatternRule(
        AssetType.DATABASE,
        "primary_db",
        "Relational / Transactional Database",
        "postgresql",
        (r"\brds\b", r"\bdb\b", r"데이터베이스", r"postgres", r"mysql", r"aurora", r"oracle", r"mariadb", r"mongodb", r"database"),
        {"rds": "aws_rds", "aurora": "aws_aurora", "postgres": "postgresql", "mysql": "mysql", "oracle": "oracle_db"},
    ),
    NLPatternRule(
        AssetType.OBJECT_STORAGE,
        "object_storage",
        "Cloud Object Storage",
        "aws_s3",
        (r"\bs3\b", r"오브젝트\s*스토리지", r"object\s*storage", r"스토리지\s*버킷", r"\bgcs\b", r"blob\s*storage"),
        {"s3": "aws_s3", "gcs": "gcp_gcs", "blob": "azure_blob"},
    ),
    NLPatternRule(
        AssetType.DATA_WAREHOUSE,
        "data_warehouse",
        "Analytics Data Warehouse",
        "snowflake",
        (r"snowflake", r"bigquery", r"redshift", r"데이터\s*웨어하우스", r"\bdw\b"),
        {"snowflake": "snowflake", "bigquery": "gcp_bigquery", "redshift": "aws_redshift"},
    ),
    NLPatternRule(
        AssetType.CACHE,
        "app_cache",
        "In-Memory Cache",
        "redis",
        (r"redis", r"elasticache", r"memcached", r"캐시"),
        {"redis": "redis", "elasticache": "aws_elasticache"},
    ),
    NLPatternRule(
        AssetType.CICD,
        "cicd_pipeline",
        "CI/CD Build & Deployment Pipeline",
        "github_actions",
        (r"ci\s*/?\s*cd", r"github\s*actions", r"jenkins", r"gitlab\s*ci", r"argocd", r"배포\s*파이프라인"),
        {"github": "github_actions", "jenkins": "jenkins", "gitlab": "gitlab_ci", "argo": "argocd"},
    ),
    NLPatternRule(
        AssetType.GIT_REPO,
        "git_repo",
        "Source Code Repository",
        "github_enterprise",
        (r"\bgit\b", r"github", r"gitlab", r"bitbucket", r"소스\s*코드\s*저장소"),
        {"github": "github_enterprise", "gitlab": "gitlab", "bitbucket": "bitbucket"},
    ),
    NLPatternRule(
        AssetType.CONTAINER_REGISTRY,
        "container_registry",
        "Container Image Registry",
        "aws_ecr",
        (r"\becr\b", r"harbor", r"docker\s*hub", r"컨테이너\s*레지스트리", r"\bgcr\b"),
        {"ecr": "aws_ecr", "harbor": "harbor"},
    ),
)


def build_nl_architecture_system_prompt() -> str:
    """Build the system prompt instructing an LLM to emit canonical ArchitectureSpec JSON."""
    asset_types = ", ".join(t.value for t in AssetType)
    zones = ", ".join(z.value for z in NetworkZone)
    return (
        "You are an infrastructure security architecture parser for archsim.\n"
        "Convert the user's natural language infrastructure description into a single JSON object "
        "matching this exact schema:\n"
        "{\n"
        '  "name": string,\n'
        '  "description": string,\n'
        '  "environments": [string],\n'
        '  "components": [\n'
        "    {\n"
        '      "id": string,\n'
        '      "name": string,\n'
        f'      "type": one of [{asset_types}],\n'
        f'      "zone": one of [{zones}],\n'
        '      "vendor": string,\n'
        '      "exposure": "public" | "internal" | "restricted",\n'
        '      "tags": {string: string}\n'
        "    }\n"
        "  ],\n"
        '  "edges": [\n'
        "    {\n"
        '      "source": string,\n'
        '      "target": string,\n'
        '      "protocol": string,\n'
        '      "description": string\n'
        "    }\n"
        "  ]\n"
        "}\n\n"
        "Rules:\n"
        "1. Respect negations and exclusions: do NOT include components described as missing, "
        "not deployed, planned for later, or disabled.\n"
        "2. Capture multiple instances and distinct environments accurately with unique component IDs "
        "and appropriate tags (e.g. {\"env\": \"prod\"}).\n"
        "3. Every edge's source and target MUST reference an id present in components.\n"
        "4. Request-handling & security-tier realism:\n"
        "   - Distinguish network/routing appliances (firewall, waf, cdn, load_balancer, api_gateway) and "
        "orchestration platforms (kubernetes) from the actual application/service workloads that receive and "
        "process client requests (web_app, microservice, vm_server, serverless). Whenever the user describes "
        "a web service, portal, SaaS, or client-facing application, include the concrete request-handling "
        "server/workload (e.g., web_app or microservice) behind the ingress tier — do not stop at an abstract "
        "load_balancer/api_gateway/kubernetes node alone. For non-web topologies (e.g., batch ETL, internal "
        "corporate network, IoT/API backend), model the actual entry and processing workloads appropriate to that domain.\n"
        "   - Assign `zone` according to real network segmentation, NOT mechanically: crossing a single network "
        "appliance does NOT automatically make the next tier a DMZ. Use `dmz` only for genuinely semi-trusted "
        "perimeter/DMZ tiers (public reverse proxy/ALB/DMZ web server); in cloud VPCs, public ingress in `dmz` "
        "may route directly to `private_app`, and purely internal networks may have no `dmz` at all. Avoid "
        "redundant back-to-back DMZ hops (e.g., ALB -> API Gateway) unless explicitly requested.\n"
        "   - NEVER connect WAF/CDN/Email_Gateway directly to Database, Object_Storage, or Secrets_Manager.\n"
        "5. Internal employee / admin PCs: whenever the architecture includes internal employees, developers, "
        "admins, VPN, SSO/IdP, Active Directory, email gateway, EDR, bastion, or SIEM, explicitly include "
        "workstation component(s) in zone `corporate` (e.g., `corporate_workstations`, and optionally "
        "`admin_workstations` for privileged ops/dev endpoints) so individual endpoint devices appear in the topology.\n"
        "6. Exposure & zone consistency: keep database, secrets_manager, and data_warehouse as 'restricted' "
        "unless explicitly requested otherwise; keep `private_app`, `corporate`, and `management` assets as "
        "'internal' or 'restricted' (never 'public').\n"
        "7. Connect every component with realistic edges so no node is orphaned.\n"
        "8. Return ONLY valid JSON with no markdown or extra commentary."
    )


def parse_natural_language_with_llm(
    text: str,
    llm_client: LLMClient,
    name: str | None = None,
) -> ArchitectureSpec:
    """Parse natural language architecture description using an LLM structured JSON output."""
    raw = llm_client.complete_json(build_nl_architecture_system_prompt(), text)
    raw_components = raw.get("components")
    if not isinstance(raw_components, list):
        raise LLMError("LLM response missing 'components' list.")

    sanitize_warnings: list[str] = []
    valid_components: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_components, start=1):
        if not isinstance(item, dict) or not item.get("type"):
            sanitize_warnings.append(f"Skipped invalid LLM component #{idx}: missing 'type'.")
            continue
        raw_type = str(item["type"])
        try:
            coerced_type = _coerce_asset_type(raw_type)
        except ValueError:
            sanitize_warnings.append(f"Skipped unrecognized LLM component type: '{raw_type}'.")
            continue

        cleaned = dict(item)
        cleaned["type"] = coerced_type.value

        if cleaned.get("zone") is not None:
            try:
                cleaned["zone"] = NetworkZone(str(cleaned["zone"]).strip().lower()).value
            except ValueError:
                sanitize_warnings.append(f"Normalized invalid zone '{cleaned['zone']}' to catalog default.")
                cleaned["zone"] = None

        if cleaned.get("exposure") not in (None, "public", "internal", "restricted"):
            sanitize_warnings.append(f"Normalized invalid exposure '{cleaned['exposure']}' to catalog default.")
            cleaned["exposure"] = None

        if isinstance(cleaned.get("log_sources"), list):
            valid_ls: list[str] = []
            for ls in cleaned["log_sources"]:
                try:
                    valid_ls.append(LogSourceType(str(ls).strip().lower()).value)
                except ValueError:
                    sanitize_warnings.append(f"Ignored unrecognized log_source '{ls}'.")
            cleaned["log_sources"] = valid_ls

        valid_components.append(cleaned)

    if not valid_components:
        raise LLMError("LLM response contained no valid infrastructure components.")

    sanitized: dict[str, Any] = {
        "name": str(raw.get("name") or name or "Natural Language Architecture"),
        "description": str(raw.get("description") or ""),
        "components": valid_components,
    }
    raw_envs = raw.get("environments")
    if isinstance(raw_envs, str) and raw_envs.strip():
        sanitized["environments"] = [raw_envs.strip()]
    elif isinstance(raw_envs, list):
        sanitized["environments"] = [str(e).strip() for e in raw_envs if str(e).strip()]
    raw_edges = raw.get("edges")
    if isinstance(raw_edges, list):
        sanitized["edges"] = raw_edges
    for comp_item in valid_components:
        if not isinstance(comp_item.get("tags"), dict):
            comp_item["tags"] = {}
        if not isinstance(comp_item.get("metadata"), dict):
            comp_item["metadata"] = {}

    excluded_types = extract_excluded_asset_types(text)
    spec = parse_topology_dict(
        sanitized,
        source_format="natural_language_llm",
        infer_workstation=(AssetType.WORKSTATION not in excluded_types),
    )
    spec.warnings.extend(sanitize_warnings)
    if name and not raw.get("name"):
        spec.name = name
    return spec


def _parse_natural_language_rules(text: str, name: str = "Natural Language Architecture") -> ArchitectureSpec:
    """Offline deterministic rule-based natural language fallback parser."""
    lowered = text.lower()
    components: list[InfraComponent] = []

    for rule in NL_RULES:
        matched_spans: list[tuple[int, int]] = []
        for pat in rule.patterns:
            m = re.search(pat, lowered, re.ASCII)
            if m is not None:
                matched_spans.append(m.span())
        if matched_spans:
            vendor = rule.default_vendor
            local_windows = [
                lowered[max(0, s - 48) : min(len(lowered), e + 48)]
                for s, e in matched_spans
            ]
            # Prefer hints near matched component spans first; fall back to whole text with word boundaries
            hint_matched = False
            for window in local_windows:
                for hint_key, hint_vendor in rule.vendor_hints.items():
                    if re.search(rf"(?<![a-z0-9]){re.escape(hint_key)}(?![a-z0-9])", window, re.ASCII):
                        vendor = hint_vendor
                        hint_matched = True
                        break
                if hint_matched:
                    break
            if not hint_matched:
                for hint_key, hint_vendor in rule.vendor_hints.items():
                    if re.search(rf"(?<![a-z0-9]){re.escape(hint_key)}(?![a-z0-9])", lowered, re.ASCII):
                        vendor = hint_vendor
                        break
            meta = ASSET_CATALOG[rule.asset_type]
            components.append(
                InfraComponent(
                    id=rule.comp_id,
                    name=rule.default_name,
                    type=rule.asset_type,
                    zone=meta.default_zone,
                    vendor=vendor,
                    exposure=meta.default_exposure,
                )
            )

    # Archetype completion when a vague prompt yields < 2 explicit components
    _ARCHETYPE_DEFAULTS: tuple[tuple[tuple[str, ...], tuple[AssetType, ...]], ...] = (
        (
            ("핀테크", "결제", "금융", "은행", "fintech", "payment", "banking"),
            (
                AssetType.WAF,
                AssetType.LOAD_BALANCER,
                AssetType.API_GATEWAY,
                AssetType.KUBERNETES,
                AssetType.DATABASE,
                AssetType.OBJECT_STORAGE,
                AssetType.SECRETS_MANAGER,
                AssetType.IDP_SSO,
                AssetType.IAM,
                AssetType.EDR,
                AssetType.SIEM,
            ),
        ),
        (
            ("병원", "의료", "emr", "환자", "hospital", "healthcare", "clinic"),
            (
                AssetType.WAF,
                AssetType.LOAD_BALANCER,
                AssetType.WEB_APP,
                AssetType.DATABASE,
                AssetType.OBJECT_STORAGE,
                AssetType.VPN,
                AssetType.EMAIL_GATEWAY,
                AssetType.IDP_SSO,
                AssetType.EDR,
                AssetType.SIEM,
            ),
        ),
        (
            ("쇼핑몰", "이커머스", "커머스", "ecommerce", "e-commerce", "shop", "store"),
            (
                AssetType.CDN,
                AssetType.WAF,
                AssetType.LOAD_BALANCER,
                AssetType.WEB_APP,
                AssetType.MICROSERVICE,
                AssetType.DATABASE,
                AssetType.CACHE,
                AssetType.OBJECT_STORAGE,
                AssetType.CICD,
            ),
        ),
        (
            ("사내망", "기업", "회사", "스타트업", "startup", "enterprise", "saas", "플랫폼", "platform"),
            (
                AssetType.WAF,
                AssetType.LOAD_BALANCER,
                AssetType.KUBERNETES,
                AssetType.DATABASE,
                AssetType.OBJECT_STORAGE,
                AssetType.IDP_SSO,
                AssetType.VPN,
                AssetType.BASTION,
                AssetType.EDR,
                AssetType.CICD,
            ),
        ),
    )
    excluded_types = extract_excluded_asset_types(text)
    if excluded_types:
        filtered = [c for c in components if c.type not in excluded_types]
        if filtered or len(components) > 1:
            components = filtered

    if len(components) < 2:
        existing_types = {c.type for c in components}
        rule_by_type = {r.asset_type: r for r in NL_RULES}
        for keywords, archetype_assets in _ARCHETYPE_DEFAULTS:
            if any(kw in lowered for kw in keywords):
                for atype in archetype_assets:
                    if atype in existing_types or atype in excluded_types:
                        continue
                    rule_obj = rule_by_type.get(atype)
                    meta = ASSET_CATALOG[atype]
                    components.append(
                        InfraComponent(
                            id=rule_obj.comp_id if rule_obj else atype.value,
                            name=rule_obj.default_name if rule_obj else atype.value,
                            type=atype,
                            zone=meta.default_zone,
                            vendor=rule_obj.default_vendor if rule_obj else meta.default_vendor,
                            exposure=meta.default_exposure,
                        )
                    )
                    existing_types.add(atype)
                break

    # Infer logical edges across architectural tiers
    edges: list[InfraEdge] = []
    by_type = {c.type: c.id for c in components}
    tier_pairs = [
        (AssetType.CDN, AssetType.WAF, "https"),
        (AssetType.WAF, AssetType.LOAD_BALANCER, "https"),
        (AssetType.WAF, AssetType.API_GATEWAY, "https"),
        (AssetType.LOAD_BALANCER, AssetType.KUBERNETES, "https"),
        (AssetType.LOAD_BALANCER, AssetType.WEB_APP, "https"),
        (AssetType.API_GATEWAY, AssetType.MICROSERVICE, "https"),
        (AssetType.KUBERNETES, AssetType.DATABASE, "tcp/5432"),
        (AssetType.KUBERNETES, AssetType.OBJECT_STORAGE, "https"),
        (AssetType.MICROSERVICE, AssetType.DATABASE, "tcp/5432"),
        (AssetType.WORKSTATION, AssetType.EDR, "telemetry"),
        (AssetType.WORKSTATION, AssetType.IDP_SSO, "oidc"),
        (AssetType.WORKSTATION, AssetType.VPN, "ipsec"),
        (AssetType.BASTION, AssetType.KUBERNETES, "ssh/https"),
        (AssetType.CICD, AssetType.KUBERNETES, "https"),
    ]
    for src_t, dst_t, proto in tier_pairs:
        if src_t in by_type and dst_t in by_type:
            edges.append(InfraEdge(source=by_type[src_t], target=by_type[dst_t], protocol=proto))

    warnings: list[str] = []
    if not components:
        warnings.append(
            "Could not extract specific infrastructure components from the text. "
            "Try mentioning components like ALB, WAF, EKS, RDS, Okta, EDR, VPN, Bastion, or CI/CD."
        )

    spec = ArchitectureSpec(
        name=name,
        description=text.strip()[:500],
        source_format="natural_language",
        components=components,
        edges=edges,
        warnings=warnings,
    )
    return enrich_architecture(spec, infer_workstation=(AssetType.WORKSTATION not in excluded_types))


def _resolve_llm_client(
    llm_client: LLMClient | None,
    use_llm: bool,
    allow_fallback: bool,
) -> tuple[LLMClient | None, str | None]:
    if not use_llm:
        return None, None
    if llm_client is not None:
        return llm_client, None
    try:
        cfg = LLMConfig.from_env()
    except LLMError as exc:
        if not allow_fallback:
            raise
        return None, f"LLM configuration invalid ({exc}); fell back to rule-based NL parser."
    if cfg is None:
        if not allow_fallback:
            raise LLMError("LLM parsing requested in strict mode, but no LLM API key or base URL is configured.")
        return None, None
    return OpenAICompatibleLLMClient(cfg), None


def generate_topology_with_harness(
    text: str,
    name: str = "Natural Language Architecture",
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> tuple[ArchitectureSpec, VerificationReport]:
    """Generate an ArchitectureSpec from natural language with formal verification & 1-shot LLM repair."""
    client, config_warn = _resolve_llm_client(llm_client, use_llm, allow_fallback)
    repair_attempts = 0
    spec: ArchitectureSpec

    if client is None:
        spec = _parse_natural_language_rules(text, name=name)
        if config_warn:
            spec.warnings.append(config_warn)
    else:
        try:
            spec = parse_natural_language_with_llm(text, client, name=name)
        except (LLMError, ValueError, TypeError) as exc:
            if not allow_fallback:
                raise
            spec = _parse_natural_language_rules(text, name=name)
            spec.warnings.append(f"LLM parsing failed ({exc}); fell back to rule-based NL parser.")
            client = None

    report = verify_topology(spec, user_prompt=text)
    if not report.passed and client is not None:
        repair_attempts = 1
        err_summary = "; ".join(f"[{e.code}] {e.message}" for e in report.errors[:6])
        forbidden_hint = ", ".join(f"{a.value}->{b.value}" for a, b in sorted(FORBIDDEN_EDGE_TYPE_PAIRS, key=lambda p: (p[0].value, p[1].value)))
        repair_prompt = (
            f"Original infrastructure request:\n{text}\n\n"
            f"Your previous JSON output violated these formal invariants:\n{err_summary}\n"
            f"Never create forbidden edges ({forbidden_hint}) and strictly omit any asset explicitly excluded.\n"
            "Return ONLY the corrected full JSON object."
        )
        try:
            spec = parse_natural_language_with_llm(repair_prompt, client, name=name)
        except (LLMError, ValueError, TypeError) as exc:
            if not allow_fallback:
                raise
            spec.warnings.append(f"LLM 1-shot topology repair failed ({exc}); applying deterministic repair.")

    spec, det_repairs = repair_topology_deterministic(spec, user_prompt=text)
    final_report = verify_topology(spec, user_prompt=text)
    final_report.repairs = det_repairs
    final_report.repair_attempts = repair_attempts
    return spec, final_report


def parse_natural_language(
    text: str,
    name: str = "Natural Language Architecture",
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> ArchitectureSpec:
    """Parse natural language architecture using LLM first, falling back to rules when offline/unconfigured."""
    spec, _ = generate_topology_with_harness(
        text,
        name=name,
        llm_client=llm_client,
        use_llm=use_llm,
        allow_fallback=allow_fallback,
    )
    return spec
