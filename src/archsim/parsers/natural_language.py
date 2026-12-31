from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Literal

from archsim.catalog import ASSET_CATALOG
from archsim.llm.client import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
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
from archsim.security.verifier import (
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
        (
            r"\beks\b",
            r"\baks\b",
            r"\bgke\b",
            r"\bk8s\b",
            r"kubernetes",
            r"쿠버네티스",
            r"\brag\b",
            r"\bllm\b",
            r"\bvllm\b",
            r"langchain",
            r"openai",
        ),
        {"eks": "aws_eks", "aks": "azure_aks", "gke": "gcp_gke", "vllm": "vllm", "openai": "openai_gateway"},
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
        (
            r"\bec2\b",
            r"\bvm\b",
            r"가상\s*서버",
            r"리눅스\s*서버",
            r"온프레미스\s*서버",
            r"내부\s*서버",
            r"\bscada\b",
            r"\bplc\b",
            r"\bics\b",
            r"ot\s*망",
            r"제어망",
            r"modbus",
        ),
        {"ec2": "aws_ec2", "vmware": "vmware", "scada": "siemens_scada", "plc": "siemens_plc", "modbus": "ics_modbus"},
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
        (
            r"\brds\b",
            r"\bdb\b",
            r"데이터베이스",
            r"postgres",
            r"mysql",
            r"aurora",
            r"oracle",
            r"mariadb",
            r"mongodb",
            r"database",
            r"vector\s*db",
            r"벡터\s*db",
            r"pinecone",
            r"pgvector",
        ),
        {
            "rds": "aws_rds",
            "aurora": "aws_aurora",
            "postgres": "postgresql",
            "mysql": "mysql",
            "oracle": "oracle_db",
            "pinecone": "pinecone",
            "pgvector": "pgvector",
        },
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
        '      "criticality": "tier0_crown_jewel" | "tier1_critical" | "tier2_standard",\n'
        '      "vulnerabilities": [string],\n'
        '      "metadata": {string: boolean | string | [string]},\n'
        '      "tags": {string: string}\n'
        "    }\n"
        "  ],\n"
        '  "edges": [\n'
        "    {\n"
        '      "source": string,\n'
        '      "target": string,\n'
        '      "protocol": string,\n'
        '      "edge_type": "network" | "identity_trust",\n'
        '      "allowed_ports": [integer],\n'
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
        "4. Request-handling, Kubernetes & protocol realism:\n"
        "   - Distinguish network/routing appliances (firewall, waf, cdn, load_balancer, api_gateway) from "
        "actual application/service workloads (kubernetes, web_app, microservice, vm_server, serverless). "
        "If the architecture uses a Kubernetes cluster (`kubernetes`) to host its web/API/microservices, model "
        "the cluster as a SINGLE `kubernetes` node and list the web/API pods inside `metadata.running_services` "
        "— do NOT create duplicate separate `web_app` or `microservice` server nodes unless a distinct legacy VM "
        "or separate non-K8s web tier is explicitly described.\n"
        "   - Assign `zone` according to real network segmentation, NOT mechanically: use `dmz` only for "
        "genuinely semi-trusted perimeter tiers (public WAF/ALB/API GW/VPN); place external cloud SaaS services "
        "(Okta, Proofpoint, GitHub/GitHub Actions, CrowdStrike Falcon SaaS) in `cloud_control_plane` or "
        "`internet` (and AWS IAM in `cloud_control_plane`), NEVER in fake internal `corporate`/`management` subnets. Avoid redundant "
        "back-to-back DMZ hops (e.g., ALB -> API Gateway) unless explicitly requested.\n"
        "   - Enforce realistic protocols & directions:\n"
        "     * NEVER connect `email_gateway -> workstation` over `smtp` (employee PCs fetch mail via `https`/`imaps`, "
        "not inbound SMTP).\n"
        "     * Connect `workstation -> idp_sso` (`https`, port 443) and `workstation -> vpn` (`https`, port 443) "
        "when those services exist.\n"
        "     * Connect `vpn -> bastion` over `ssh` (port 22), and `bastion -> kubernetes` over `https` (port 443, "
        "kubectl API) rather than raw SSH; use `ssh` (port 22) only for VM/Linux hosts.\n"
        "     * When `cicd` targets `kubernetes`, include `container_registry` (e.g., ECR) when appropriate "
        "(`cicd -> container_registry -> kubernetes`).\n"
        "     * Model identity/cloud trust edges separately using `edge_type: \"identity_trust\"` "
        "(e.g., `kubernetes -> iam` via `irsa/oidc`, `idp_sso -> iam` via `saml/oidc`, `cicd -> iam` via `oidc`, "
        "`workstation -> active_directory` via `kerberos/ldap`) instead of mixing them with plain TCP network edges.\n"
        "     * NEVER connect WAF/CDN/Email_Gateway directly to Database, Object_Storage, or Secrets_Manager.\n"
        "5. Internal employee / admin PCs: whenever the architecture includes internal employees, developers, "
        "admins, VPN, SSO/IdP, Active Directory, email gateway, EDR, bastion, or SIEM, explicitly include "
        "workstation component(s) in zone `corporate` (e.g., `corporate_workstations`, and optionally "
        "`admin_workstations` for privileged ops/dev endpoints) so individual endpoint devices appear in the topology.\n"
        "6. Exposure & zone consistency: keep database, secrets_manager, and data_warehouse as 'restricted' "
        "unless explicitly requested otherwise; keep `private_app`, `corporate`, and `management` assets as "
        "'internal' or 'restricted' (never 'public').\n"
        "7. Physical/logical node unit & internal structure: model each component as an independent physical/virtual "
        "server, cluster, network appliance, or standalone managed cloud/SaaS service. Do NOT artificially split "
        "co-located sub-functions that run on the same server or SaaS platform (for example, keep GitHub Repo + "
        "GitHub Actions as a single node unless they are physically separated like self-hosted GitLab + dedicated "
        "Jenkins build server). Populate `metadata` with `hosting_model` (`dedicated_server` | `cluster` | "
        "`managed_saas` | `appliance` | `endpoint_fleet`), `running_services` (list of concrete daemons/processes "
        "running inside this asset), `internal_architecture` (1-line internal data/component flow), and "
        "`security_role` (what this asset means in the infrastructure).\n"
        "8. Threat Modeling & Zero-Trust Architecture (DFD + STRIDE + NIST SP 800-207):\n"
        "   - Treat every cross-zone edge as a formal DFD Trust Boundary crossing (L0 internet -> L1 dmz -> L2 corporate -> L3 private_app -> L4 data/management/cloud_control_plane). Never jump >=2 trust levels into a Data Store without an intermediate PEP (WAF/Firewall/ALB/API GW/Bastion) or PDP (`identity_trust` via IdP/IAM/AD).\n"
        "   - Ensure STRIDE coverage where appropriate: Spoofing/EoP via PDP + `identity_trust` edges, Repudiation via SIEM ingestion edges, Information Disclosure via restricted Data Stores, DoS via DMZ edge controls.\n"
        "9. Vulnerabilities, criticality & ports: populate `vulnerabilities` (e.g. `CVE-2021-44228`, `imds_v1`, "
        "`mfa_disabled`, `public_bucket`, `ssh_password_auth`) and matching `metadata` flags when mentioned; "
        "mark core databases, secrets managers, and primary IdP/AD as `tier0_crown_jewel` when appropriate; "
        "include realistic `allowed_ports` on edges (e.g. `[443]`, `[5432]`, `[6379]`, `[22]`, `[389, 636]`).\n"
        "10. Connect every component with realistic edges so no node is orphaned.\n"
        "11. Return ONLY valid JSON with no markdown or extra commentary."
    )


def parse_natural_language_with_llm(
    text: str,
    llm_client: LLMClient,
    name: str | None = None,
    *,
    exclusion_prompt: str | None = None,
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

        if cleaned.get("criticality") not in (None, "tier0_crown_jewel", "tier1_critical", "tier2_standard"):
            cleaned["criticality"] = None

        if isinstance(cleaned.get("vulnerabilities"), list):
            cleaned["vulnerabilities"] = [
                str(v).strip()[:64]
                for v in cleaned["vulnerabilities"]
                if isinstance(v, str) and v.strip()
            ][:16]
        else:
            cleaned.pop("vulnerabilities", None)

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
        clean_edges: list[dict[str, Any]] = []
        for edge in raw_edges:
            if not isinstance(edge, dict):
                continue
            ce = dict(edge)
            if isinstance(ce.get("allowed_ports"), list):
                ports: list[int] = []
                for p in ce["allowed_ports"]:
                    if isinstance(p, bool):
                        continue
                    p_int: int | None = None
                    if isinstance(p, int):
                        p_int = p
                    elif isinstance(p, str) and p.strip().isdigit():
                        p_int = int(p.strip())
                    if p_int is not None and 1 <= p_int <= 65535 and p_int not in ports:
                        ports.append(p_int)
                ce["allowed_ports"] = ports
            clean_edges.append(ce)
        sanitized["edges"] = clean_edges
    for comp_item in valid_components:
        if not isinstance(comp_item.get("tags"), dict):
            comp_item["tags"] = {}
        if not isinstance(comp_item.get("metadata"), dict):
            comp_item["metadata"] = {}

    excluded_types = extract_excluded_asset_types(exclusion_prompt if exclusion_prompt is not None else text)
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

    # Auto-place sole web_app in DMZ (public) when there is no perimeter ingress tier
    _ingress_types = {
        AssetType.WAF,
        AssetType.CDN,
        AssetType.LOAD_BALANCER,
        AssetType.API_GATEWAY,
        AssetType.FIREWALL,
    }
    if not any(c.type in _ingress_types for c in components):
        for c in components:
            if c.type == AssetType.WEB_APP:
                c.zone = NetworkZone.DMZ
                c.exposure = "public"

    edges: list[InfraEdge] = []
    by_type = {c.type: c.id for c in components}
    tier_pairs: list[tuple[AssetType, AssetType, str, list[int], Literal["network", "identity_trust"]]] = [
        (AssetType.CDN, AssetType.WAF, "https", [443], "network"),
        (AssetType.FIREWALL, AssetType.WAF, "https", [443], "network"),
        (AssetType.FIREWALL, AssetType.LOAD_BALANCER, "https", [443], "network"),
        (AssetType.WAF, AssetType.LOAD_BALANCER, "https", [443], "network"),
        (AssetType.WAF, AssetType.API_GATEWAY, "https", [443], "network"),
        (AssetType.WAF, AssetType.WEB_APP, "https", [443], "network"),
        (AssetType.LOAD_BALANCER, AssetType.WEB_APP, "https", [443, 80], "network"),
        (AssetType.LOAD_BALANCER, AssetType.KUBERNETES, "https", [443, 8443], "network"),
        (AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, "https", [443], "network"),
        (AssetType.API_GATEWAY, AssetType.MICROSERVICE, "https", [8080, 443], "network"),
        (AssetType.API_GATEWAY, AssetType.SERVERLESS, "https", [443], "network"),
        (AssetType.WEB_APP, AssetType.MICROSERVICE, "http", [8080], "network"),
        (AssetType.WEB_APP, AssetType.DATABASE, "tcp", [5432], "network"),
        (AssetType.WEB_APP, AssetType.CACHE, "tcp", [6379], "network"),
        (AssetType.WEB_APP, AssetType.OBJECT_STORAGE, "https", [443], "network"),
        (AssetType.MICROSERVICE, AssetType.DATABASE, "tcp", [5432], "network"),
        (AssetType.MICROSERVICE, AssetType.CACHE, "tcp", [6379], "network"),
        (AssetType.MICROSERVICE, AssetType.OBJECT_STORAGE, "https", [443], "network"),
        (AssetType.MICROSERVICE, AssetType.SECRETS_MANAGER, "https", [8200, 443], "network"),
        (AssetType.KUBERNETES, AssetType.DATABASE, "tcp", [5432], "network"),
        (AssetType.KUBERNETES, AssetType.CACHE, "tcp", [6379], "network"),
        (AssetType.KUBERNETES, AssetType.OBJECT_STORAGE, "https", [443], "network"),
        (AssetType.KUBERNETES, AssetType.SECRETS_MANAGER, "https", [8200, 443], "network"),
        (AssetType.VM_SERVER, AssetType.DATABASE, "tcp", [5432], "network"),
        (AssetType.WORKSTATION, AssetType.EDR, "tls", [443], "network"),
        (AssetType.WORKSTATION, AssetType.IDP_SSO, "https", [443], "network"),
        (AssetType.WORKSTATION, AssetType.VPN, "ipsec", [1194, 443], "network"),
        (AssetType.WORKSTATION, AssetType.ACTIVE_DIRECTORY, "kerberos/ldap", [88, 389, 636], "identity_trust"),
        (AssetType.VPN, AssetType.BASTION, "ssh", [22], "network"),
        (AssetType.BASTION, AssetType.KUBERNETES, "https", [443], "network"),
        (AssetType.BASTION, AssetType.VM_SERVER, "ssh", [22], "network"),
        (AssetType.GIT_REPO, AssetType.CICD, "https", [443], "network"),
        (AssetType.CICD, AssetType.CONTAINER_REGISTRY, "https", [443], "network"),
        (AssetType.CICD, AssetType.KUBERNETES, "https", [6443, 443], "network"),
        (AssetType.KUBERNETES, AssetType.IAM, "irsa/oidc", [443], "identity_trust"),
        (AssetType.IDP_SSO, AssetType.IAM, "saml/oidc", [443], "identity_trust"),
        (AssetType.CICD, AssetType.IAM, "oidc", [443], "identity_trust"),
        (AssetType.SERVERLESS, AssetType.IAM, "oidc", [443], "identity_trust"),
        (AssetType.IAM, AssetType.OBJECT_STORAGE, "iam-policy/https", [443], "identity_trust"),
        (AssetType.IAM, AssetType.SECRETS_MANAGER, "iam-policy/https", [443], "identity_trust"),
        (AssetType.EDR, AssetType.SIEM, "tls", [1514, 443], "network"),
        (AssetType.WAF, AssetType.SIEM, "syslog", [514], "network"),
        (AssetType.KUBERNETES, AssetType.SIEM, "https", [1514], "network"),
        (AssetType.WEB_APP, AssetType.SIEM, "https", [1514], "network"),
        (AssetType.ACTIVE_DIRECTORY, AssetType.SIEM, "syslog", [514], "network"),
    ]
    for src_t, dst_t, proto, ports, etype in tier_pairs:
        if src_t in by_type and dst_t in by_type:
            edges.append(
                InfraEdge(
                    source=by_type[src_t],
                    target=by_type[dst_t],
                    protocol=proto,
                    edge_type=etype,
                    allowed_ports=ports,
                )
            )

    # Mark primary crown-jewel assets when criticality is unset
    _cj_types = (
        AssetType.DATABASE,
        AssetType.SECRETS_MANAGER,
        AssetType.IDP_SSO,
        AssetType.ACTIVE_DIRECTORY,
        AssetType.DATA_WAREHOUSE,
        AssetType.IAM,
    )
    for c in components:
        if c.type in _cj_types and not c.criticality:
            c.criticality = "tier0_crown_jewel"

    # Extract CVEs, misconfigurations, and crown jewel hints from NL text
    cves = sorted({m.group(0).upper() for m in re.finditer(r"\bCVE-\d{4}-\d{4,7}\b", text, re.IGNORECASE)})
    if cves:
        vuln_targets = [
            c for c in components
            if c.type in (AssetType.WEB_APP, AssetType.API_GATEWAY, AssetType.KUBERNETES, AssetType.VM_SERVER, AssetType.DATABASE)
        ] or components[:1]
        if vuln_targets:
            for cve in cves:
                if cve not in vuln_targets[0].vulnerabilities:
                    vuln_targets[0].vulnerabilities.append(cve)

    compact_low = lowered.replace("_", "").replace("-", "").replace(" ", "")
    if "imdsv1" in compact_low:
        for c in components:
            if c.type in (AssetType.KUBERNETES, AssetType.VM_SERVER, AssetType.WEB_APP, AssetType.MICROSERVICE):
                c.metadata["imds_v1"] = True
                if "imds_v1" not in c.vulnerabilities:
                    c.vulnerabilities.append("imds_v1")
    if re.search(r"(?:no|without|disabled|미적용|없는|해제)\s*mfa|mfa\s*(?:disabled|off|없|미적용|비활성)", lowered):
        for c in components:
            if c.type in (AssetType.IDP_SSO, AssetType.VPN, AssetType.IAM):
                c.metadata["mfa_enforced"] = False
                if "mfa_disabled" not in c.vulnerabilities:
                    c.vulnerabilities.append("mfa_disabled")
    if re.search(r"ssh\s*(?:password|패스워드|비밀번호)\s*(?:auth|인증|허용|enabled)?", lowered):
        for c in components:
            if c.type in (AssetType.BASTION, AssetType.VM_SERVER):
                c.metadata["ssh_password_auth"] = True
                if "ssh_password_auth" not in c.vulnerabilities:
                    c.vulnerabilities.append("ssh_password_auth")
    if re.search(r"(?:public|퍼블릭|공개)\s*(?:s3|bucket|버킷|스토리지)", lowered):
        for c in components:
            if c.type == AssetType.OBJECT_STORAGE:
                c.exposure = "public"
                c.metadata["public_bucket"] = True
                if "public_bucket" not in c.vulnerabilities:
                    c.vulnerabilities.append("public_bucket")
    if any(k in lowered for k in ("crown jewel", "핵심 자산", "tier0", "tier-0")):
        for c in components:
            if c.type in (AssetType.DATABASE, AssetType.DATA_WAREHOUSE, AssetType.SECRETS_MANAGER, AssetType.IDP_SSO, AssetType.OBJECT_STORAGE):
                c.criticality = "tier0_crown_jewel"

    envs: list[str] = []
    if any(k in lowered for k in ("prod", "production", "운영")):
        envs.append("prod")
    if any(k in lowered for k in ("staging", "stg", "스테이징")):
        envs.append("staging")
    if any(k in lowered for k in ("dev", "development", "개발")):
        envs.append("dev")

    if any(k in lowered for k in ("read replica", "read-replica", "replica", "리드 레플리카", "레플리카")):
        primary_db = next((c for c in components if c.type == AssetType.DATABASE), None)
        if primary_db is not None and not any(c.id == "read_replica_db" for c in components):
            replica = InfraComponent(
                id="read_replica_db",
                name="Read Replica Database",
                type=AssetType.DATABASE,
                zone=NetworkZone.DATA,
                vendor=primary_db.vendor,
                exposure="restricted",
                criticality=primary_db.criticality,
            )
            components.append(replica)
            edges.append(
                InfraEdge(
                    source=primary_db.id,
                    target=replica.id,
                    protocol="tcp/5432",
                    allowed_ports=[5432],
                    description="Database replication stream",
                )
            )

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
        environments=envs,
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


def _audit_topology_quality(spec: ArchitectureSpec) -> list[str]:
    """Identify structural realism gaps worth 1-shot LLM architecture refinement."""
    gaps: list[str] = []
    by_type: dict[AssetType, list[InfraComponent]] = {}
    for c in spec.components:
        by_type.setdefault(c.type, []).append(c)

    if by_type.get(AssetType.LOAD_BALANCER) and by_type.get(AssetType.API_GATEWAY):
        lb_ids = {c.id for c in by_type[AssetType.LOAD_BALANCER]}
        gw_ids = {c.id for c in by_type[AssetType.API_GATEWAY]}
        if any(
            (e.source in lb_ids and e.target in gw_ids) or (e.source in gw_ids and e.target in lb_ids)
            for e in spec.edges
        ):
            gaps.append("Redundant back-to-back DMZ proxy hop (load_balancer <-> api_gateway); merge or justify distinct roles.")

    for siem in by_type.get(AssetType.SIEM, []):
        if not any(e.target == siem.id for e in spec.edges):
            gaps.append(f"SIEM '{siem.id}' has zero incoming log-ingestion edges.")

    trust_edges = [e for e in spec.edges if e.edge_type == "identity_trust"]
    if by_type.get(AssetType.IAM) and (
        by_type.get(AssetType.KUBERNETES)
        or by_type.get(AssetType.IDP_SSO)
        or by_type.get(AssetType.CICD)
        or by_type.get(AssetType.SERVERLESS)
    ):
        if not any(e.target in {c.id for c in by_type[AssetType.IAM]} for e in trust_edges):
            gaps.append("Missing 'identity_trust' edge (IRSA/OIDC/SAML) targeting Cloud IAM.")
    if by_type.get(AssetType.WORKSTATION) and by_type.get(AssetType.ACTIVE_DIRECTORY):
        ws_ids = {c.id for c in by_type[AssetType.WORKSTATION]}
        ad_ids = {c.id for c in by_type[AssetType.ACTIVE_DIRECTORY]}
        if not any(e.source in ws_ids and e.target in ad_ids for e in trust_edges):
            gaps.append("Missing 'identity_trust' Kerberos/LDAP edge from workstation to Active Directory.")

    if by_type.get(AssetType.KUBERNETES) and by_type.get(AssetType.WEB_APP):
        desc_blob = f"{spec.description} " + " ".join(c.name for c in by_type[AssetType.WEB_APP])
        if not re.search(r"(?<![a-z0-9])(?:legacy|separate|vm|ec2)(?![a-z0-9])|레거시|별도", desc_blob.lower()):
            gaps.append("Overlapping standalone 'web_app' alongside 'kubernetes' without legacy/separate rationale.")

    from archsim.security.threat_model import analyze_topology_threat_model

    tm = analyze_topology_threat_model(spec)
    if tm["unmediated_crossings_count"] > 0:
        gaps.append(
            f"DFD Trust Boundary violation: {tm['unmediated_crossings_count']} unmediated multi-tier crossing(s) lacking PEP/PDP mediation."
        )
    return gaps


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
        prev_json = json.dumps(
            {
                "name": spec.name,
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
            },
            ensure_ascii=False,
        )
        repair_prompt = (
            f"Original infrastructure request:\n{text}\n\n"
            f"Your previous JSON output:\n{prev_json}\n\n"
            f"It violated these formal invariants:\n{err_summary}\n"
            f"Never create forbidden edges ({forbidden_hint}) and strictly omit any asset explicitly excluded.\n"
            "Return ONLY the corrected full JSON object."
        )
        try:
            cand_spec = parse_natural_language_with_llm(repair_prompt, client, name=name, exclusion_prompt=text)
            cand_rep = verify_topology(cand_spec, user_prompt=text)
            is_better = (
                (cand_rep.passed and not report.passed)
                or (len(cand_rep.errors) < len(report.errors))
                or (len(cand_rep.errors) == len(report.errors) and len(cand_rep.warnings) < len(report.warnings))
            )
            if len(cand_spec.components) >= 1 and is_better:
                spec = cand_spec
        except (LLMError, ValueError, TypeError) as exc:
            if not allow_fallback:
                raise
            spec.warnings.append(f"LLM 1-shot topology repair failed ({exc}); applying deterministic repair.")
    elif report.passed and client is not None and repair_attempts == 0:
        quality_gaps = _audit_topology_quality(spec)
        warn_trigger = any(w.code in ("T-INV-3", "T-INV-5", "T-INV-7") for w in report.warnings)
        critical_gap = any("DFD Trust Boundary" in g or "SIEM" in g for g in quality_gaps)
        if len(quality_gaps) >= 2 or critical_gap or warn_trigger:
            warn_notes = [f"[{w.code}] {w.target}: {w.message}" for w in report.warnings[:4]]
            gap_lines = "; ".join([*quality_gaps[:4], *warn_notes])
            prev_json = json.dumps(
                {
                    "name": spec.name,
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
                },
                ensure_ascii=False,
            )
            refine_prompt = (
                f"Original infrastructure request:\n{text}\n\n"
                f"Your previous valid topology JSON:\n{prev_json}\n\n"
                f"Architectural quality gaps to fix:\n{gap_lines}\n"
                "Fix these gaps while keeping all requested components and valid zones. Return ONLY full JSON."
            )
            try:
                cand_spec = parse_natural_language_with_llm(refine_prompt, client, name=name, exclusion_prompt=text)
                cand_rep = verify_topology(cand_spec, user_prompt=text)
                cand_gaps = _audit_topology_quality(cand_spec)
                if len(cand_spec.components) >= 2 and cand_rep.passed and (
                    len(cand_gaps) < len(quality_gaps)
                    or (len(cand_gaps) == len(quality_gaps) and len(cand_rep.warnings) < len(report.warnings))
                ):
                    spec = cand_spec
                    repair_attempts = 1
            except (LLMError, ValueError, TypeError):
                pass

    spec, det_repairs = repair_topology_deterministic(spec, user_prompt=text)
    final_report = verify_topology(spec, user_prompt=text)
    final_report.repairs = det_repairs
    final_report.repair_attempts = repair_attempts
    return spec, final_report



from archsim.parsers.blueprints import (  # noqa: E402, F401
    _PRIORITY_LAB_FLAGS,
    TOPOLOGY_BLUEPRINTS,
    _cap_vulnerabilities,
    _vuln_priority,
    apply_cloud_and_solutions_overrides,
    apply_security_posture,
    apply_topology_generation_options,
    merge_missing_blueprint_anchors,
)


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
