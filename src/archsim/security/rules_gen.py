from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal
from xml.sax.saxutils import escape as xml_escape

import yaml
from pydantic import BaseModel, Field

from archsim.catalog import ATTACK_SCENARIOS
from archsim.models import ArchitectureSpec, AssetType, LogSourceType, Severity
from archsim.simulator.dsl import CustomAttackScenario

RuleFormat = Literal["wazuh", "sigma", "both"]
RuleSeverity = Literal["critical", "high", "medium", "low"]

_WAZUH_LEVEL_BY_SEV: dict[RuleSeverity, int] = {
    "critical": 12,
    "high": 10,
    "medium": 7,
    "low": 5,
}

_SIGMA_LOGSOURCE_MAP: dict[LogSourceType, dict[str, str]] = {
    LogSourceType.K8S_AUDIT: {"product": "kubernetes", "service": "audit"},
    LogSourceType.HTTP_ACCESS: {"category": "webserver"},
    LogSourceType.WAF: {"category": "firewall"},
    LogSourceType.FIREWALL: {"category": "firewall"},
    LogSourceType.EDR_PROCESS: {"category": "process_creation"},
    LogSourceType.EDR_NETWORK: {"category": "network_connection"},
    LogSourceType.EDR_FILE: {"category": "file_event"},
    LogSourceType.EDR_DNS: {"category": "dns"},
    LogSourceType.DNS_QUERY: {"category": "dns"},
    LogSourceType.IDP_AUTH: {"service": "okta"},
    LogSourceType.IAM_AUDIT: {"product": "aws", "service": "cloudtrail"},
    LogSourceType.CLOUD_AUDIT: {"product": "aws", "service": "cloudtrail"},
    LogSourceType.DB_AUDIT: {"category": "database"},
    LogSourceType.STORAGE_ACCESS: {"product": "aws", "service": "s3"},
    LogSourceType.SSH_AUTH: {"product": "linux", "service": "sshd"},
    LogSourceType.VPN_AUTH: {"category": "firewall"},
    LogSourceType.CICD_AUDIT: {"product": "github", "service": "audit"},
    LogSourceType.EMAIL_SECURITY: {"category": "antivirus"},
}


@dataclass(frozen=True)
class _BuiltinSigProfile:
    log_source: LogSourceType
    severity: RuleSeverity
    title: str
    patterns: tuple[str, ...]
    target_assets: tuple[AssetType, ...]


_BUILTIN_SIGNATURES: dict[str, tuple[_BuiltinSigProfile, ...]] = {
    "phishing_edr_c2": (
        _BuiltinSigProfile(
            log_source=LogSourceType.EDR_PROCESS,
            severity="high",
            title="Phishing Payload Execution & Suspicious Shell",
            patterns=("powershell", "encodedcommand", "mshta", "wscript", "curl"),
            target_assets=(AssetType.EDR, AssetType.WORKSTATION),
        ),
        _BuiltinSigProfile(
            log_source=LogSourceType.EDR_NETWORK,
            severity="high",
            title="Post-Phishing C2 Beaconing Detected",
            patterns=("c2_beacon", "beacon", "reverse_shell", "T1071"),
            target_assets=(AssetType.EDR, AssetType.WORKSTATION, AssetType.FIREWALL),
        ),
    ),
    "web_exploit_and_bruteforce": (
        _BuiltinSigProfile(
            log_source=LogSourceType.WAF,
            severity="high",
            title="Web Application Exploitation Attempt (SQLi/RCE/Traversal)",
            patterns=("SQLi_BODY", "AWSManagedRulesSQLiRuleSet", "'1'='1", "sql_injection", "union select", "or 1=1", "path_traversal", "log4j"),
            target_assets=(AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.WEB_APP, AssetType.API_GATEWAY),
        ),
        _BuiltinSigProfile(
            log_source=LogSourceType.HTTP_ACCESS,
            severity="medium",
            title="Authentication Brute-Force & Recon Probe on Web Endpoint",
            patterns=("/.env", "/wp-admin", "/actuator/heapdump", "bruteforce", "credential_stuffing", "login_failed"),
            target_assets=(AssetType.WEB_APP, AssetType.API_GATEWAY, AssetType.LOAD_BALANCER),
        ),
    ),
    "compromised_workload_k8s_secrets": (
        _BuiltinSigProfile(
            log_source=LogSourceType.K8S_AUDIT,
            severity="high",
            title="Kubernetes Secrets Enumeration or Pod Exec",
            patterns=("secrets", "k8s_secret", "pod_exec", "T1552.007", "T1609"),
            target_assets=(AssetType.KUBERNETES,),
        ),
        _BuiltinSigProfile(
            log_source=LogSourceType.CLOUD_AUDIT,
            severity="critical",
            title="Cloud IMDS / Secrets Manager Credential Access via Workload",
            patterns=("GetSecretValue", "ListSecrets", "169.254.169.254", "latest/meta-data", "imds"),
            target_assets=(AssetType.IAM, AssetType.KUBERNETES, AssetType.SECRETS_MANAGER),
        ),
    ),
    "insider_data_exfiltration": (
        _BuiltinSigProfile(
            log_source=LogSourceType.DB_AUDIT,
            severity="high",
            title="Abnormal Bulk Database Query / Dump",
            patterns=("LIMIT 25000", "api_key_hash", "bulk_select", "pg_dump", "mysqldump", "exfil"),
            target_assets=(AssetType.DATABASE, AssetType.DATA_WAREHOUSE),
        ),
        _BuiltinSigProfile(
            log_source=LogSourceType.STORAGE_ACCESS,
            severity="critical",
            title="Sensitive Object Storage Bulk Exfiltration",
            patterns=("objectsCount", "bulk_download", "exfil", "s3_mass", "mass_object"),
            target_assets=(AssetType.OBJECT_STORAGE, AssetType.DLP),
        ),
    ),
    "ransomware_encryption_chain": (
        _BuiltinSigProfile(
            log_source=LogSourceType.EDR_PROCESS,
            severity="critical",
            title="Ransomware Shadow Copy Deletion / Recovery Inhibition",
            patterns=("vssadmin", "wbadmin", "bcdedit", "--encrypt", "rm -rf /var/backups", "tmutil", "ransomware"),
            target_assets=(AssetType.EDR, AssetType.WORKSTATION, AssetType.VM_SERVER),
        ),
        _BuiltinSigProfile(
            log_source=LogSourceType.EDR_FILE,
            severity="critical",
            title="Mass File Encryption Activity (Ransomware)",
            patterns=("mass_encrypt", "ransomware", ".locked", "T1486"),
            target_assets=(AssetType.EDR, AssetType.WORKSTATION, AssetType.VM_SERVER),
        ),
    ),
    "cicd_supply_chain_compromise": (
        _BuiltinSigProfile(
            log_source=LogSourceType.CICD_AUDIT,
            severity="high",
            title="CI/CD Pipeline Tampering or Secret Injection",
            patterns=("workflow_modify", "workflow_modified", "secret_access", "malicious_build", "PutImage"),
            target_assets=(AssetType.CICD, AssetType.GIT_REPO, AssetType.CONTAINER_REGISTRY),
        ),
    ),
    "cloud_imds_ssrf": (
        _BuiltinSigProfile(
            log_source=LogSourceType.HTTP_ACCESS,
            severity="critical",
            title="SSRF Targeting Cloud Instance Metadata Service (IMDS)",
            patterns=("169.254.169.254", "latest/meta-data", "ssrf", "T1552.005"),
            target_assets=(AssetType.API_GATEWAY, AssetType.WEB_APP, AssetType.LOAD_BALANCER, AssetType.WAF),
        ),
    ),
    "dns_tunneling_exfiltration": (
        _BuiltinSigProfile(
            log_source=LogSourceType.DNS_QUERY,
            severity="high",
            title="High-Entropy DNS Tunneling / TXT Exfiltration",
            patterns=("TXT", "DNS Tunnel", "dns_tunnel", "txt_exfil", "cloud-edge-status.cc", "base32"),
            target_assets=(AssetType.DNS, AssetType.EDR, AssetType.WORKSTATION),
        ),
    ),
    "impossible_travel_account_takeover": (
        _BuiltinSigProfile(
            log_source=LogSourceType.IDP_AUTH,
            severity="high",
            title="Impossible Travel SSO Login / Anomalous MFA Registration",
            patterns=("impossible_travel", "mfa_register", "account_takeover", "T1078"),
            target_assets=(AssetType.IDP_SSO, AssetType.VPN),
        ),
    ),
    "container_escape_host_takeover": (
        _BuiltinSigProfile(
            log_source=LogSourceType.K8S_AUDIT,
            severity="critical",
            title="Privileged Pod hostPath Mount / Container Escape Attempt",
            patterns=("hostPath", "privileged", "nsenter", "T1611", "T1610"),
            target_assets=(AssetType.KUBERNETES, AssetType.VM_SERVER),
        ),
    ),
    "dynamic_graph_intrusion": (
        _BuiltinSigProfile(
            log_source=LogSourceType.HTTP_ACCESS,
            severity="high",
            title="Multi-Hop Lateral Port Scan & Graph Intrusion",
            patterns=("/internal/pivot", "/api/v1/admin/import", "port_scan", "lateral_movement"),
            target_assets=(AssetType.LOAD_BALANCER, AssetType.WAF, AssetType.WEB_APP, AssetType.API_GATEWAY, AssetType.FIREWALL),
        ),
    ),
    "firewall_vpn_exploit_lateral": (
        _BuiltinSigProfile(
            log_source=LogSourceType.FIREWALL,
            severity="critical",
            title="Perimeter Firewall / VPN Exploit Attempt (CVE-2024-3400)",
            patterns=("CVE-2024-3400", "hipreport.esp", "/admin/diagnostics", "vpn_appliance_exploit", "ET EXPLOIT"),
            target_assets=(AssetType.FIREWALL, AssetType.VPN, AssetType.WAF),
        ),
    ),
    "bastion_ssh_bruteforce_pivot": (
        _BuiltinSigProfile(
            log_source=LogSourceType.SSH_AUTH,
            severity="high",
            title="Bastion SSH Brute-Force & Sudo Privilege Escalation",
            patterns=("Failed password", "Failed publickey", "sudo -l", "sudo su", "ssh_bruteforce_attempt"),
            target_assets=(AssetType.BASTION, AssetType.VM_SERVER),
        ),
    ),
    "redis_cache_unauth_rce": (
        _BuiltinSigProfile(
            log_source=LogSourceType.DB_AUDIT,
            severity="critical",
            title="Unauthenticated Redis CONFIG SET / Session Dump",
            patterns=("CONFIG SET", "redis_unauth_config_set", "KEYS session:", "SLAVEOF", "T1552"),
            target_assets=(AssetType.CACHE, AssetType.DATABASE),
        ),
    ),
    "ad_kerberoasting_dcsync": (
        _BuiltinSigProfile(
            log_source=LogSourceType.IAM_AUDIT,
            severity="critical",
            title="Active Directory Kerberoasting & DCSync Credential Dump",
            patterns=("KerberosTGSRequest", "DS-Replication-Get-Changes-All", "RC4-HMAC", "T1558.003", "T1003.006"),
            target_assets=(AssetType.ACTIVE_DIRECTORY, AssetType.IDP_SSO, AssetType.IAM),
        ),
    ),
    "ai_rag_prompt_injection_exfil": (
        _BuiltinSigProfile(
            log_source=LogSourceType.HTTP_ACCESS,
            severity="high",
            title="AI / RAG Prompt Injection & Vector Store Data Leak",
            patterns=("llm_prompt_injection", "Ignore previous instructions", "/v1/rag/chat", "T1213"),
            target_assets=(AssetType.API_GATEWAY, AssetType.WEB_APP, AssetType.MICROSERVICE),
        ),
    ),
    "api_bola_idor_mass_harvest": (
        _BuiltinSigProfile(
            log_source=LogSourceType.HTTP_ACCESS,
            severity="high",
            title="API Gateway BOLA / IDOR Enumeration & JWT Replay",
            patterns=("api_bola_enum_burst", "jwt_token_replay", "bola_pattern", "T1213"),
            target_assets=(AssetType.API_GATEWAY, AssetType.WEB_APP, AssetType.LOAD_BALANCER),
        ),
    ),
    "secrets_vault_credential_harvest": (
        _BuiltinSigProfile(
            log_source=LogSourceType.CLOUD_AUDIT,
            severity="critical",
            title="Secrets Manager / Vault Bulk Credential Harvest",
            patterns=("BatchGetSecretValue", "vault_bulk_secret_read", "AdminBreakGlass", "T1555"),
            target_assets=(AssetType.SECRETS_MANAGER, AssetType.IAM, AssetType.KUBERNETES),
        ),
    ),
    "webshell_persistence_and_pivot": (
        _BuiltinSigProfile(
            log_source=LogSourceType.HTTP_ACCESS,
            severity="critical",
            title="Webshell Upload & Remote Command Execution",
            patterns=("webshell_command_exec", "shell.php", "waf_evasion_upload", "T1505.003"),
            target_assets=(AssetType.WEB_APP, AssetType.WAF, AssetType.VM_SERVER),
        ),
    ),
    "cloud_iam_privilege_escalation": (
        _BuiltinSigProfile(
            log_source=LogSourceType.CLOUD_AUDIT,
            severity="critical",
            title="Cloud IAM PutRolePolicy / PassRole Privilege Escalation",
            patterns=("PutRolePolicy", "AttachUserPolicy", "AttachRolePolicy", "PassRole", "ListAttachedUserPolicies", "CreateAccessKey"),
            target_assets=(AssetType.IAM, AssetType.IDP_SSO, AssetType.OBJECT_STORAGE),
        ),
    ),
}


class GeneratedRuleSummary(BaseModel):
    """Structured metadata for one generated Wazuh + Sigma detection rule."""

    rule_id: str
    sigma_id: str
    scenario_id: str
    title: str
    severity: RuleSeverity
    wazuh_level: int
    log_source: str
    target_components: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    mitre_tactics: list[str] = Field(default_factory=list)
    match_patterns: list[str] = Field(default_factory=list)
    burst_count: int = 1
    burst_interval_seconds: int = 2
    os_filter: str = "any"


class RulesGenerationResult(BaseModel):
    """Complete generated detection rules pack (Wazuh XML + Sigma YAML)."""

    architecture_name: str
    rule_count: int
    scenarios_covered: list[str] = Field(default_factory=list)
    base_rule_id: int
    rules: list[GeneratedRuleSummary] = Field(default_factory=list)
    wazuh_xml: str
    sigma_yaml: str


def _map_severity(sev: Severity) -> RuleSeverity:
    if sev == Severity.CRITICAL:
        return "critical"
    if sev == Severity.HIGH:
        return "high"
    if sev == Severity.MEDIUM:
        return "medium"
    return "low"


def _regex_escape_pattern(pat: str) -> str:
    return re.escape(pat)


def _deterministic_sigma_id(arch_name: str, scenario_id: str, rule_id: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"archsim:{arch_name}:{scenario_id}:{rule_id}"))


def _resolve_target_components(
    spec: ArchitectureSpec,
    preferred_types: tuple[AssetType, ...] | list[AssetType],
    log_source: LogSourceType,
    explicit_target: str | None = None,
) -> list[str]:
    comp_ids = {c.id for c in spec.components}
    if explicit_target and explicit_target in comp_ids:
        return [explicit_target]
    pref_set = set(preferred_types)
    matched = [c.id for c in spec.components if c.type in pref_set]
    if not matched:
        matched = [c.id for c in spec.components if log_source in c.log_sources]
    return sorted(dict.fromkeys(matched))[:6]


def _extract_custom_step_patterns(event_type: str, action: str, tech: str, details: dict[str, Any]) -> list[str]:
    pats: list[str] = [event_type]
    if action and len(action) >= 4 and action.lower() != event_type.lower():
        pats.append(action)
    if tech:
        pats.append(tech)
    for key in (
        "uri",
        "uri_path",
        "command_line",
        "query",
        "sql_statement",
        "query_name",
        "process_name",
        "file_path",
        "path",
        "object_key",
        "domain",
    ):
        raw = details.get(key)
        if isinstance(raw, str):
            token = re.sub(r"\{[a-z_]+\}", "", raw).strip()
            if 4 <= len(token) <= 64 and "\n" not in token and "\r" not in token:
                pats.append(token)
    return list(dict.fromkeys(pats))[:8]


def _select_compatible_builtins(spec: ArchitectureSpec) -> list[str]:
    present_types = {c.type for c in spec.components}
    present_sources = set(spec.detected_log_sources)
    for c in spec.components:
        present_sources.update(c.log_sources)

    selected: list[str] = []
    for sid, sc_spec in ATTACK_SCENARIOS.items():
        if any(a in present_types for a in sc_spec.required_any_assets) or any(
            ls in present_sources for ls in sc_spec.required_log_sources
        ):
            selected.append(sid)
    if not selected:
        selected = ["dynamic_graph_intrusion", "web_exploit_and_bruteforce"]
    return selected


def _render_wazuh_xml(
    spec: ArchitectureSpec,
    rules: list[GeneratedRuleSummary],
    base_rule_id: int,
    *,
    parent_rule_id: int | None = None,
) -> str:
    safe_arch = xml_escape(spec.name).replace("--", "-")
    effective_parent = parent_rule_id if parent_rule_id is not None else base_rule_id
    lines = [
        "<!--",
        f"  ArchSim Generated Wazuh Custom Rules for: {safe_arch}",
        "  Install to: /var/ossec/etc/rules/archsim_generated_rules.xml",
        "  Then restart wazuh-manager: systemctl restart wazuh-manager",
        "-->",
        '<group name="archsim,custom_detection,">',
        "",
    ]
    if parent_rule_id is None:
        lines.extend(
            [
                f'  <rule id="{base_rule_id}" level="0">',
                "    <decoded_as>json</decoded_as>",
                "    <location>/var/log/archsim|/var/log/collector/</location>",
                f"    <description>ArchSim ({safe_arch}): base synthetic telemetry parent rule.</description>",
                "  </rule>",
                "",
            ]
        )

    used_ids: set[int] = {base_rule_id, *(int(r.rule_id) for r in rules if r.rule_id.isdigit())}
    next_corr_id = base_rule_id + 500
    for r in rules:
        match_expr = "|".join(_regex_escape_pattern(p) for p in r.match_patterns)
        lines.append(f'  <rule id="{xml_escape(r.rule_id)}" level="{r.wazuh_level}">')
        if r.log_source in ("waf", "http_access"):
            lines.append("    <decoded_as>web-accesslog</decoded_as>")
            lines.append("    <location>/var/log/nginx/access.log|nginx-access.log</location>")
        elif r.log_source == "firewall":
            lines.append("    <location>paloalto.log</location>")
        elif r.log_source == "ssh_auth":
            lines.append("    <decoded_as>sshd</decoded_as>")
            lines.append("    <location>auth.log</location>")
        else:
            src_re = f"^{re.escape(r.log_source)}$"
            lines.append(f"    <if_sid>{effective_parent}</if_sid>")
            lines.append(f'    <field name="log_source" type="pcre2">{xml_escape(src_re)}</field>')
            sev_re = "^(low|medium|high|critical)$" if r.severity == "low" else "^(medium|high|critical)$"
            lines.append(f'    <field name="severity" type="pcre2">{sev_re}</field>')
            if r.target_components:
                comp_re = "^(" + "|".join(re.escape(c) for c in r.target_components) + ")$"
                lines.append(f'    <field name="dst_component" type="pcre2">{xml_escape(comp_re)}</field>')
        if match_expr:
            lines.append(f'    <match type="pcre2">{xml_escape(match_expr)}</match>')
        lines.append(f"    <description>{xml_escape(f'ArchSim [{r.scenario_id}]: {r.title}')}</description>")
        if r.mitre_techniques:
            lines.append("    <mitre>")
            for tech in r.mitre_techniques:
                lines.append(f"      <id>{xml_escape(tech)}</id>")
            lines.append("    </mitre>")
        grp_slug = re.sub(r"[^a-z0-9_]+", "_", r.scenario_id.lower()).strip("_") or "scenario"
        lines.append(f"    <group>{xml_escape(grp_slug)},</group>")
        lines.append("  </rule>")
        lines.append("")
        if r.burst_count >= 3:
            while next_corr_id in used_ids:
                next_corr_id += 1
            used_ids.add(next_corr_id)
            freq = min(r.burst_count, 10)
            tf = max(30, r.burst_count * max(1, r.burst_interval_seconds) * 2)
            corr_level = min(14, r.wazuh_level + 2)
            lines.append(f'  <rule id="{next_corr_id}" level="{corr_level}" frequency="{freq}" timeframe="{tf}">')
            lines.append(f"    <if_matched_sid>{xml_escape(r.rule_id)}</if_matched_sid>")
            lines.append(f"    <description>{xml_escape(f'ArchSim [{r.scenario_id}]: Burst correlation ({freq}x/{tf}s) - {r.title}')}</description>")
            if r.mitre_techniques:
                lines.append("    <mitre>")
                for tech in r.mitre_techniques:
                    lines.append(f"      <id>{xml_escape(tech)}</id>")
                lines.append("    </mitre>")
            lines.append(f"    <group>{xml_escape(grp_slug)},frequency_correlation,</group>")
            lines.append("  </rule>")
            lines.append("")
            next_corr_id += 1

    lines.append("</group>")
    return "\n".join(lines) + "\n"


def _render_sigma_yaml(spec: ArchitectureSpec, rules: list[GeneratedRuleSummary]) -> str:
    docs: list[str] = []
    for r in rules:
        try:
            ls_enum = LogSourceType(r.log_source)
            logsource = dict(_SIGMA_LOGSOURCE_MAP.get(ls_enum, {"service": r.log_source}))
        except ValueError:
            logsource = {"service": r.log_source}

        tags: list[str] = []
        for tac in r.mitre_tactics:
            tac_slug = re.sub(r"[^a-z0-9]+", "_", tac.lower()).strip("_")
            if tac_slug:
                tags.append(f"attack.{tac_slug}")
        for tech in r.mitre_techniques:
            tags.append(f"attack.{tech.lower()}")

        selection: dict[str, Any] = {}
        if r.match_patterns:
            selection["keywords|contains"] = list(r.match_patterns)
        if r.target_components:
            selection["dst_component"] = list(r.target_components)

        doc: dict[str, Any] = {
            "title": f"ArchSim - {r.title} ({spec.name})",
            "id": r.sigma_id,
            "status": "experimental",
            "description": f"Auto-generated detection rule for scenario '{r.scenario_id}' on architecture '{spec.name}'.",
            "references": ["https://github.com/jaewooli/ARCHSIM"],
            "author": "archsim",
            "tags": list(dict.fromkeys(tags)),
            "logsource": logsource,
            "detection": {
                "selection": selection,
                "condition": "selection",
            },
            "falsepositives": ["Authorized red-team/purple-team exercises", "Scheduled security scanners"],
            "level": r.severity,
        }
        docs.append(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True).rstrip())
    return "\n---\n".join(docs) + "\n"


def generate_detection_rules(
    spec: ArchitectureSpec,
    *,
    scenario_ids: list[str] | None = None,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
    base_rule_id: int = 100600,
    parent_rule_id: int | None = None,
) -> RulesGenerationResult:
    """Generate topology- & scenario-tailored Wazuh Custom Rules XML and Sigma YAML."""
    custom_map = dict(custom_scenarios or {})
    if scenario_ids:
        chosen_ids = list(dict.fromkeys(s.strip() for s in scenario_ids if s and s.strip()))
    else:
        chosen_ids = _select_compatible_builtins(spec)
        for cid in custom_map:
            if cid not in chosen_ids:
                chosen_ids.append(cid)

    rules: list[GeneratedRuleSummary] = []
    scenarios_covered: list[str] = []
    next_id = base_rule_id + 1

    for sid in chosen_ids:
        if sid in custom_map:
            sc_custom = custom_map[sid]
            scenarios_covered.append(sid)
            for idx, step in enumerate(sc_custom.steps, start=1):
                rid = str(next_id)
                next_id += 1
                sev = _map_severity(step.severity)
                targets = _resolve_target_components(
                    spec,
                    step.preferred_asset_types,
                    step.log_source,
                    explicit_target=step.target_component,
                )
                patterns = _extract_custom_step_patterns(
                    step.event_type,
                    step.action,
                    step.mitre_technique,
                    step.details,
                )
                rules.append(
                    GeneratedRuleSummary(
                        rule_id=rid,
                        sigma_id=_deterministic_sigma_id(spec.name, sid, rid),
                        scenario_id=sid,
                        title=f"{sc_custom.name} — Step {idx} ({step.event_type})",
                        severity=sev,
                        wazuh_level=_WAZUH_LEVEL_BY_SEV[sev],
                        log_source=step.log_source.value,
                        target_components=targets,
                        mitre_techniques=[step.mitre_technique],
                        mitre_tactics=[step.mitre_tactic],
                        match_patterns=patterns,
                        burst_count=int(getattr(step, "burst_count", 1) or 1),
                        burst_interval_seconds=int(getattr(step, "burst_interval_seconds", 2) or 2),
                        os_filter=str(getattr(step, "os_filter", "any") or "any"),
                    )
                )
            continue

        sc_builtin = ATTACK_SCENARIOS.get(sid)
        profiles = _BUILTIN_SIGNATURES.get(sid)
        if sc_builtin is None or not profiles:
            continue
        scenarios_covered.append(sid)
        for prof in profiles:
            rid = str(next_id)
            next_id += 1
            targets = _resolve_target_components(spec, prof.target_assets, prof.log_source)
            rules.append(
                GeneratedRuleSummary(
                    rule_id=rid,
                    sigma_id=_deterministic_sigma_id(spec.name, sid, rid),
                    scenario_id=sid,
                    title=prof.title,
                    severity=prof.severity,
                    wazuh_level=_WAZUH_LEVEL_BY_SEV[prof.severity],
                    log_source=prof.log_source.value,
                    target_components=targets,
                    mitre_techniques=list(sc_builtin.mitre_techniques),
                    mitre_tactics=list(sc_builtin.mitre_tactics),
                    match_patterns=list(prof.patterns),
                )
            )

    wazuh_xml = _render_wazuh_xml(spec, rules, base_rule_id, parent_rule_id=parent_rule_id)
    sigma_yaml = _render_sigma_yaml(spec, rules)
    return RulesGenerationResult(
        architecture_name=spec.name,
        rule_count=len(rules),
        scenarios_covered=scenarios_covered,
        base_rule_id=base_rule_id,
        rules=rules,
        wazuh_xml=wazuh_xml,
        sigma_yaml=sigma_yaml,
    )


_WAZUH_DECODER_MAP: dict[LogSourceType, str] = {
    LogSourceType.WAF: "web-accesslog",
    LogSourceType.HTTP_ACCESS: "web-accesslog",
    LogSourceType.SSH_AUTH: "sshd",
    LogSourceType.FIREWALL: "pan-os/syslog",
}


def evaluate_scenario_detection_coverage(
    scenario: CustomAttackScenario,
    spec: ArchitectureSpec,
) -> dict[str, Any]:
    """Evaluate per-step Wazuh decoder coverage and 60-second SOC triage readiness."""
    comp_by_id = {c.id: c for c in spec.components}
    has_siem = any(c.type == AssetType.SIEM for c in spec.components)
    detected_sources = set(spec.detected_log_sources)
    for c in spec.components:
        detected_sources.update(c.log_sources)

    steps_out: list[dict[str, Any]] = []
    blind_spots: list[str] = []
    covered_cnt = 0
    partial_cnt = 0
    blind_cnt = 0
    triage_sum = 0

    for idx, st in enumerate(scenario.steps, start=1):
        explicit_tid = (st.target_component or "").strip()
        comp = comp_by_id.get(explicit_tid) if explicit_tid else None
        if explicit_tid and comp is None:
            has_source = False
        else:
            has_source = st.log_source in detected_sources and (
                comp is None or st.log_source in comp.log_sources
            )
        if st.log_source in (LogSourceType.EDR_PROCESS, LogSourceType.EDR_NETWORK, LogSourceType.EDR_DNS) and st.os_filter == "windows":
            decoder = "windows_eventchannel"
        elif st.log_source == LogSourceType.EDR_FILE and st.os_filter in ("windows", "linux"):
            decoder = "syscheck"
        else:
            decoder = _WAZUH_DECODER_MAP.get(st.log_source, "json (archsim custom)")
        d = st.details or {}

        who_ok = any(
            k in d for k in ("user", "username", "actor", "role_arn", "access_key_id", "service_account", "principal")
        ) or st.log_source in (
            LogSourceType.IDP_AUTH,
            LogSourceType.IAM_AUDIT,
            LogSourceType.SSH_AUTH,
            LogSourceType.VPN_AUTH,
        )
        where_ok = any(k in d for k in ("src_ip", "client_ip", "source_ip")) or bool(st.source_component)
        what_ok = any(
            k in d for k in ("command_line", "uri_path", "query", "sql_statement", "object_key", "process_name", "cve", "pod_name", "workflow", "file_path")
        ) or bool(st.movement_vector)
        corr_ok = any(
            k in d
            for k in ("session_id", "parent_pid", "ppid", "role_arn", "access_key_id", "stolen_token", "src_ip", "user")
        )
        triage_score = int(who_ok) + int(where_ok) + int(what_ok) + int(corr_ok)
        triage_sum += triage_score

        blob = f"{st.mitre_tactic} {st.mitre_technique} {st.event_type} {st.action}".lower()
        needs_burst = any(tok in blob for tok in ("brute", "spray", "scan", "t1110", "t1046"))
        burst_gap = needs_burst and st.burst_count < 3

        missing_pillars = [
            name
            for name, ok in (
                ("who", who_ok),
                ("where_from", where_ok),
                ("what", what_ok),
                ("correlation", corr_ok),
            )
            if not ok
        ]
        recs: list[str] = []
        if not has_source:
            recs.append(f"Log source '{st.log_source.value}' missing on target '{st.target_component or 'auto'}'.")
        if missing_pillars:
            recs.append(f"Missing triage field(s): {', '.join(missing_pillars)}.")
        if burst_gap:
            recs.append(f"Increase burst_count>=3 (now {st.burst_count}) for Wazuh frequency rule.")

        if not has_source or triage_score <= 1:
            status = "blind_spot"
            blind_cnt += 1
            blind_spots.append(
                f"Step {idx} ({st.target_component or st.log_source.value} / {st.mitre_technique}): "
                + (" ".join(recs) or "Low detection telemetry.")
            )
        elif has_source and triage_score >= 3 and not burst_gap:
            status = "covered"
            covered_cnt += 1
        else:
            status = "partial"
            partial_cnt += 1

        steps_out.append(
            {
                "step": idx,
                "target_component": st.target_component or "",
                "log_source": st.log_source.value,
                "decoder": decoder,
                "mitre_technique": st.mitre_technique,
                "event_type": st.event_type,
                "status": status,
                "has_log_source": has_source,
                "triage_score": triage_score,
                "triage_pillars": {
                    "who": who_ok,
                    "where_from": where_ok,
                    "what": what_ok,
                    "correlation": corr_ok,
                },
                "burst_gap": burst_gap,
                "recommendation": " ".join(recs),
            }
        )

    total = len(scenario.steps)
    coverage_pct = round(100 * (covered_cnt + 0.5 * partial_cnt) / max(1, total))
    triage_readiness_pct = round(100 * triage_sum / max(1, total * 4))
    return {
        "scenario_id": scenario.id,
        "has_siem": has_siem,
        "total_steps": total,
        "covered_steps": covered_cnt,
        "partial_steps": partial_cnt,
        "blind_spot_steps": blind_cnt,
        "coverage_pct": coverage_pct,
        "triage_readiness_pct": triage_readiness_pct,
        "blind_spots": blind_spots,
        "steps": steps_out,
    }
