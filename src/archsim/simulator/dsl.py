"""Custom Attack Scenario DSL (YAML + LLM/offline compiler) with strict MITRE, OS, and protocol guardrails."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

from archsim.catalog import ASSET_CATALOG, AttackScenarioSpec
from archsim.guardrails import (
    LINUX_ONLY_MARKERS,
    MACOS_ONLY_MARKERS,
    UNIX_ONLY_MARKERS,
    WIN_ONLY_MARKERS,
    has_leak_marker,
    is_valid_rfc1035_domain,
)
from archsim.llm import LLMClient, LLMConfig, LLMError, OpenAICompatibleLLMClient
from archsim.models import (
    ActorCategory,
    ArchitectureSpec,
    AssetType,
    LogSourceType,
    Severity,
)

THREAT_CATEGORIES: frozenset[ActorCategory] = frozenset(
    {
        ActorCategory.EXTERNAL_ATTACKER,
        ActorCategory.COMPROMISED_ENDPOINT,
        ActorCategory.INSIDER_THREAT,
        ActorCategory.COMPROMISED_SERVICE,
    }
)

_SCENARIO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
_EVENT_TYPE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
_MITRE_TECH_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _no_crlf(val: str, field_name: str) -> str:
    if "\n" in val or "\r" in val:
        raise ValueError(f"'{field_name}' must not contain newline characters.")
    return val


class CustomScenarioStep(BaseModel):
    """Single step in a custom attack scenario DSL."""

    log_source: LogSourceType
    mitre_tactic: str = Field(..., min_length=1, max_length=64)
    mitre_technique: str
    event_type: str
    action: str = Field(..., min_length=1, max_length=64)
    outcome: Literal["success", "failure", "blocked", "alert"] = "alert"
    severity: Severity = Severity.HIGH
    delay_seconds: int = Field(default=30, ge=0, le=3600)
    target_component: str | None = Field(default=None, max_length=64)
    preferred_asset_types: list[AssetType] = Field(default_factory=list)
    os_filter: Literal["any", "windows", "macos", "linux"] = "any"
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("target_component")
    @classmethod
    def _clean_target_component(cls, val: str | None) -> str | None:
        if val is None:
            return None
        cleaned = _no_crlf(val.strip(), "target_component")
        return cleaned or None

    @field_validator("mitre_tactic", "action")
    @classmethod
    def _clean_short_str(cls, val: str, info: Any) -> str:
        cleaned = _no_crlf(val.strip(), info.field_name)
        if not cleaned:
            raise ValueError(f"'{info.field_name}' must not be empty.")
        return cleaned

    @field_validator("mitre_technique")
    @classmethod
    def _check_technique(cls, val: str) -> str:
        tech = val.strip().upper()
        if not _MITRE_TECH_RE.fullmatch(tech):
            raise ValueError(f"Invalid MITRE ATT&CK technique '{val}'. Expected format Txxxx or Txxxx.xxx.")
        return tech

    @field_validator("event_type")
    @classmethod
    def _check_event_type(cls, val: str) -> str:
        cleaned = val.strip().lower()
        if not _EVENT_TYPE_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid event_type '{val}'. Use lowercase slug characters.")
        return cleaned

    @field_validator("details")
    @classmethod
    def _check_details_primitives(cls, val: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in val.items():
            key = _no_crlf(str(k).strip(), "details_key")
            if not key or len(key) > 64:
                raise ValueError(f"Invalid details key '{k}'.")
            if isinstance(v, (bool, int, float)) or v is None:
                out[key] = v
            elif isinstance(v, str):
                out[key] = _no_crlf(v, f"details.{key}")[:512]
            elif isinstance(v, list):
                cleaned_list: list[Any] = []
                for item in v[:32]:
                    if isinstance(item, str):
                        cleaned_list.append(_no_crlf(item, f"details.{key}[]")[:256])
                    elif isinstance(item, (bool, int, float)):
                        cleaned_list.append(item)
                    else:
                        raise ValueError(f"Unsupported list item type in 'details.{key}'.")
                out[key] = cleaned_list
            else:
                raise ValueError(f"Unsupported value type for 'details.{key}' (must be scalar or list).")
        return out

    @model_validator(mode="after")
    def _check_cross_field_guardrails(self) -> CustomScenarioStep:
        os_fields = ("command_line", "file_path", "process_name", "parent_process")
        if self.log_source.value.startswith("edr_") and self.os_filter == "any":
            all_markers = WIN_ONLY_MARKERS + UNIX_ONLY_MARKERS + MACOS_ONLY_MARKERS + LINUX_ONLY_MARKERS
            for k in os_fields:
                v = str(self.details.get(k, "")).lower()
                if v and any(m in v for m in all_markers):
                    raise ValueError(
                        f"OS-specific marker in '{k}' requires explicit os_filter ('windows', 'macos', or 'linux'), not 'any'."
                    )
        elif self.os_filter in ("macos", "linux"):
            forbidden = WIN_ONLY_MARKERS + (LINUX_ONLY_MARKERS if self.os_filter == "macos" else MACOS_ONLY_MARKERS)
            for k in os_fields:
                v = str(self.details.get(k, "")).lower()
                if v and any(m in v for m in forbidden):
                    raise ValueError(f"Incompatible OS marker in '{k}' for os_filter='{self.os_filter}'.")
        elif self.os_filter == "windows":
            unix_forbidden = UNIX_ONLY_MARKERS + MACOS_ONLY_MARKERS + LINUX_ONLY_MARKERS
            for k in os_fields:
                v = str(self.details.get(k, "")).lower()
                if v and any(m in v for m in unix_forbidden):
                    raise ValueError(f"Unix path marker in '{k}' is incompatible with os_filter='windows'.")

        if self.log_source in (LogSourceType.DNS_QUERY, LogSourceType.EDR_DNS) and "query_name" in self.details:
            qname = str(self.details["query_name"])
            if not is_valid_rfc1035_domain(qname):
                raise ValueError(f"Invalid RFC 1035 query_name '{qname}' in DNS step.")

        if self.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF) and "uri_path" in self.details:
            uri = str(self.details["uri_path"]).strip()
            if not uri.startswith("/") or re.search(r"\s", uri) or ".." in uri:
                raise ValueError(f"Invalid uri_path '{uri}' in HTTP/WAF step.")

        return self


class CustomAttackScenario(BaseModel):
    """User-defined or LLM-compiled MITRE ATT&CK kill chain."""

    id: str
    name: str = Field(..., min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    actor_category: ActorCategory
    required_any_assets: list[AssetType] = Field(default_factory=list)
    steps: list[CustomScenarioStep] = Field(..., min_length=1, max_length=20)

    @field_validator("id")
    @classmethod
    def _check_id(cls, val: str) -> str:
        cleaned = val.strip().lower()
        if not _SCENARIO_ID_RE.fullmatch(cleaned):
            raise ValueError(f"Invalid scenario id '{val}'. Expected lowercase slug (2..48 chars).")
        return cleaned

    @field_validator("name", "description")
    @classmethod
    def _check_text(cls, val: str, info: Any) -> str:
        return _no_crlf(val.strip(), info.field_name)

    @field_validator("actor_category")
    @classmethod
    def _check_threat_category(cls, val: ActorCategory) -> ActorCategory:
        if val not in THREAT_CATEGORIES:
            allowed = ", ".join(sorted(c.value for c in THREAT_CATEGORIES))
            raise ValueError(f"actor_category '{val.value}' must be a threat category ({allowed}).")
        return val

    def to_attack_scenario_spec(self) -> AttackScenarioSpec:
        """Convert DSL model to catalog AttackScenarioSpec for predictor rules."""
        req_assets: list[AssetType] = list(dict.fromkeys(self.required_any_assets))
        if not req_assets:
            for st in self.steps:
                for asset in st.preferred_asset_types:
                    if asset not in req_assets:
                        req_assets.append(asset)
        if not req_assets:
            step_sources = {st.log_source for st in self.steps}
            for asset, meta in ASSET_CATALOG.items():
                if any(ls in step_sources for ls in meta.log_sources):
                    req_assets.append(asset)

        tactics = tuple(dict.fromkeys(st.mitre_tactic for st in self.steps))
        techniques = tuple(dict.fromkeys(st.mitre_technique for st in self.steps))
        sources = tuple(dict.fromkeys(st.log_source for st in self.steps))
        return AttackScenarioSpec(
            id=self.id,
            name=self.name,
            description=self.description or self.name,
            actor_category=self.actor_category,
            mitre_tactics=tactics,
            mitre_techniques=techniques,
            required_any_assets=tuple(req_assets),
            required_log_sources=sources,
        )


def _extract_raw_scenario_items(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        if "scenarios" in data and isinstance(data["scenarios"], list):
            items = data["scenarios"]
        elif "id" in data and "steps" in data:
            items = [data]
        else:
            raise ValueError("Custom scenario YAML must contain 'scenarios' list or top-level 'id' + 'steps'.")
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("Custom scenario YAML must parse to a mapping or list of scenarios.")

    if not items:
        raise ValueError("Custom scenario YAML contains no scenarios.")
    if any(not isinstance(it, dict) for it in items):
        raise ValueError("Each custom scenario entry must be a YAML mapping.")
    return items


def load_custom_scenarios_yaml(text: str) -> dict[str, CustomAttackScenario]:
    """Strictly parse and validate one or more custom scenarios from single or multi-document YAML text."""
    try:
        docs = [doc for doc in yaml.safe_load_all(text) if doc is not None]
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid custom scenario YAML: {exc}") from exc

    if not docs:
        raise ValueError("Custom scenario YAML contains no scenarios.")

    items: list[dict[str, Any]] = []
    for doc in docs:
        items.extend(_extract_raw_scenario_items(doc))

    scenarios: dict[str, CustomAttackScenario] = {}
    for item in items:
        try:
            sc = CustomAttackScenario.model_validate(item)
        except ValidationError as exc:
            raise ValueError(f"Invalid custom scenario DSL: {exc}") from exc
        if sc.id in scenarios:
            raise ValueError(f"Duplicate custom scenario id '{sc.id}'.")
        scenarios[sc.id] = sc
    return scenarios


def load_custom_scenarios_path(path: Path | str) -> dict[str, CustomAttackScenario]:
    """Load and validate custom scenarios from a YAML file."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"Custom scenario file not found: {p}")
    return load_custom_scenarios_yaml(p.read_text(encoding="utf-8"))


def _slug_id(prompt: str) -> str:
    ascii_slug = re.sub(r"[^a-z0-9]+", "_", prompt.lower()).strip("_")[:40]
    if len(ascii_slug) >= 4 and _SCENARIO_ID_RE.fullmatch(ascii_slug):
        return ascii_slug
    return "custom_attack_chain"


def build_fallback_custom_scenario(prompt: str, spec: ArchitectureSpec) -> CustomAttackScenario:
    """Deterministically compile a realistic CustomAttackScenario from NL prompt & architecture assets."""
    low = prompt.lower()
    detected = set(spec.detected_log_sources)
    sc_id = _slug_id(prompt)
    if sc_id == "custom_attack_chain":
        if any(k in low for k in ("kms", "암호키", "키 비활성", "secret", "vault")):
            sc_id = "custom_kms_secret_tamper"
        elif any(k in low for k in ("k8s", "kubernetes", "pod", "컨테이너", "쿠버네티스")):
            sc_id = "custom_k8s_workload_abuse"
        elif any(k in low for k in ("s3", "bucket", "storage", "스토리지", "버킷")):
            sc_id = "custom_s3_data_exfil"
        elif any(k in low for k in ("db", "sql", "database", "데이터베이스")):
            sc_id = "custom_db_exfil_chain"
        elif any(k in low for k in ("dns", "tunnel", "터널")):
            sc_id = "custom_dns_tunnel_chain"

    steps: list[CustomScenarioStep] = []
    explicit_insider = any(k in low for k in ("insider", "내부자", "퇴사자"))
    explicit_service = any(k in low for k in ("kms", "iam", "k8s", "kubernetes", "pod", "role", "secret", "vault", "권한", "컨테이너", "쿠버네티스", "키"))
    explicit_external = any(k in low for k in ("web", "waf", "http", "api", "ssrf", "웹", "브루트", "외부"))

    actor_cat = ActorCategory.INSIDER_THREAT
    if not explicit_insider:
        if explicit_external and (LogSourceType.HTTP_ACCESS in detected or LogSourceType.WAF in detected):
            actor_cat = ActorCategory.EXTERNAL_ATTACKER
        elif explicit_service and any(
            s in detected for s in (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT, LogSourceType.K8S_AUDIT)
        ):
            actor_cat = ActorCategory.COMPROMISED_SERVICE

    # Strictly ordered by MITRE ATT&CK kill-chain phase:
    # 1. Initial Access
    will_pivot_inward = any(
        k in low for k in ("k8s", "kubernetes", "pod", "컨테이너", "쿠버네티스", "kms", "iam", "권한", "role", "secret", "vault", "키", "s3", "bucket", "storage", "스토리지", "버킷", "db", "sql", "database", "데이터베이스", "유출", "exfil")
    )
    if any(k in low for k in ("web", "waf", "http", "api", "ssrf", "웹", "브루트", "탈취", "외부")) and (
        LogSourceType.HTTP_ACCESS in detected or LogSourceType.WAF in detected
    ):
        http_src = LogSourceType.WAF if LogSourceType.WAF in detected else LogSourceType.HTTP_ACCESS
        if http_src == LogSourceType.WAF:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.WAF,
                    mitre_tactic="Initial Access",
                    mitre_technique="T1190",
                    event_type="custom_api_exploit",
                    action="block" if not will_pivot_inward else "allow",
                    outcome="blocked" if not will_pivot_inward else "alert",
                    severity=Severity.HIGH,
                    delay_seconds=0,
                    preferred_asset_types=[AssetType.WAF, AssetType.CDN],
                    details={"http_method": "POST", "uri_path": "/api/v1/export", "status_code": 403 if not will_pivot_inward else 200},
                )
            )
            if will_pivot_inward and LogSourceType.HTTP_ACCESS in detected:
                steps.append(
                    CustomScenarioStep(
                        log_source=LogSourceType.HTTP_ACCESS,
                        mitre_tactic="Initial Access",
                        mitre_technique="T1190",
                        event_type="custom_app_exploit",
                        action="post",
                        outcome="alert",
                        severity=Severity.HIGH,
                        delay_seconds=25,
                        preferred_asset_types=[AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP],
                        details={"http_method": "POST", "uri_path": "/api/v1/export", "status_code": 200},
                    )
                )
        else:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.HTTP_ACCESS,
                    mitre_tactic="Initial Access",
                    mitre_technique="T1190",
                    event_type="custom_api_exploit",
                    action="post",
                    outcome="alert",
                    severity=Severity.HIGH,
                    delay_seconds=0,
                    preferred_asset_types=[AssetType.API_GATEWAY, AssetType.LOAD_BALANCER, AssetType.WEB_APP],
                    details={"http_method": "POST", "uri_path": "/api/v1/export", "status_code": 200},
                )
            )

    # 2. Execution / Privilege Escalation
    if any(k in low for k in ("k8s", "kubernetes", "pod", "컨테이너", "쿠버네티스")) and LogSourceType.K8S_AUDIT in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.K8S_AUDIT,
                mitre_tactic="Execution",
                mitre_technique="T1609",
                event_type="k8s_custom_exec",
                action="create:pods/exec",
                severity=Severity.HIGH,
                delay_seconds=30,
                preferred_asset_types=[AssetType.KUBERNETES],
                details={"verb": "create", "resource": "pods/exec", "namespace": "{namespace}", "pod": "{service}-pod"},
            )
        )

    if any(k in low for k in ("kms", "iam", "권한", "role", "secret", "vault", "키")) and LogSourceType.IAM_AUDIT in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.IAM_AUDIT,
                mitre_tactic="Privilege Escalation",
                mitre_technique="T1098",
                event_type="iam_policy_tamper",
                action="iam:PutRolePolicy",
                severity=Severity.HIGH,
                delay_seconds=30,
                preferred_asset_types=[AssetType.IAM, AssetType.SECRETS_MANAGER],
                details={"target_role": "{service}-role", "policy_name": "InlineAdminAccess", "region": "ap-northeast-2"},
            )
        )

    # 3. Collection
    if any(k in low for k in ("s3", "bucket", "storage", "스토리지", "버킷", "유출", "exfil")) and LogSourceType.STORAGE_ACCESS in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.STORAGE_ACCESS,
                mitre_tactic="Collection",
                mitre_technique="T1530",
                event_type="storage_bulk_extract",
                action="GetObject",
                severity=Severity.HIGH,
                delay_seconds=50,
                preferred_asset_types=[AssetType.OBJECT_STORAGE],
                details={"bucket": "{bucket}", "objects_downloaded": 250, "bytes_transferred": 512000000},
            )
        )

    if any(k in low for k in ("db", "sql", "database", "데이터베이스", "유출", "exfil")) and LogSourceType.DB_AUDIT in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.DB_AUDIT,
                mitre_tactic="Collection",
                mitre_technique="T1530",
                event_type="custom_db_bulk_read",
                action="select",
                severity=Severity.HIGH,
                delay_seconds=45,
                preferred_asset_types=[AssetType.DATABASE, AssetType.DATA_WAREHOUSE],
                details={"database": "{db_name}", "sql_statement": "SELECT * FROM audit_records LIMIT 50000;", "rows_returned": 50000},
            )
        )

    # 4. Command and Control / Exfiltration over DNS
    if any(k in low for k in ("dns", "tunnel", "터널")) and (
        LogSourceType.DNS_QUERY in detected or LogSourceType.EDR_DNS in detected
    ):
        dns_src = LogSourceType.DNS_QUERY if LogSourceType.DNS_QUERY in detected else LogSourceType.EDR_DNS
        steps.append(
            CustomScenarioStep(
                log_source=dns_src,
                mitre_tactic="Command and Control",
                mitre_technique="T1071.004",
                event_type="dns_tunneling_c2",
                action="query",
                severity=Severity.HIGH,
                delay_seconds=40,
                preferred_asset_types=[AssetType.DNS, AssetType.EDR, AssetType.WORKSTATION],
                details={"query_name": "c2-exfil.{domain}", "query_type": "TXT", "rcode": "NOERROR"},
            )
        )

    # 5. Impact
    if any(k in low for k in ("kms", "iam", "권한", "role", "secret", "vault", "키")) and LogSourceType.CLOUD_AUDIT in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.CLOUD_AUDIT,
                mitre_tactic="Impact",
                mitre_technique="T1485",
                event_type="kms_key_disable",
                action="kms:DisableKey",
                severity=Severity.CRITICAL,
                delay_seconds=45,
                preferred_asset_types=[AssetType.SECRETS_MANAGER, AssetType.KUBERNETES, AssetType.IAM],
                details={"api_operation": "kms:DisableKey", "key_id": "alias/{service}-data-key", "region": "ap-northeast-2"},
            )
        )

    if not steps:
        # Generic fallback grounded in first available architecture log source
        first_src = next(iter(spec.detected_log_sources), LogSourceType.HTTP_ACCESS)
        steps.append(
            CustomScenarioStep(
                log_source=first_src,
                mitre_tactic="Discovery",
                mitre_technique="T1087",
                event_type="custom_recon_activity",
                action="probe",
                severity=Severity.MEDIUM,
                delay_seconds=0,
                details={"summary": "architecture_targeted_probe", "domain": "{domain}"},
            )
        )

    # Ensure external_attacker always enters through an exposed perimeter asset when one exists
    if actor_cat == ActorCategory.EXTERNAL_ATTACKER and steps:
        first_comp_types = {c.type for c in spec.components if steps[0].log_source in c.log_sources}
        public_types = {AssetType.WAF, AssetType.CDN, AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP, AssetType.IDP_SSO, AssetType.VPN, AssetType.EMAIL_GATEWAY}
        if not (first_comp_types & public_types):
            if LogSourceType.IDP_AUTH in detected:
                steps.insert(
                    0,
                    CustomScenarioStep(
                        log_source=LogSourceType.IDP_AUTH,
                        mitre_tactic="Initial Access",
                        mitre_technique="T1078",
                        event_type="custom_stolen_sso_login",
                        action="user_login",
                        outcome="alert",
                        severity=Severity.HIGH,
                        delay_seconds=0,
                        preferred_asset_types=[AssetType.IDP_SSO, AssetType.ACTIVE_DIRECTORY],
                        details={"app_name": "{service}", "mfa_method": "push_fatigue"},
                    ),
                )
            elif LogSourceType.HTTP_ACCESS in detected:
                steps.insert(
                    0,
                    CustomScenarioStep(
                        log_source=LogSourceType.HTTP_ACCESS,
                        mitre_tactic="Initial Access",
                        mitre_technique="T1190",
                        event_type="custom_perimeter_entry",
                        action="post",
                        outcome="alert",
                        severity=Severity.HIGH,
                        delay_seconds=0,
                        preferred_asset_types=[AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP],
                        details={"http_method": "POST", "uri_path": "/api/v1/auth", "status_code": 200},
                    ),
                )

    steps[0].delay_seconds = 0
    for step in steps[1:]:
        if step.delay_seconds < 25:
            step.delay_seconds = 30

    clean_single = re.sub(r"[\r\n]+", " ", re.sub(r"\[Output Language\].*$", "", prompt, flags=re.S)).strip()
    return CustomAttackScenario(
        id=sc_id,
        name=clean_single[:120] or "Custom Attack Scenario",
        description=f"Compiled from prompt: {clean_single[:240]}",
        actor_category=actor_cat,
        steps=steps,
    )


_DSL_SYSTEM_PROMPT = """You compile a natural-language threat description into a strict ArchSim CustomAttackScenario JSON object.
Return a SINGLE JSON object matching this schema:
{
  "id": "lowercase_snake_case",
  "name": "Short Scenario Title",
  "description": "One-sentence description",
  "actor_category": "external_attacker | compromised_endpoint | insider_threat | compromised_service",
  "required_any_assets": ["database", "object_storage"],
  "steps": [
    {
      "target_component": "exact component id from input architecture",
      "log_source": "exact log_source supported by that component",
      "mitre_tactic": "Reconnaissance | Initial Access | Execution | Persistence | Privilege Escalation | Defense Evasion | Credential Access | Discovery | Lateral Movement | Collection | Command and Control | Exfiltration | Impact",
      "mitre_technique": "T1530",
      "event_type": "lowercase_slug",
      "action": "select | GetObject | ecr:PutImage | ...",
      "outcome": "alert | failure | blocked | success",
      "severity": "low | medium | high | critical",
      "delay_seconds": 30,
      "os_filter": "any | windows | macos | linux",
      "details": {"key": "value"}
    }
  ]
}

Strict closed-world & causality rules:
- actor_category MUST be one of external_attacker, compromised_endpoint, insider_threat, compromised_service.
- Every step MUST pick target_component from the provided components list AND a log_source supported by that exact component.
- If actor_category is external_attacker, Step 1 MUST target a public/DMZ entry component (e.g. WAF/CDN before ALB/Web).
- Do NOT advance inward to restricted/internal assets after an outcome='blocked' or 'failure' step unless another valid foothold or credential step succeeded.
- Never place Exfiltration or Impact before establishing access/foothold.
- mitre_technique MUST match Txxxx or Txxxx.xxx.
- You may use placeholders {domain}, {user}, {db_name}, {bucket}, {namespace}, {service} inside string details.
- Never put .exe or C:\\ in steps with os_filter macos/linux, and never emit invalid DNS domains.
Return ONLY raw JSON without markdown fences."""


def _step_has_leak_marker(step: CustomScenarioStep) -> bool:
    if has_leak_marker(step.event_type) or has_leak_marker(step.action):
        return True
    for val in step.details.values():
        if isinstance(val, str) and has_leak_marker(val):
            return True
        if isinstance(val, list) and any(isinstance(item, str) and has_leak_marker(item) for item in val):
            return True
    return False


def _sanitize_llm_scenario_payload(
    raw: Any,
    fallback: CustomAttackScenario,
    allowed_log_sources: set[LogSourceType] | None = None,
    valid_component_ids: set[str] | None = None,
) -> CustomAttackScenario:
    if not isinstance(raw, dict):
        return fallback

    raw_id = str(raw.get("id") or fallback.id).strip().lower()
    sc_id = raw_id if _SCENARIO_ID_RE.fullmatch(raw_id) else _slug_id(raw_id or fallback.id)
    if not _SCENARIO_ID_RE.fullmatch(sc_id) or has_leak_marker(sc_id):
        sc_id = fallback.id

    name_raw = raw.get("name")
    name = (
        name_raw.strip()[:120]
        if isinstance(name_raw, str) and name_raw.strip() and "\n" not in name_raw and not has_leak_marker(name_raw)
        else fallback.name
    )
    desc_raw = raw.get("description")
    desc = (
        desc_raw.strip()[:500]
        if isinstance(desc_raw, str) and "\n" not in desc_raw and not has_leak_marker(desc_raw)
        else fallback.description
    )

    raw_cat = str(raw.get("actor_category") or "").strip()
    try:
        cat = ActorCategory(raw_cat)
        if cat not in THREAT_CATEGORIES:
            cat = fallback.actor_category
    except ValueError:
        cat = fallback.actor_category

    req_assets: list[AssetType] = []
    if isinstance(raw.get("required_any_assets"), list):
        for a in raw["required_any_assets"]:
            try:
                req_assets.append(AssetType(str(a).strip()))
            except ValueError:
                continue

    valid_steps: list[CustomScenarioStep] = []
    if isinstance(raw.get("steps"), list):
        for raw_step in raw["steps"][:20]:
            if not isinstance(raw_step, dict):
                continue
            try:
                step = CustomScenarioStep.model_validate(raw_step)
            except ValidationError:
                continue
            if step.target_component and valid_component_ids is not None and step.target_component not in valid_component_ids:
                step = step.model_copy(update={"target_component": None})
            if allowed_log_sources and step.log_source not in allowed_log_sources:
                continue
            if _step_has_leak_marker(step):
                continue
            valid_steps.append(step)

    if not valid_steps:
        valid_steps = list(fallback.steps)

    return CustomAttackScenario(
        id=sc_id,
        name=name,
        description=desc,
        actor_category=cat,
        required_any_assets=req_assets,
        steps=valid_steps,
    )


def generate_scenario_with_harness(
    prompt: str,
    spec: ArchitectureSpec,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> tuple[CustomAttackScenario, Any]:
    """Compile a CustomAttackScenario with closed-world context, formal verification & 1-shot LLM repair."""
    from archsim.verifier import verify_custom_scenario

    cleaned_prompt = prompt.strip()
    if not cleaned_prompt:
        raise ValueError("Custom scenario prompt must not be empty.")

    fallback = build_fallback_custom_scenario(cleaned_prompt, spec)
    if not use_llm:
        report = verify_custom_scenario(fallback, spec)
        return fallback, report

    client = llm_client
    if client is None:
        try:
            cfg = LLMConfig.from_env()
        except (LLMError, ValueError, TypeError) as exc:
            if allow_fallback:
                return fallback, verify_custom_scenario(fallback, spec)
            raise LLMError(str(exc)) from exc
        if cfg is None:
            if allow_fallback:
                return fallback, verify_custom_scenario(fallback, spec)
            raise LLMError("LLM is disabled or unconfigured (strict_llm=True).")
        client = OpenAICompatibleLLMClient(cfg)

    payload: dict[str, Any] = {
        "prompt": cleaned_prompt,
        "architecture": spec.name,
        "detected_log_sources": [ls.value for ls in spec.detected_log_sources],
        "components": [
            {
                "id": c.id,
                "type": c.type.value,
                "zone": c.zone.value,
                "exposure": c.exposure,
                "log_sources": [ls.value for ls in c.log_sources],
            }
            for c in spec.components[:30]
        ],
        "edges": [
            {"source": e.source, "target": e.target, "protocol": e.protocol}
            for e in spec.edges[:50]
        ],
    }
    valid_ids = {c.id for c in spec.components}
    allowed_sources = set(spec.detected_log_sources)

    try:
        raw = client.complete_json(_DSL_SYSTEM_PROMPT, json.dumps(payload, ensure_ascii=False))
    except LLMError:
        if allow_fallback:
            return fallback, verify_custom_scenario(fallback, spec)
        raise

    scenario = _sanitize_llm_scenario_payload(
        raw,
        fallback,
        allowed_log_sources=allowed_sources,
        valid_component_ids=valid_ids,
    )
    report = verify_custom_scenario(scenario, spec)
    if not report.passed:
        repair_attempts = 1
        err_summary = [{"code": e.code, "target": e.target, "message": e.message} for e in report.errors[:6]]
        repair_payload = {
            **payload,
            "previous_invalid_scenario": scenario.model_dump(mode="json"),
            "invariant_violations": err_summary,
            "instruction": "Fix ONLY the violating steps while staying inside closed-world components/log_sources/edges.",
        }
        try:
            raw_repaired = client.complete_json(_DSL_SYSTEM_PROMPT, json.dumps(repair_payload, ensure_ascii=False))
            repaired_sc = _sanitize_llm_scenario_payload(
                raw_repaired,
                fallback,
                allowed_log_sources=allowed_sources,
                valid_component_ids=valid_ids,
            )
            repaired_rep = verify_custom_scenario(repaired_sc, spec)
            if repaired_rep.passed:
                repaired_rep.repair_attempts = repair_attempts
                repaired_rep.repairs = [
                    f"1-shot LLM repair resolved {len(report.errors)} scenario invariant error(s)"
                ]
                return repaired_sc, repaired_rep
        except LLMError:
            if not allow_fallback:
                raise

        # Deterministic safe fallback when LLM output remains logically invalid
        if not allow_fallback:
            raise LLMError(
                f"LLM scenario failed invariant verification after repair: {report.errors[0].code} ({report.errors[0].message})"
            )
        fb_report = verify_custom_scenario(fallback, spec)
        fb_report.repair_attempts = repair_attempts
        fb_report.repairs = [
            f"Reverted to verified topology-grounded chain after LLM violation(s): {report.errors[0].code}"
        ]
        return fallback, fb_report

    return scenario, report


_MULTI_CANDIDATE_ANGLES: tuple[tuple[str, str], ...] = (
    ("perimeter", "external web/API/edge exploitation into internal workload and data exfiltration"),
    ("identity", "credential theft, SSO/IAM privilege escalation, and sensitive data access"),
    ("endpoint", "phishing or compromised endpoint lateral movement toward critical infrastructure"),
    ("supply_chain", "CI/CD or container/secret compromise leading to workload impact"),
    ("insider", "privileged abuse and stealthy bulk data staging/exfiltration"),
)


def generate_scenarios_best_of_n(
    prompt: str,
    spec: ArchitectureSpec,
    *,
    num_candidates: int = 3,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    lang: str = "en",
) -> tuple[CustomAttackScenario, Any, list[dict[str, Any]]]:
    """Generate N scenario candidates, verify & score each (0-100), and select the highest-scoring one."""
    from archsim.scoring import score_scenario_candidate
    from archsim.verifier import verify_custom_scenario

    n = max(1, min(5, num_candidates))
    cleaned_prompt = prompt.strip()
    if not cleaned_prompt:
        raise ValueError("Scenario prompt must not be empty.")
    lang_hint = ""
    if lang == "ko":
        lang_hint = " [Output Language] Write scenario 'name' and 'description' in Korean (keep 'id', 'mitre_tactic', 'mitre_technique', 'action', and 'log_source' in English)."
    elif lang == "ja":
        lang_hint = " [Output Language] Write scenario 'name' and 'description' in Japanese (keep 'id', 'mitre_tactic', 'mitre_technique', 'action', and 'log_source' in English)."
    llm_prompt = f"{cleaned_prompt}{lang_hint}"

    pool: list[tuple[CustomAttackScenario, Any]] = []
    seen_ids: set[str] = set()

    def _add_candidate(sc: CustomAttackScenario, rep: Any) -> None:
        base_id = sc.id
        idx = 2
        while sc.id in seen_ids:
            sc = sc.model_copy(update={"id": f"{base_id}_{idx}"})
            idx += 1
        seen_ids.add(sc.id)
        pool.append((sc, rep))

    # 1. Primary candidate through the full harness (LLM + 1-shot repair or deterministic)
    primary_sc, primary_rep = generate_scenario_with_harness(
        llm_prompt if use_llm else cleaned_prompt,
        spec,
        llm_client=llm_client,
        use_llm=use_llm,
        allow_fallback=allow_fallback,
    )
    _add_candidate(primary_sc, primary_rep)

    # 2. Additional diverse candidates (if n > 1)
    if n > 1:
        # Try single-call multi-candidate LLM generation if LLM is active
        client = llm_client
        if client is None and use_llm:
            try:
                cfg = LLMConfig.from_env()
                if cfg is not None:
                    client = OpenAICompatibleLLMClient(cfg)
            except LLMError:
                client = None

        if client is not None:
            multi_prompt = (
                f"{_DSL_SYSTEM_PROMPT}\n"
                f"Generate {n - 1} ADDITIONAL distinct, realistic attack scenario variants for the same request "
                "using different MITRE tactics or attack paths. Return ONLY a JSON object: "
                '{"candidates": [<scenario_obj_1>, ...]}.'
            )
            payload = {
                "prompt": llm_prompt,
                "architecture": spec.name,
                "detected_log_sources": [ls.value for ls in spec.detected_log_sources],
                "components": [
                    {
                        "id": c.id,
                        "type": c.type.value,
                        "zone": c.zone.value,
                        "exposure": c.exposure,
                        "log_sources": [ls.value for ls in c.log_sources],
                    }
                    for c in spec.components[:30]
                ],
                "edges": [
                    {"source": e.source, "target": e.target, "protocol": e.protocol}
                    for e in spec.edges[:50]
                ],
            }
            valid_ids = {c.id for c in spec.components}
            allowed_sources = set(spec.detected_log_sources)
            try:
                raw_multi = client.complete_json(multi_prompt, json.dumps(payload, ensure_ascii=False))
                raw_list = raw_multi.get("candidates") if isinstance(raw_multi, dict) else None
                if isinstance(raw_list, list):
                    for idx_m, item in enumerate(raw_list[: n - 1], start=2):
                        if not isinstance(item, dict):
                            continue
                        fb = build_fallback_custom_scenario(f"{cleaned_prompt} ({_MULTI_CANDIDATE_ANGLES[(idx_m - 1) % len(_MULTI_CANDIDATE_ANGLES)][1]})", spec)
                        cand_sc = _sanitize_llm_scenario_payload(
                            item,
                            fb,
                            allowed_log_sources=allowed_sources,
                            valid_component_ids=valid_ids,
                        )
                        _add_candidate(cand_sc, verify_custom_scenario(cand_sc, spec))
            except LLMError:
                if not allow_fallback:
                    raise

        # Top up remaining candidates deterministically only when fallback is allowed
        if allow_fallback:
            angle_idx = 0
            while len(pool) < n and angle_idx < len(_MULTI_CANDIDATE_ANGLES):
                angle_tag, angle_hint = _MULTI_CANDIDATE_ANGLES[angle_idx]
                angle_idx += 1
                variant_sc = build_fallback_custom_scenario(f"{cleaned_prompt} — focus: {angle_hint}", spec)
                variant_sc = variant_sc.model_copy(
                    update={
                        "id": f"{variant_sc.id}_{angle_tag}",
                        "name": f"{variant_sc.name} ({angle_tag})",
                    }
                )
                _add_candidate(variant_sc, verify_custom_scenario(variant_sc, spec))

    # 3. Stage 1 (Hard Gate) + Stage 2 (Normalized Rubric) + Stage 3 (Optional LLM-as-a-Judge)
    from archsim.scoring import apply_llm_judge_to_scores

    scores_by_id = {
        sc.id: score_scenario_candidate(sc, spec, rep, prompt=cleaned_prompt)
        for sc, rep in pool
    }
    judge_inputs = [
        {
            "candidate_id": sc.id,
            "name": sc.name,
            "steps": [
                f"{s.mitre_tactic}/{s.mitre_technique}->{s.target_component or s.log_source.value}:{s.action}"
                for s in sc.steps
            ],
        }
        for sc, _ in pool
    ]
    apply_llm_judge_to_scores(judge_inputs, scores_by_id, spec, llm_client=llm_client, use_llm=use_llm, lang=lang)

    scored = [(sc, rep, scores_by_id[sc.id]) for sc, rep in pool]
    scored.sort(key=lambda item: (item[2].gate_passed, item[2].total), reverse=True)

    best_sc, best_rep, _ = scored[0]
    ranked_payload: list[dict[str, Any]] = []
    for rank, (sc, _rep, sc_score) in enumerate(scored, start=1):
        ranked_payload.append(
            {
                "rank": rank,
                "selected": rank == 1,
                "id": sc.id,
                "name": sc.name,
                "step_count": len(sc.steps),
                "gate_passed": sc_score.gate_passed,
                "disqualified": sc_score.disqualified,
                "score": sc_score.model_dump(mode="json"),
            }
        )
    return best_sc, best_rep, ranked_payload


def generate_custom_scenario_from_prompt(
    prompt: str,
    spec: ArchitectureSpec,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> CustomAttackScenario:
    """Compile a natural-language attack description into a guarded CustomAttackScenario."""
    scenario, _ = generate_scenario_with_harness(
        prompt,
        spec,
        llm_client=llm_client,
        use_llm=use_llm,
        allow_fallback=allow_fallback,
    )
    return scenario
