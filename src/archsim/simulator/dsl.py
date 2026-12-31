from __future__ import annotations

import ipaddress
import json
import re
from concurrent.futures import ThreadPoolExecutor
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
    InfraComponent,
    LogSourceType,
    NetworkZone,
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
    source_component: str | None = Field(default=None, max_length=64)
    movement_type: Literal[
        "initial_access",
        "vertical_escalation",
        "horizontal_lateral",
        "objective_impact",
        "defense_evasion",
    ] | None = None
    movement_vector: str = Field(default="", max_length=180)
    preferred_asset_types: list[AssetType] = Field(default_factory=list)
    os_filter: Literal["any", "windows", "macos", "linux"] = "any"
    requires_facts: list[str] = Field(default_factory=list)
    produces_facts: list[str] = Field(default_factory=list)
    burst_count: int = Field(default=1, ge=1, le=20)
    burst_interval_seconds: int = Field(default=2, ge=1, le=30)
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


THREAT_GROUP_PROFILES: dict[str, dict[str, Any]] = {
    "scattered_spider": {
        "label": "Scattered Spider (SSO MFA Fatigue → Cloud IAM → Data Exfil)",
        "actor_category": ActorCategory.EXTERNAL_ATTACKER,
        "mitre_summary": ["T1110.003", "T1078.004", "T1552", "T1530"],
    },
    "teamtnt": {
        "label": "TeamTNT (Web/K8s RCE → IRSA Token Theft → CloudTrail Tamper)",
        "actor_category": ActorCategory.COMPROMISED_SERVICE,
        "mitre_summary": ["T1190", "T1552.005", "T1078.004", "T1562.008"],
    },
    "lockbit": {
        "label": "LockBit (VPN/Phishing → EDR Discovery → AD/DB Ransomware)",
        "actor_category": ActorCategory.COMPROMISED_ENDPOINT,
        "mitre_summary": ["T1110", "T1059.001", "T1021", "T1486"],
    },
    "lazarus": {
        "label": "Lazarus (Dev Phishing → CI/CD Tamper → Registry Poisoning → K8s)",
        "actor_category": ActorCategory.COMPROMISED_SERVICE,
        "mitre_summary": ["T1566", "T1195.002", "T1610", "T1071"],
    },
}


_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_private_ip(val: str) -> bool:
    """Return True strictly for RFC 1918 private LAN IPs (excludes RFC 5737 doc ranges like 198.51.100.0/24)."""
    try:
        addr = ipaddress.ip_address(val.strip())
        return any(addr in net for net in _RFC1918_NETS)
    except ValueError:
        return False


def _infer_missing_movement_fields(
    steps: list[CustomScenarioStep],
    spec: ArchitectureSpec,
    *,
    actor_category: ActorCategory = ActorCategory.EXTERNAL_ATTACKER,
) -> list[CustomScenarioStep]:
    """Ensure every scenario step explicitly carries movement fields, consistent hop IPs, and a closed Fact-Chain."""
    comp_by_id = {c.id: c for c in spec.components}
    edge_map = {(e.source, e.target): e for e in spec.edges}
    rev_edge_map = {(e.target, e.source): e for e in spec.edges}
    out: list[CustomScenarioStep] = []
    prev_target: str | None = None
    last_internal_ip: str | None = None
    produced_so_far: set[str] = set()
    total_steps = len(steps)

    for idx, st in enumerate(steps):
        dst = st.target_component
        src = st.source_component or (
            prev_target
            if prev_target
            else ("external" if actor_category == ActorCategory.EXTERNAL_ATTACKER else "endpoint")
        )
        mtype = st.movement_type
        if mtype is None:
            if idx == 0:
                mtype = "initial_access"
            elif st.mitre_tactic in ("Exfiltration", "Impact", "Collection"):
                mtype = "objective_impact"
            elif st.mitre_tactic == "Defense Evasion":
                mtype = "defense_evasion"
            elif (prev_target and dst and dst == prev_target) or st.mitre_tactic in (
                "Privilege Escalation",
                "Credential Access",
            ):
                mtype = "vertical_escalation"
            else:
                mtype = "horizontal_lateral"

        vector = (st.movement_vector or "").strip()
        if not vector:
            edge = edge_map.get((src or "", dst or "")) or rev_edge_map.get((src or "", dst or ""))
            d = st.details or {}
            parts: list[str] = []
            if d.get("cve"):
                parts.append(str(d["cve"]))
            if edge is not None:
                port_s = f"/{edge.allowed_ports[0]}" if edge.allowed_ports else ""
                if edge.edge_type == "identity_trust":
                    parts.append(f"Trust({edge.protocol}{port_s})")
                else:
                    parts.append(f"{edge.protocol}{port_s}")
            if d.get("role_arn"):
                parts.append(f"AssumeRole({d['role_arn']})")
            elif d.get("access_key_id"):
                parts.append("Stolen temp credentials")
            elif d.get("command_line"):
                parts.append(str(d["command_line"])[:64])
            elif d.get("uri_path"):
                parts.append(f"{d.get('http_method', 'HTTP')} {d['uri_path']}")
            if not parts:
                parts.append(f"{st.action} ({st.mitre_technique})")
            vector = " via ".join(parts)[:180]

        # Enforce Fact-Chain closure: ensure every required fact is produced by an earlier non-blocked step.
        req_facts = list(dict.fromkeys(f for f in st.requires_facts if f))
        prod_facts = list(dict.fromkeys(f for f in st.produces_facts if f))
        if idx == 0:
            req_facts = []
        else:
            resolved_reqs: list[str] = []
            for fact in req_facts:
                if fact in produced_so_far:
                    resolved_reqs.append(fact)
                    continue
                linked_idx: int | None = None
                for prev_i in range(idx - 1, -1, -1):
                    if out[prev_i].outcome not in ("blocked", "failure"):
                        linked_idx = prev_i
                        break
                if linked_idx is not None:
                    prev_step = out[linked_idx]
                    new_prev_prod = list(dict.fromkeys([*prev_step.produces_facts, fact]))
                    out[linked_idx] = prev_step.model_copy(update={"produces_facts": new_prev_prod})
                    produced_so_far.add(fact)
                    resolved_reqs.append(fact)
            req_facts = resolved_reqs

        if st.outcome not in ("blocked", "failure") and not prod_facts and idx < total_steps - 1:
            d = st.details or {}
            comp = comp_by_id.get(dst or "")
            if d.get("role_arn") or d.get("access_key_id") or (
                comp is not None and comp.type in (AssetType.IAM, AssetType.IDP_SSO)
            ):
                prod_facts = ["temp_cloud_creds"]
            elif st.mitre_tactic == "Credential Access":
                prod_facts = ["stolen_credentials"]
            elif dst:
                prod_facts = [f"foothold_{dst}"]

        if st.outcome not in ("blocked", "failure"):
            produced_so_far.update(prod_facts)

        details = dict(st.details or {})
        details.setdefault("session_id", "{session_id}")
        src_comp = comp_by_id.get(src or "")
        dst_comp = comp_by_id.get(dst or "")
        is_identity_control = src_comp is not None and src_comp.type in (
            AssetType.IAM,
            AssetType.IDP_SSO,
            AssetType.SECRETS_MANAGER,
        )
        if src_comp is not None and (
            (is_identity_control and last_internal_ip is not None)
            or (src_comp.exposure != "public" and src_comp.zone not in (NetworkZone.INTERNET, NetworkZone.DMZ))
        ):
            raw_ip = str(details.get("src_ip") or "").strip()
            if not raw_ip or raw_ip == "{client_ip}" or (not raw_ip.startswith("{") and not _is_private_ip(raw_ip)):
                if is_identity_control and last_internal_ip:
                    chosen_ip = last_internal_ip
                elif last_internal_ip and src_comp.id == prev_target:
                    chosen_ip = last_internal_ip
                elif src_comp.ip_address and _is_private_ip(src_comp.ip_address):
                    chosen_ip = src_comp.ip_address
                else:
                    chosen_ip = last_internal_ip or "10.30.0.10"
                details["src_ip"] = chosen_ip
            if _is_private_ip(str(details["src_ip"])) and not is_identity_control:
                last_internal_ip = str(details["src_ip"])
        else:
            details.setdefault("src_ip", "{client_ip}")

        if (
            dst_comp is not None
            and dst_comp.exposure != "public"
            and dst_comp.zone not in (NetworkZone.INTERNET, NetworkZone.DMZ)
            and dst_comp.type
            not in (
                AssetType.IAM,
                AssetType.IDP_SSO,
                AssetType.SECRETS_MANAGER,
                AssetType.DATABASE,
                AssetType.OBJECT_STORAGE,
            )
            and last_internal_ip is None
        ):
            if (
                src_comp is not None
                and src_comp.type == AssetType.EMAIL_GATEWAY
                and _is_private_ip(str(details.get("src_ip") or ""))
            ):
                last_internal_ip = str(details["src_ip"])
            elif dst_comp.ip_address and _is_private_ip(dst_comp.ip_address):
                last_internal_ip = dst_comp.ip_address

        out.append(
            st.model_copy(
                update={
                    "source_component": src,
                    "movement_type": mtype,
                    "movement_vector": vector,
                    "requires_facts": req_facts,
                    "produces_facts": prod_facts,
                    "details": details,
                }
            )
        )
        if dst and st.outcome not in ("blocked", "failure"):
            prev_target = dst
    return out


def _clean_prompt_one_line(prompt: str, max_len: int = 220) -> str:
    """Strip internal prompt directive lines and collapse newlines for CRLF-safe scenario fields."""
    text = re.sub(
        r"\n?\s*\[(Threat Group Profile|Execution Mode|Target Attack Path|Attacker Profile|Primary Attack Objective|Detail Level|Stealth Style|Output Language)[^\]]*\][^\n]*",
        "",
        prompt or "",
        flags=re.IGNORECASE,
    )
    return re.sub(r"[\r\n]+", " ", text).strip()[:max_len]


def _pick_step_log_source(comp: InfraComponent) -> LogSourceType:
    if comp.log_sources:
        return comp.log_sources[0]
    return LogSourceType.FIREWALL


def build_threat_group_scenario(
    threat_group: str,
    spec: ArchitectureSpec,
    *,
    execution_mode: str = "kill_chain",
    prompt: str = "",
) -> CustomAttackScenario:
    """Build a verified APT-profiled scenario grounded in actual topology assets with Fact-Chaining & bursts."""
    tg = threat_group.strip().lower()
    profile = THREAT_GROUP_PROFILES[tg]

    def _find(pref: list[AssetType], src: LogSourceType) -> tuple[str | None, LogSourceType]:
        for ptype in pref:
            for c in spec.components:
                if c.type == ptype and src in c.log_sources:
                    return c.id, src
        for ptype in pref:
            for c in spec.components:
                if c.type == ptype and c.log_sources:
                    return c.id, c.log_sources[0]
        for c in spec.components:
            if src in c.log_sources:
                return c.id, src
        first = spec.components[0]
        return first.id, _pick_step_log_source(first)

    steps: list[CustomScenarioStep] = []
    if tg == "scattered_spider":
        c1, s1 = _find([AssetType.IDP_SSO, AssetType.VPN, AssetType.WAF], LogSourceType.IDP_AUTH)
        c2, s2 = _find([AssetType.IDP_SSO, AssetType.VPN], LogSourceType.IDP_AUTH)
        c3, s3 = _find([AssetType.IAM, AssetType.SECRETS_MANAGER], LogSourceType.IAM_AUDIT)
        c4, s4 = _find([AssetType.OBJECT_STORAGE, AssetType.DATABASE, AssetType.DATA_WAREHOUSE], LogSourceType.STORAGE_ACCESS)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Credential Access", mitre_technique="T1110.003",
                event_type="mfa_push_fatigue", action="mfa_challenge_denied",
                outcome="failure", severity=Severity.MEDIUM, delay_seconds=0,
                burst_count=6, burst_interval_seconds=2,
                produces_facts=["mfa_fatigue_pressure"],
                details={"src_ip": "{client_ip}", "user": "{user}", "session_id": "{session_id}", "auth_method": "push_mfa"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Initial Access", mitre_technique="T1078.004",
                event_type="sso_mfa_bypass_login", action="sso_login",
                outcome="alert", severity=Severity.HIGH, delay_seconds=20,
                requires_facts=["mfa_fatigue_pressure"], produces_facts=["sso_session"],
                details={"src_ip": "{client_ip}", "user": "{user}", "session_id": "{session_id}", "stolen_token": "{stolen_token}"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Privilege Escalation", mitre_technique="T1098.001",
                event_type="iam_role_assumption", action="sts:AssumeRole",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=35,
                requires_facts=["sso_session"], produces_facts=["temp_aws_creds"],
                details={"session_id": "{session_id}", "access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Exfiltration", mitre_technique="T1530",
                event_type="bulk_cloud_exfiltration", action="GetObject",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=45,
                requires_facts=["temp_aws_creds"],
                details={"session_id": "{session_id}", "access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}", "bucket": "{bucket}"},
            ),
        ]
    elif tg == "teamtnt":
        c1, s1 = _find([AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP], LogSourceType.HTTP_ACCESS)
        c2, s2 = _find([AssetType.KUBERNETES, AssetType.MICROSERVICE], LogSourceType.K8S_AUDIT)
        c3, s3 = _find([AssetType.IAM, AssetType.KUBERNETES], LogSourceType.CLOUD_AUDIT)
        c4, s4 = _find([AssetType.IAM, AssetType.SIEM, AssetType.KUBERNETES], LogSourceType.CLOUD_AUDIT)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Initial Access", mitre_technique="T1190",
                event_type="container_web_rce", action="exploit_rce",
                outcome="success", severity=Severity.HIGH, delay_seconds=0,
                produces_facts=["pod_foothold"],
                details={"src_ip": "{client_ip}", "http_method": "POST", "uri_path": "/api/v1/debug", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Credential Access", mitre_technique="T1552.005",
                event_type="irsa_token_read", action="get:serviceaccount_token",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=25,
                requires_facts=["pod_foothold"], produces_facts=["irsa_jwt"],
                details={"namespace": "{namespace}", "command_line": "cat /var/run/secrets/eks.amazonaws.com/serviceaccount/token", "session_id": "{session_id}", "stolen_token": "{stolen_token}"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Privilege Escalation", mitre_technique="T1078.004",
                event_type="assume_role_web_identity", action="sts:AssumeRoleWithWebIdentity",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=30,
                requires_facts=["irsa_jwt"], produces_facts=["temp_aws_creds"],
                details={"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Defense Evasion", mitre_technique="T1562.008",
                event_type="cloudtrail_stop_logging", action="StopLogging",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=40,
                requires_facts=["temp_aws_creds"],
                details={"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}", "session_id": "{session_id}"},
            ),
        ]
    elif tg == "lockbit":
        c1, s1 = _find([AssetType.VPN, AssetType.IDP_SSO, AssetType.EMAIL_GATEWAY], LogSourceType.VPN_AUTH)
        c2, s2 = _find([AssetType.WORKSTATION, AssetType.EDR], LogSourceType.EDR_PROCESS)
        c3, s3 = _find([AssetType.ACTIVE_DIRECTORY, AssetType.BASTION, AssetType.VM_SERVER], LogSourceType.SSH_AUTH)
        c4, s4 = _find([AssetType.DATABASE, AssetType.OBJECT_STORAGE, AssetType.WORKSTATION], LogSourceType.DB_AUDIT)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Initial Access", mitre_technique="T1110",
                event_type="vpn_credential_spray", action="vpn_auth_attempt",
                outcome="failure", severity=Severity.MEDIUM, delay_seconds=0,
                burst_count=6, burst_interval_seconds=2,
                produces_facts=["vpn_creds_found"],
                details={"src_ip": "{client_ip}", "user": "{user}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Execution", mitre_technique="T1059.001",
                event_type="ransomware_powershell_loader", action="powershell_exec",
                outcome="alert", severity=Severity.HIGH, delay_seconds=30,
                os_filter="windows",
                requires_facts=["vpn_creds_found"], produces_facts=["endpoint_foothold"],
                details={"parent_process": "explorer.exe", "parent_pid": "{parent_pid}", "command_line": "powershell -enc SQBFAFgA -w hidden", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Lateral Movement", mitre_technique="T1021",
                event_type="privileged_lateral_pivot", action="remote_admin_login",
                outcome="alert", severity=Severity.HIGH, delay_seconds=35,
                requires_facts=["endpoint_foothold"], produces_facts=["lateral_access"],
                details={"user": "{user}", "src_ip": "{client_ip}", "session_id": "{session_id}"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Impact", mitre_technique="T1486",
                event_type="data_encryption_impact", action="mass_encrypt_or_drop",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=45,
                requires_facts=["lateral_access"],
                details={"db_name": "{db_name}", "session_id": "{session_id}", "ransom_note": "Restore-My-Files.txt"},
            ),
        ]
    else:  # lazarus
        c1, s1 = _find([AssetType.EMAIL_GATEWAY, AssetType.WORKSTATION], LogSourceType.EMAIL_SECURITY)
        c2, s2 = _find([AssetType.CICD, AssetType.GIT_REPO, AssetType.WORKSTATION, AssetType.BASTION], LogSourceType.CICD_AUDIT)
        c3, s3 = _find([AssetType.CONTAINER_REGISTRY, AssetType.CICD, AssetType.ACTIVE_DIRECTORY, AssetType.VM_SERVER, AssetType.WEB_APP], LogSourceType.CICD_AUDIT)
        c4, s4 = _find([AssetType.KUBERNETES, AssetType.MICROSERVICE, AssetType.DATABASE, AssetType.OBJECT_STORAGE, AssetType.VM_SERVER], LogSourceType.K8S_AUDIT)
        steps = [
            CustomScenarioStep(
                target_component=c1, log_source=s1,
                mitre_tactic="Initial Access", mitre_technique="T1566",
                event_type="developer_spearphish", action="deliver_malicious_link",
                outcome="alert", severity=Severity.HIGH, delay_seconds=0,
                produces_facts=["dev_session"],
                details={"user": "{user}", "session_id": "{session_id}", "subject": "Urgent Repo Access Audit"},
            ),
            CustomScenarioStep(
                target_component=c2, log_source=s2,
                mitre_tactic="Persistence", mitre_technique="T1195.002",
                event_type="cicd_workflow_tamper", action="modify_pipeline_yaml",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=35,
                requires_facts=["dev_session"], produces_facts=["poisoned_pipeline"],
                details={"user": "{user}", "session_id": "{session_id}", "workflow": ".github/workflows/deploy.yml"},
            ),
            CustomScenarioStep(
                target_component=c3, log_source=s3,
                mitre_tactic="Execution", mitre_technique="T1610",
                event_type="malicious_image_push", action="ecr:PutImage",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=30,
                requires_facts=["poisoned_pipeline"], produces_facts=["poisoned_image"],
                details={"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}", "session_id": "{session_id}", "image_tag": "prod-latest"},
            ),
            CustomScenarioStep(
                target_component=c4, log_source=s4,
                mitre_tactic="Command and Control", mitre_technique="T1071",
                event_type="compromised_pod_deploy", action="create:deployment",
                outcome="alert", severity=Severity.CRITICAL, delay_seconds=40,
                requires_facts=["poisoned_image"],
                details={"namespace": "{namespace}", "service": "{service}", "session_id": "{session_id}", "access_key_id": "{temp_access_key}"},
            ),
        ]

    if execution_mode == "atomic":
        # Stratus Red Team style: focus on the highest-signal single TTP step
        atomic_step = steps[min(2, len(steps) - 1)].model_copy(update={"delay_seconds": 0, "requires_facts": []})
        steps = [atomic_step]

    title_suffix = " (Atomic TTP)" if execution_mode == "atomic" else ""
    cleaned_desc = _clean_prompt_one_line(prompt)
    enriched_steps = _infer_missing_movement_fields(steps, spec, actor_category=profile["actor_category"])
    return CustomAttackScenario(
        id=f"apt_{tg}_{execution_mode}",
        name=f"{profile['label']}{title_suffix}",
        description=(cleaned_desc or f"Adversary emulation profile for {tg} grounded in {spec.name}."),
        actor_category=profile["actor_category"],
        steps=enriched_steps,
    )


# Asset-specific hop profiles so build_attack_path_scenario emits authentic TTPs per component type
_ASSET_HOP_PROFILES: dict[AssetType, dict[str, Any]] = {
    AssetType.CDN: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "edge_cache_probe",
        "action": "http_request_anomaly",
        "burst": 3,
        "produces": "edge_bypass",
        "details": {"http_method": "GET", "uri_path": "/api/v1/health"},
    },
    AssetType.WAF: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "waf_bypass_exploit",
        "action": "http_post_bypass",
        "burst": 3,
        "produces": "waf_bypass",
        "details": {"http_method": "POST", "uri_path": "/api/v1/login"},
    },
    AssetType.FIREWALL: {
        "tactic": "Reconnaissance",
        "technique": "T1046",
        "event_type": "perimeter_port_probe",
        "action": "syn_scan_traverse",
        "burst": 4,
        "produces": "perimeter_entry",
        "details": {"bytes_in": 1024},
    },
    AssetType.LOAD_BALANCER: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "alb_forwarded_exploit",
        "action": "http_post",
        "burst": 2,
        "produces": "app_entry",
        "details": {"http_method": "POST", "uri_path": "/api/v1/proxy"},
    },
    AssetType.API_GATEWAY: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "api_ssrf_exploit",
        "action": "http_post_ssrf",
        "burst": 2,
        "produces": "api_foothold",
        "details": {"http_method": "POST", "uri_path": "/api/v1/fetch"},
    },
    AssetType.WEB_APP: {
        "tactic": "Initial Access",
        "technique": "T1190",
        "event_type": "web_app_exploit",
        "action": "http_rce_request",
        "burst": 1,
        "produces": "web_foothold",
        "details": {"http_method": "POST", "uri_path": "/api/v1/render"},
    },
    AssetType.VPN: {
        "tactic": "Initial Access",
        "technique": "T1078",
        "event_type": "vpn_credential_login",
        "action": "vpn_auth_success",
        "burst": 4,
        "produces": "vpn_session",
        "details": {"user": "{user}", "auth_method": "password"},
    },
    AssetType.EMAIL_GATEWAY: {
        "tactic": "Initial Access",
        "technique": "T1566.001",
        "event_type": "spearphish_delivery",
        "action": "deliver_attachment",
        "burst": 1,
        "produces": "phish_delivered",
        "details": {"user": "{user}", "subject": "Urgent Invoice Review"},
    },
    AssetType.WORKSTATION: {
        "tactic": "Execution",
        "technique": "T1059.001",
        "event_type": "endpoint_script_exec",
        "action": "powershell_exec",
        "burst": 1,
        "os_filter": "windows",
        "produces": "endpoint_foothold",
        "details": {"parent_process": "outlook.exe", "command_line": "powershell -enc SQBFAFgA -w hidden"},
    },
    AssetType.EDR: {
        "tactic": "Defense Evasion",
        "technique": "T1562.001",
        "event_type": "edr_alert_telemetry",
        "action": "suspicious_process_activity",
        "burst": 1,
        "produces": "endpoint_foothold",
        "details": {"user": "{user}"},
    },
    AssetType.KUBERNETES: {
        "tactic": "Execution",
        "technique": "T1609",
        "event_type": "k8s_pod_exec",
        "action": "create:pods/exec",
        "burst": 1,
        "produces": "pod_foothold",
        "details": {"namespace": "{namespace}", "command_line": "cat /var/run/secrets/kubernetes.io/serviceaccount/token"},
    },
    AssetType.MICROSERVICE: {
        "tactic": "Execution",
        "technique": "T1059.004",
        "event_type": "service_shell_exec",
        "action": "exec_command",
        "burst": 1,
        "os_filter": "linux",
        "produces": "service_foothold",
        "details": {"command_line": "/bin/sh -c id"},
    },
    AssetType.SERVERLESS: {
        "tactic": "Execution",
        "technique": "T1648",
        "event_type": "lambda_invoke_abuse",
        "action": "InvokeFunction",
        "burst": 1,
        "produces": "lambda_creds",
        "details": {"service": "{service}"},
    },
    AssetType.BASTION: {
        "tactic": "Lateral Movement",
        "technique": "T1021.004",
        "event_type": "bastion_ssh_pivot",
        "action": "ssh_login",
        "burst": 2,
        "produces": "lateral_session",
        "details": {"user": "{user}", "auth_method": "publickey"},
    },
    AssetType.VM_SERVER: {
        "tactic": "Lateral Movement",
        "technique": "T1021.004",
        "event_type": "internal_server_pivot",
        "action": "ssh_login",
        "burst": 1,
        "produces": "server_foothold",
        "details": {"user": "{user}"},
    },
    AssetType.IDP_SSO: {
        "tactic": "Credential Access",
        "technique": "T1078.004",
        "event_type": "sso_token_theft",
        "action": "sso_login",
        "burst": 3,
        "produces": "stolen_jwt",
        "details": {"user": "{user}", "stolen_token": "{stolen_token}"},
    },
    AssetType.ACTIVE_DIRECTORY: {
        "tactic": "Credential Access",
        "technique": "T1558.003",
        "event_type": "kerberoast_tgs_request",
        "action": "kerberos_tgs_req",
        "burst": 3,
        "produces": "ad_tgs_ticket",
        "details": {"user": "{user}", "service": "{service}"},
    },
    AssetType.IAM: {
        "tactic": "Privilege Escalation",
        "technique": "T1098.001",
        "event_type": "iam_assume_role_abuse",
        "action": "sts:AssumeRole",
        "burst": 1,
        "produces": "temp_aws_creds",
        "details": {"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}"},
    },
    AssetType.SECRETS_MANAGER: {
        "tactic": "Credential Access",
        "technique": "T1555",
        "event_type": "secret_value_harvest",
        "action": "GetSecretValue",
        "burst": 2,
        "produces": "vault_secret",
        "details": {"service": "{service}", "access_key_id": "{temp_access_key}"},
    },
    AssetType.GIT_REPO: {
        "tactic": "Collection",
        "technique": "T1213.003",
        "event_type": "repo_secret_clone",
        "action": "git_clone",
        "burst": 1,
        "produces": "repo_token",
        "details": {"user": "{user}", "service": "{service}"},
    },
    AssetType.CICD: {
        "tactic": "Persistence",
        "technique": "T1195.002",
        "event_type": "cicd_pipeline_tamper",
        "action": "modify_workflow",
        "burst": 1,
        "produces": "poisoned_pipeline",
        "details": {"user": "{user}", "workflow": ".github/workflows/deploy.yml"},
    },
    AssetType.CONTAINER_REGISTRY: {
        "tactic": "Execution",
        "technique": "T1525",
        "event_type": "registry_image_push",
        "action": "ecr:PutImage",
        "burst": 1,
        "produces": "poisoned_image",
        "details": {"access_key_id": "{temp_access_key}", "image_tag": "prod-latest"},
    },
    AssetType.DATABASE: {
        "tactic": "Collection",
        "technique": "T1005",
        "event_type": "database_bulk_select",
        "action": "select",
        "burst": 1,
        "produces": "db_dump",
        "details": {"db_name": "{db_name}", "query": "SELECT * FROM sensitive_records LIMIT 50000;"},
    },
    AssetType.DATA_WAREHOUSE: {
        "tactic": "Collection",
        "technique": "T1005",
        "event_type": "dwh_bulk_export",
        "action": "copy_unload",
        "burst": 1,
        "produces": "dwh_dump",
        "details": {"db_name": "{db_name}", "query": "COPY INTO @stage FROM analytics.customers;"},
    },
    AssetType.OBJECT_STORAGE: {
        "tactic": "Exfiltration",
        "technique": "T1530",
        "event_type": "object_storage_exfil",
        "action": "GetObject",
        "burst": 3,
        "produces": "exfil_archive",
        "details": {"bucket": "{bucket}", "object_key": "exports/customer_dump.tar.gz"},
    },
    AssetType.CACHE: {
        "tactic": "Collection",
        "technique": "T1005",
        "event_type": "cache_session_dump",
        "action": "redis_scan_dump",
        "burst": 1,
        "produces": "cached_sessions",
        "details": {"query": "SCAN 0 MATCH session:* COUNT 1000"},
    },
}


def build_attack_path_scenario(
    hops: list[str],
    spec: ArchitectureSpec,
    *,
    execution_mode: str = "kill_chain",
    prompt: str = "",
) -> CustomAttackScenario:
    """Build a scenario strictly following the selected topology attack path hops with asset-specific TTPs."""
    by_id = {c.id: c for c in spec.components}
    valid_hops = [h for h in hops if h in by_id]
    if not valid_hops:
        return build_fallback_custom_scenario(prompt or "Attack path simulation", spec)

    edge_map = {(e.source, e.target): e for e in spec.edges}
    steps: list[CustomScenarioStep] = []
    prev_fact: str | None = None
    for idx, cid in enumerate(valid_hops):
        comp = by_id[cid]
        src = _pick_step_log_source(comp)
        is_first = idx == 0
        is_last = idx == len(valid_hops) - 1
        prev_edge = edge_map.get((valid_hops[idx - 1], cid)) if idx > 0 else None
        proto = prev_edge.protocol if prev_edge else "https"
        port = prev_edge.allowed_ports[0] if (prev_edge and prev_edge.allowed_ports) else 443
        vuln_tag = comp.vulnerabilities[0] if comp.vulnerabilities else None
        prof = _ASSET_HOP_PROFILES.get(comp.type, {})

        tactic = str(prof.get("tactic") or ("Initial Access" if is_first else ("Exfiltration" if is_last else "Lateral Movement")))
        tech = str(prof.get("technique") or ("T1190" if is_first else ("T1530" if is_last else "T1021")))
        ev_type = str(prof.get("event_type") or ("path_entry_probe" if is_first else ("crown_jewel_access" if is_last else "path_lateral_hop")))
        act = str(prof.get("action") or ("exploit_entry" if is_first else ("exfil_or_query" if is_last else "pivot_connect")))
        burst = int(prof.get("burst") or 1)
        os_filt: Literal["any", "windows", "macos", "linux"] = prof.get("os_filter", "any") if src.value.startswith("edr_") else "any"
        produces_name = str(prof.get("produces") or f"hop_{idx}_access")
        requires = [] if is_first else ([prev_fact] if prev_fact else [f"hop_{idx - 1}_access"])

        if prev_edge and prev_edge.edge_type == "identity_trust" and not is_last:
            if comp.type == AssetType.ACTIVE_DIRECTORY:
                tactic, tech, ev_type, act = "Credential Access", "T1558.003", "kerberoast_tgs_request", "kerberos_tgs_req"
                produces_name = "ad_tgs_ticket"
            else:
                tactic, tech, ev_type, act = "Privilege Escalation", "T1098.001", "trust_pivot_assume_role", "sts:AssumeRole"
                produces_name = "temp_aws_creds"

        if is_first:
            sev = Severity.MEDIUM if burst > 1 else Severity.HIGH
            produces = [produces_name]
        elif is_last:
            if tactic not in ("Collection", "Exfiltration", "Impact"):
                tactic = "Exfiltration" if comp.type == AssetType.OBJECT_STORAGE else "Collection"
            sev = Severity.CRITICAL
            produces = ["target_impact"]
        else:
            sev = Severity.CRITICAL if (prev_edge and prev_edge.edge_type == "identity_trust") else Severity.HIGH
            produces = [produces_name]

        details: dict[str, Any] = {
            "session_id": "{session_id}",
            "src_ip": "{client_ip}",
            "protocol": proto,
            "dst_port": port,
            "path_hop": f"{idx + 1}/{len(valid_hops)}",
        }
        prof_details = prof.get("details")
        if isinstance(prof_details, dict):
            for dk, dv in prof_details.items():
                if dk not in details:
                    details[dk] = dv
        if prev_edge and prev_edge.edge_type == "identity_trust":
            details.setdefault("access_key_id", "{temp_access_key}")
            details.setdefault("role_arn", "{assumed_role_arn}")
        if vuln_tag:
            details["cve"] = vuln_tag

        if prev_edge and prev_edge.edge_type == "identity_trust":
            vector_desc = f"Identity Trust ({proto}/{port}) → {act}"
        elif vuln_tag:
            vector_desc = f"{vuln_tag} via {proto}/{port}"
        elif is_first:
            vector_desc = f"Entry exploit ({proto}/{port}) → {ev_type}"
        else:
            vector_desc = f"{proto}/{port} pivot ({act})"
        mtype_val: Literal[
            "initial_access",
            "vertical_escalation",
            "horizontal_lateral",
            "objective_impact",
            "defense_evasion",
        ] = (
            "initial_access"
            if is_first
            else ("objective_impact" if is_last else ("vertical_escalation" if (prev_edge and prev_edge.edge_type == "identity_trust") or tactic in ("Privilege Escalation", "Credential Access") else "horizontal_lateral"))
        )
        steps.append(
            CustomScenarioStep(
                target_component=cid,
                source_component=valid_hops[idx - 1] if idx > 0 else "external",
                movement_type=mtype_val,
                movement_vector=vector_desc[:180],
                log_source=src,
                mitre_tactic=tactic,
                mitre_technique=tech,
                event_type=ev_type,
                action=act,
                outcome="alert",
                severity=sev,
                delay_seconds=0 if is_first else 30,
                burst_count=burst,
                burst_interval_seconds=2,
                os_filter=os_filt,
                requires_facts=requires,
                produces_facts=produces,
                details=details,
            )
        )
        prev_fact = produces[0]

    if execution_mode == "atomic":
        chosen = steps[-1].model_copy(update={"delay_seconds": 0, "requires_facts": []})
        steps = [chosen]

    first_comp = by_id[valid_hops[0]]
    actor_cat = (
        ActorCategory.EXTERNAL_ATTACKER
        if first_comp.exposure == "public" or first_comp.zone in (NetworkZone.DMZ, NetworkZone.INTERNET)
        else ActorCategory.COMPROMISED_SERVICE
    )
    enriched_steps = _infer_missing_movement_fields(steps, spec, actor_category=actor_cat)
    slug = re.sub(r"[^a-z0-9]+", "_", f"path_{valid_hops[0]}_{valid_hops[-1]}").strip("_")[:40]
    mode_tag = "atomic" if execution_mode == "atomic" else "chain"
    cleaned_desc = _clean_prompt_one_line(prompt)
    return CustomAttackScenario(
        id=f"{slug}_{mode_tag}",
        name=f"Attack Path ({' → '.join(valid_hops)})" + (" [Atomic]" if execution_mode == "atomic" else ""),
        description=(cleaned_desc or f"Targeted {execution_mode} scenario along discovered path {' -> '.join(valid_hops)}."),
        actor_category=actor_cat,
        steps=enriched_steps,
    )


def build_fallback_custom_scenario(
    prompt: str,
    spec: ArchitectureSpec,
    *,
    attacker_profile: str | None = None,
    attack_goal: str | None = None,
    detail_level: str | None = None,
    stealth_level: str | None = None,
    threat_group: str | None = None,
    execution_mode: str = "kill_chain",
    attack_path_hops: list[str] | None = None,
) -> CustomAttackScenario:
    """Deterministically compile a realistic CustomAttackScenario from NL prompt & architecture assets."""
    if attack_path_hops:
        return build_attack_path_scenario(attack_path_hops, spec, execution_mode=execution_mode, prompt=prompt)
    if threat_group and threat_group.strip().lower() in THREAT_GROUP_PROFILES:
        return build_threat_group_scenario(threat_group, spec, execution_mode=execution_mode, prompt=prompt)
    low = prompt.lower()
    detected = set(spec.detected_log_sources)
    sc_id = _slug_id(prompt)
    if sc_id == "custom_attack_chain":
        if any(k in low for k in ("ransomware", "랜섬웨어", "암호화")):
            sc_id = "custom_ransomware_chain"
        elif any(k in low for k in ("phish", "피싱", "이메일", "메일")):
            sc_id = "custom_phishing_intrusion"
        elif any(k in low for k in ("ci/cd", "cicd", "공급망", "github", "jenkins", "supply")):
            sc_id = "custom_cicd_supply_chain"
        elif any(k in low for k in ("kms", "암호키", "키 비활성", "secret", "vault")):
            sc_id = "custom_kms_secret_tamper"
        elif any(k in low for k in ("k8s", "kubernetes", "pod", "컨테이너", "쿠버네티스")):
            sc_id = "custom_k8s_workload_abuse"
        elif any(k in low for k in ("s3", "bucket", "storage", "스토리지", "버킷")):
            sc_id = "custom_s3_data_exfil"
        elif any(k in low for k in ("db", "sql", "database", "데이터베이스")):
            sc_id = "custom_db_exfil_chain"
        elif any(k in low for k in ("dns", "tunnel", "터널")):
            sc_id = "custom_dns_tunnel_chain"

    def _find_comp(pref_types: list[AssetType], src: LogSourceType) -> str | None:
        for c in spec.components:
            if c.type in pref_types and src in c.log_sources:
                return c.id
        for c in spec.components:
            if src in c.log_sources:
                return c.id
        return None

    steps: list[CustomScenarioStep] = []
    explicit_insider = any(k in low for k in ("insider", "내부자", "퇴사자"))
    explicit_phish = any(k in low for k in ("phish", "피싱", "첨부", "attachment", "이메일", "메일", "edr", "단말", "워크스테이션", "노트북", "랜섬웨어", "ransomware"))
    explicit_service = any(k in low for k in ("kms", "iam", "k8s", "kubernetes", "pod", "role", "secret", "vault", "ci/cd", "cicd", "github", "jenkins", "공급망", "권한", "컨테이너", "쿠버네티스", "키"))
    explicit_external = any(k in low for k in ("web", "waf", "http", "api", "ssrf", "sqli", "brute", "웹", "브루트", "외부"))

    actor_cat = ActorCategory.INSIDER_THREAT
    if attacker_profile and attacker_profile != "auto":
        try:
            cand_cat = ActorCategory(attacker_profile.strip())
            if cand_cat in THREAT_CATEGORIES:
                actor_cat = cand_cat
        except ValueError:
            pass
    elif not explicit_insider:
        if explicit_external and (LogSourceType.HTTP_ACCESS in detected or LogSourceType.WAF in detected):
            actor_cat = ActorCategory.EXTERNAL_ATTACKER
        elif explicit_phish and any(
            s in detected for s in (LogSourceType.EMAIL_SECURITY, LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE)
        ):
            actor_cat = ActorCategory.COMPROMISED_ENDPOINT
        elif explicit_service and any(
            s in detected for s in (LogSourceType.IAM_AUDIT, LogSourceType.CLOUD_AUDIT, LogSourceType.K8S_AUDIT, LogSourceType.CICD_AUDIT)
        ):
            actor_cat = ActorCategory.COMPROMISED_SERVICE

    want_goal = (attack_goal or "auto").strip().lower()

    # 1. Email / Phishing & Endpoint Execution
    if (explicit_phish or want_goal == "ransomware") and any(
        s in detected for s in (LogSourceType.EMAIL_SECURITY, LogSourceType.EDR_PROCESS, LogSourceType.EDR_NETWORK)
    ):
        if LogSourceType.EMAIL_SECURITY in detected:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.EMAIL_SECURITY,
                    mitre_tactic="Initial Access",
                    mitre_technique="T1566.001",
                    event_type="spearphishing_attachment",
                    action="deliver",
                    outcome="alert",
                    severity=Severity.HIGH,
                    delay_seconds=0,
                    target_component=_find_comp([AssetType.EMAIL_GATEWAY], LogSourceType.EMAIL_SECURITY),
                    preferred_asset_types=[AssetType.EMAIL_GATEWAY],
                    details={"subject": "Urgent Invoice Settlement", "attachment": "Invoice_2026.xlsm"},
                )
            )
        if LogSourceType.EDR_PROCESS in detected:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.EDR_PROCESS,
                    mitre_tactic="Execution",
                    mitre_technique="T1059.001",
                    event_type="phishing_powershell_exec",
                    action="process_start",
                    outcome="alert",
                    severity=Severity.HIGH,
                    delay_seconds=25,
                    target_component=_find_comp([AssetType.EDR, AssetType.WORKSTATION], LogSourceType.EDR_PROCESS),
                    preferred_asset_types=[AssetType.EDR, AssetType.WORKSTATION],
                    os_filter="windows",
                    details={"process_name": "powershell.exe", "command_line": "powershell.exe -EncodedCommand SQBFAFgA"},
                )
            )
        if LogSourceType.EDR_NETWORK in detected and (detail_level == "deep" or "c2" in low):
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.EDR_NETWORK,
                    mitre_tactic="Command and Control",
                    mitre_technique="T1071.001",
                    event_type="c2_beacon_connection",
                    action="outbound_connect",
                    outcome="alert",
                    severity=Severity.HIGH,
                    delay_seconds=30,
                    target_component=_find_comp([AssetType.EDR, AssetType.WORKSTATION], LogSourceType.EDR_NETWORK),
                    preferred_asset_types=[AssetType.EDR, AssetType.WORKSTATION],
                    details={"dst_port": 443, "c2_domain": "cdn-update.{domain}"},
                )
            )

    will_pivot_inward = any(
        k in low for k in ("k8s", "kubernetes", "pod", "컨테이너", "쿠버네티스", "kms", "iam", "권한", "role", "secret", "vault", "키", "s3", "bucket", "storage", "스토리지", "버킷", "db", "sql", "database", "데이터베이스", "유출", "exfil", "ransomware", "랜섬웨어", "ad", "lateral", "측면")
    ) or want_goal in ("exfiltration", "ransomware", "privilege_escalation", "credential_theft")

    # 2. Web / WAF / API / Brute-force entry
    if any(k in low for k in ("web", "waf", "http", "api", "ssrf", "sqli", "brute", "웹", "브루트", "탈취", "외부")) and (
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
                    target_component=_find_comp([AssetType.WAF, AssetType.CDN], LogSourceType.WAF),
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
                        target_component=_find_comp([AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP], LogSourceType.HTTP_ACCESS),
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
                    target_component=_find_comp([AssetType.API_GATEWAY, AssetType.LOAD_BALANCER, AssetType.WEB_APP], LogSourceType.HTTP_ACCESS),
                    preferred_asset_types=[AssetType.API_GATEWAY, AssetType.LOAD_BALANCER, AssetType.WEB_APP],
                    details={"http_method": "POST", "uri_path": "/api/v1/export", "status_code": 200},
                )
            )

    # 3. CI/CD Supply Chain
    if (any(k in low for k in ("ci/cd", "cicd", "github", "jenkins", "gitlab", "supply", "공급망", "파이프라인", "빌드")) or want_goal == "supply_chain") and LogSourceType.CICD_AUDIT in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.CICD_AUDIT,
                mitre_tactic="Initial Access",
                mitre_technique="T1195.002",
                event_type="cicd_workflow_tamper",
                action="workflow_modified",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=30,
                target_component=_find_comp([AssetType.CICD, AssetType.GIT_REPO], LogSourceType.CICD_AUDIT),
                preferred_asset_types=[AssetType.CICD, AssetType.GIT_REPO],
                produces_facts=["pipeline_tampered"],
                details={"pipeline": "{service}-deploy", "branch": "main", "workflow": ".github/workflows/deploy.yml"},
            )
        )
        reg_comp = _find_comp([AssetType.CONTAINER_REGISTRY], LogSourceType.CICD_AUDIT)
        iam_comp = _find_comp([AssetType.IAM, AssetType.SECRETS_MANAGER], LogSourceType.CLOUD_AUDIT)
        if reg_comp:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.CICD_AUDIT,
                    mitre_tactic="Persistence",
                    mitre_technique="T1525",
                    event_type="container_image_poison",
                    action="ecr:PutImage",
                    outcome="alert",
                    severity=Severity.HIGH,
                    delay_seconds=35,
                    target_component=reg_comp,
                    preferred_asset_types=[AssetType.CONTAINER_REGISTRY],
                    requires_facts=["pipeline_tampered"],
                    produces_facts=["poisoned_image"],
                    details={"repository": "{service}-api", "image_tag": "latest", "command_line": "docker push {service}-api:latest"},
                )
            )
        elif iam_comp:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.CLOUD_AUDIT,
                    mitre_tactic="Privilege Escalation",
                    mitre_technique="T1078.004",
                    event_type="cicd_oidc_role_assume",
                    action="sts:AssumeRoleWithWebIdentity",
                    outcome="alert",
                    severity=Severity.HIGH,
                    delay_seconds=35,
                    target_component=iam_comp,
                    preferred_asset_types=[AssetType.IAM, AssetType.SECRETS_MANAGER],
                    requires_facts=["pipeline_tampered"],
                    produces_facts=["poisoned_image"],
                    details={"role_arn": "{assumed_role_arn}", "access_key_id": "{temp_access_key}"},
                )
            )
        elif any(k in low for k in ("ecr", "harbor", "registry", "이미지", "배포", "deploy")):
            k8s_fallback_comp = _find_comp([AssetType.KUBERNETES], LogSourceType.CLOUD_AUDIT)
            if k8s_fallback_comp:
                steps.append(
                    CustomScenarioStep(
                        log_source=LogSourceType.CLOUD_AUDIT,
                        mitre_tactic="Persistence",
                        mitre_technique="T1525",
                        event_type="container_image_poison",
                        action="ecr:PutImage",
                        outcome="alert",
                        severity=Severity.HIGH,
                        delay_seconds=35,
                        target_component=k8s_fallback_comp,
                        preferred_asset_types=[AssetType.KUBERNETES],
                        requires_facts=["pipeline_tampered"],
                        produces_facts=["poisoned_image"],
                        details={"repository": "{service}-api", "image_tag": "latest"},
                    )
                )

    # 4. Identity / SSO / Active Directory Credential Abuse
    if (any(k in low for k in ("ad", "active directory", "kerberos", "sso", "okta", "idp", "도메인", "계정", "인증", "자격")) or want_goal == "credential_theft") and LogSourceType.IDP_AUTH in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.IDP_AUTH,
                mitre_tactic="Credential Access",
                mitre_technique="T1078",
                event_type="anomalous_sso_token_abuse",
                action="user_login",
                outcome="alert",
                severity=Severity.HIGH,
                delay_seconds=30,
                target_component=_find_comp([AssetType.IDP_SSO, AssetType.ACTIVE_DIRECTORY], LogSourceType.IDP_AUTH),
                preferred_asset_types=[AssetType.IDP_SSO, AssetType.ACTIVE_DIRECTORY],
                details={"app_name": "{service}", "mfa_method": "push_fatigue"},
            )
        )

    # 5. SSH / Bastion Lateral Movement
    if any(k in low for k in ("ssh", "bastion", "lateral", "pivot", "측면", "배스천", "점프")) and LogSourceType.SSH_AUTH in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.SSH_AUTH,
                mitre_tactic="Lateral Movement",
                mitre_technique="T1021.004",
                event_type="ssh_lateral_pivot",
                action="ssh_login",
                outcome="success",
                severity=Severity.HIGH,
                delay_seconds=35,
                target_component=_find_comp([AssetType.BASTION, AssetType.VM_SERVER], LogSourceType.SSH_AUTH),
                preferred_asset_types=[AssetType.BASTION, AssetType.VM_SERVER],
                details={"auth_method": "publickey"},
            )
        )

    if any(k in low for k in ("k8s", "kubernetes", "eks", "gke", "aks", "pod", "컨테이너", "쿠버네티스", "escape", "탈출")) and LogSourceType.K8S_AUDIT in detected:
        is_escape = any(k in low for k in ("escape", "privileged", "탈출", "특권"))
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.K8S_AUDIT,
                mitre_tactic="Privilege Escalation" if is_escape else "Execution",
                mitre_technique="T1611" if is_escape else "T1609",
                event_type="k8s_privileged_escape" if is_escape else "k8s_custom_exec",
                action="create:pods/exec",
                severity=Severity.CRITICAL if is_escape else Severity.HIGH,
                delay_seconds=30,
                target_component=_find_comp([AssetType.KUBERNETES], LogSourceType.K8S_AUDIT),
                preferred_asset_types=[AssetType.KUBERNETES],
                details={"verb": "create", "resource": "pods/exec", "namespace": "{namespace}", "pod": "{service}-pod"},
            )
        )

    if (any(k in low for k in ("kms", "iam", "권한", "role", "secret", "vault", "키")) or want_goal == "privilege_escalation") and LogSourceType.IAM_AUDIT in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.IAM_AUDIT,
                mitre_tactic="Privilege Escalation",
                mitre_technique="T1098",
                event_type="iam_policy_tamper",
                action="iam:PutRolePolicy",
                severity=Severity.HIGH,
                delay_seconds=30,
                target_component=_find_comp([AssetType.IAM, AssetType.SECRETS_MANAGER], LogSourceType.IAM_AUDIT),
                preferred_asset_types=[AssetType.IAM, AssetType.SECRETS_MANAGER],
                details={"target_role": "{service}-role", "policy_name": "InlineAdminAccess", "region": "ap-northeast-2"},
            )
        )

    if (any(k in low for k in ("s3", "bucket", "storage", "스토리지", "버킷", "유출", "exfil")) or want_goal == "exfiltration") and LogSourceType.STORAGE_ACCESS in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.STORAGE_ACCESS,
                mitre_tactic="Collection",
                mitre_technique="T1530",
                event_type="storage_bulk_extract",
                action="GetObject",
                severity=Severity.HIGH,
                delay_seconds=50,
                target_component=_find_comp([AssetType.OBJECT_STORAGE], LogSourceType.STORAGE_ACCESS),
                preferred_asset_types=[AssetType.OBJECT_STORAGE],
                details={"bucket": "{bucket}", "objects_downloaded": 250, "bytes_transferred": 512000000},
            )
        )

    if (any(k in low for k in ("db", "sql", "database", "데이터베이스", "유출", "exfil")) or want_goal == "exfiltration") and LogSourceType.DB_AUDIT in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.DB_AUDIT,
                mitre_tactic="Collection",
                mitre_technique="T1530",
                event_type="custom_db_bulk_read",
                action="select",
                severity=Severity.HIGH,
                delay_seconds=45,
                target_component=_find_comp([AssetType.DATABASE, AssetType.DATA_WAREHOUSE], LogSourceType.DB_AUDIT),
                preferred_asset_types=[AssetType.DATABASE, AssetType.DATA_WAREHOUSE],
                details={"database": "{db_name}", "sql_statement": "SELECT * FROM audit_records LIMIT 50000;", "rows_returned": 50000},
            )
        )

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
                target_component=_find_comp([AssetType.DNS, AssetType.EDR, AssetType.WORKSTATION], dns_src),
                preferred_asset_types=[AssetType.DNS, AssetType.EDR, AssetType.WORKSTATION],
                details={"query_name": "c2-exfil.{domain}", "query_type": "TXT", "rcode": "NOERROR"},
            )
        )

    if (any(k in low for k in ("ransomware", "랜섬웨어", "암호화", "encrypt")) or want_goal == "ransomware") and LogSourceType.EDR_FILE in detected:
        if LogSourceType.EDR_PROCESS in detected:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.EDR_PROCESS,
                    mitre_tactic="Impact",
                    mitre_technique="T1490",
                    event_type="shadow_copy_delete",
                    action="process_start",
                    outcome="alert",
                    severity=Severity.CRITICAL,
                    delay_seconds=35,
                    target_component=_find_comp([AssetType.EDR, AssetType.WORKSTATION, AssetType.VM_SERVER], LogSourceType.EDR_PROCESS),
                    preferred_asset_types=[AssetType.EDR, AssetType.WORKSTATION, AssetType.VM_SERVER],
                    os_filter="windows",
                    details={"process_name": "vssadmin.exe", "command_line": "vssadmin.exe delete shadows /all /quiet"},
                )
            )
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.EDR_FILE,
                mitre_tactic="Impact",
                mitre_technique="T1486",
                event_type="ransomware_mass_encrypt",
                action="file_modify",
                outcome="alert",
                severity=Severity.CRITICAL,
                delay_seconds=40,
                target_component=_find_comp([AssetType.EDR, AssetType.WORKSTATION, AssetType.VM_SERVER], LogSourceType.EDR_FILE),
                preferred_asset_types=[AssetType.EDR, AssetType.WORKSTATION, AssetType.VM_SERVER],
                os_filter="windows",
                details={"file_path": "C:\\Users\\Shared\\finance_q4.xlsx.locked", "files_affected": 4200},
            )
        )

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
                target_component=_find_comp([AssetType.SECRETS_MANAGER, AssetType.KUBERNETES, AssetType.IAM], LogSourceType.CLOUD_AUDIT),
                preferred_asset_types=[AssetType.SECRETS_MANAGER, AssetType.KUBERNETES, AssetType.IAM],
                details={"api_operation": "kms:DisableKey", "key_id": "alias/{service}-data-key", "region": "ap-northeast-2"},
            )
        )

    if not steps:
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
                        target_component=_find_comp([AssetType.IDP_SSO, AssetType.ACTIVE_DIRECTORY], LogSourceType.IDP_AUTH),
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
                        target_component=_find_comp([AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP], LogSourceType.HTTP_ACCESS),
                        preferred_asset_types=[AssetType.WAF, AssetType.LOAD_BALANCER, AssetType.API_GATEWAY, AssetType.WEB_APP],
                        details={"http_method": "POST", "uri_path": "/api/v1/auth", "status_code": 200},
                    ),
                )

    # Inject concrete vulnerability-exploitation step if topology carries known CVEs/misconfigs
    vuln_targets = [c for c in spec.components if c.vulnerabilities]
    if vuln_targets and len(steps) >= 2:
        vc = vuln_targets[0]
        vtag = str(vc.vulnerabilities[0])
        vlow = vtag.lower()
        if ("cve-" in vlow or "log4" in vlow or "rce" in vlow) and LogSourceType.HTTP_ACCESS in vc.log_sources:
            steps.insert(
                1,
                CustomScenarioStep(
                    log_source=LogSourceType.HTTP_ACCESS,
                    mitre_tactic="Initial Access",
                    mitre_technique="T1190",
                    event_type="cve_exploit_attempt",
                    action="exploit_cve",
                    outcome="success",
                    severity=Severity.CRITICAL,
                    delay_seconds=25,
                    target_component=vc.id,
                    preferred_asset_types=[vc.type],
                    details={"cve": vtag, "http_method": "POST", "uri_path": "/api/v1/search", "status_code": 200},
                ),
            )
        elif "imds_v1" in vlow and (
            LogSourceType.HTTP_ACCESS in detected
            or LogSourceType.K8S_AUDIT in detected
            or LogSourceType.CLOUD_AUDIT in detected
        ):
            insert_at = min(2, len(steps))
            if LogSourceType.K8S_AUDIT in vc.log_sources:
                imds_src = LogSourceType.K8S_AUDIT
            elif LogSourceType.HTTP_ACCESS in vc.log_sources:
                imds_src = LogSourceType.HTTP_ACCESS
            elif LogSourceType.EDR_NETWORK in detected:
                imds_src = LogSourceType.EDR_NETWORK
            else:
                imds_src = LogSourceType.HTTP_ACCESS if LogSourceType.HTTP_ACCESS in detected else LogSourceType.K8S_AUDIT
            if imds_src in detected:
                steps.insert(
                    insert_at,
                    CustomScenarioStep(
                        log_source=imds_src,
                        mitre_tactic="Credential Access",
                        mitre_technique="T1552.005",
                        event_type="imds_v1_metadata_fetch",
                        action="get_metadata_token",
                        outcome="alert",
                        severity=Severity.HIGH,
                        delay_seconds=20,
                        target_component=vc.id if imds_src in vc.log_sources else _find_comp([vc.type, AssetType.KUBERNETES, AssetType.WEB_APP], imds_src),
                        preferred_asset_types=[vc.type, AssetType.KUBERNETES],
                        produces_facts=["temp_aws_creds"],
                        details={"vulnerability": vtag, "metadata_endpoint": "169.254.169.254/latest/meta-data/iam/security-credentials/"},
                    ),
                )
                insert_at += 1
            if LogSourceType.CLOUD_AUDIT in detected:
                steps.insert(
                    insert_at,
                    CustomScenarioStep(
                        log_source=LogSourceType.CLOUD_AUDIT,
                        mitre_tactic="Credential Access",
                        mitre_technique="T1078.004",
                        event_type="imds_sts_identity_use",
                        action="sts:GetCallerIdentity",
                        outcome="alert",
                        severity=Severity.CRITICAL,
                        delay_seconds=15,
                        target_component=_find_comp([AssetType.IAM, AssetType.KUBERNETES], LogSourceType.CLOUD_AUDIT),
                        preferred_asset_types=[AssetType.IAM, AssetType.KUBERNETES],
                        requires_facts=["temp_aws_creds"] if imds_src in detected else [],
                        produces_facts=["temp_cloud_creds"],
                        details={"access_key_id": "{temp_access_key}", "role_arn": "{assumed_role_arn}"},
                    ),
                )
        elif "public_bucket" in vlow and LogSourceType.STORAGE_ACCESS in detected:
            steps.append(
                CustomScenarioStep(
                    log_source=LogSourceType.STORAGE_ACCESS,
                    mitre_tactic="Exfiltration",
                    mitre_technique="T1530",
                    event_type="public_bucket_exfil",
                    action="GetObject",
                    outcome="alert",
                    severity=Severity.CRITICAL,
                    delay_seconds=35,
                    target_component=vc.id if LogSourceType.STORAGE_ACCESS in vc.log_sources else _find_comp([AssetType.OBJECT_STORAGE], LogSourceType.STORAGE_ACCESS),
                    preferred_asset_types=[AssetType.OBJECT_STORAGE],
                    details={"vulnerability": vtag, "object_key": "exports/customer_records.parquet"},
                ),
            )

    # Apply detail_level & stealth_level pacing adjustments
    if detail_level == "concise" and len(steps) > 4:
        steps = [steps[0], *steps[1:3], steps[-1]]
    elif detail_level == "deep" and len(steps) < 6 and LogSourceType.CLOUD_AUDIT in detected:
        steps.append(
            CustomScenarioStep(
                log_source=LogSourceType.CLOUD_AUDIT,
                mitre_tactic="Defense Evasion",
                mitre_technique="T1562.008",
                event_type="audit_trail_tamper",
                action="StopLogging",
                outcome="alert",
                severity=Severity.CRITICAL,
                delay_seconds=35,
                target_component=_find_comp([AssetType.IAM, AssetType.SECRETS_MANAGER], LogSourceType.CLOUD_AUDIT),
                preferred_asset_types=[AssetType.IAM, AssetType.SECRETS_MANAGER],
                details={"service": "cloudtrail"},
            )
        )

    steps[0].delay_seconds = 0
    for step in steps[1:]:
        if stealth_level == "stealth":
            step.delay_seconds = max(90, step.delay_seconds * 2)
        elif stealth_level == "noisy":
            step.delay_seconds = max(5, min(15, step.delay_seconds))
        elif step.delay_seconds < 25:
            step.delay_seconds = 30

    steps = _infer_missing_movement_fields(steps, spec, actor_category=actor_cat)
    clean_single = _clean_prompt_one_line(prompt, max_len=240)
    return CustomAttackScenario(
        id=sc_id,
        name=clean_single[:120] or "Custom Attack Scenario",
        description=f"Compiled from prompt: {clean_single}",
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
      "source_component": "previous component id or 'external'",
      "target_component": "exact component id from input architecture",
      "movement_type": "initial_access | vertical_escalation | horizontal_lateral | objective_impact | defense_evasion",
      "movement_vector": "concise method (e.g. 'CVE-2021-44228 RCE via HTTPS/443', 'IRSA OIDC sts:AssumeRoleWithWebIdentity', 'SSH/22 with stolen key')",
      "log_source": "exact log_source supported by that component",
      "mitre_tactic": "Reconnaissance | Initial Access | Execution | Persistence | Privilege Escalation | Defense Evasion | Credential Access | Discovery | Lateral Movement | Collection | Command and Control | Exfiltration | Impact",
      "mitre_technique": "T1530",
      "event_type": "lowercase_slug",
      "action": "select | GetObject | ecr:PutImage | ...",
      "outcome": "alert | failure | blocked | success",
      "severity": "low | medium | high | critical",
      "delay_seconds": 30,
      "burst_count": 1,
      "burst_interval_seconds": 2,
      "requires_facts": ["prior_fact_if_any"],
      "produces_facts": ["new_fact_if_any"],
      "os_filter": "any | windows | macos | linux",
      "details": {"key": "value (scalar string/number/bool or flat list of strings)"}
    }
  ]
}

Strict closed-world & causality rules:
- actor_category MUST be one of external_attacker, compromised_endpoint, insider_threat, compromised_service.
- Every step MUST pick target_component from the provided components list AND a log_source supported by that exact component.
- ALWAYS populate `source_component`, `movement_type`, and concrete `movement_vector` explaining HOW the attacker moved vertically (privilege escalation) or horizontally (lateral/trust pivot across a real edge).
- ANTI-STALLING RULE: Allow AT MOST ONE same-node repeat across the ENTIRE scenario (strictly for local vertical escalation on one workload node such as `prod_eks`). NEVER repeat `WAF -> WAF` (after a `blocked` WAF step, jump directly to downstream `ALB`/`Web` with `evasion_technique`) and NEVER repeat `S3 -> S3` or `RDS -> RDS` (combine listing and exfiltration into a single `objective_impact` step). Every other step MUST pivot horizontally across a connected `network` or `identity_trust` edge toward a DIFFERENT asset (e.g., `edge_waf -> public_alb -> prod_eks -> aws_iam -> prod_s3`).
- INTERNAL HOP IP & TRIAGE CONSISTENCY: Use `{client_ip}` only on external/DMZ steps. For internal workload -> IAM/S3/DB hops, `details.src_ip` MUST be the compromised internal workload's private IP (never `{client_ip}` or a public IP). Every step MUST include `session_id`, actor/request context (`user`/`role_arn` or `user_agent`/`http_method` on DMZ HTTP/WAF), and a concrete forensic artifact (`command_line`, `uri_path`, `query`, `namespace`, `bucket`, `object_key`, `pod_name`, `evasion_technique`).
- 4-PHASE KILL-CHAIN & TAXONOMY: Cover all 4 kill-chain phases across the scenario (Initial Access -> Execution/Defense Evasion/Credential Access -> Discovery or Lateral Movement -> Exfiltration/Impact). Label WAF-bypass forwarding to ALB/API-GW as `movement_type='defense_evasion'` (not `horizontal_lateral`); use `mitre_tactic='Lateral Movement'` (or `'Discovery'`) when pivoting from workload to IAM/cloud control plane; and for `k8s_audit` workload steps, model actions as Kubernetes API/pods-exec audit events (e.g. `pods/exec`) rather than host-only `ReadFile` syscalls.
- If actor_category is external_attacker, Step 1 MUST target a public/DMZ entry component (e.g. WAF/CDN before ALB/Web).
- Do NOT advance inward to restricted/internal assets after an outcome='blocked' or 'failure' step unless another valid foothold or credential step succeeded.
- ATTACK TREE -> MITRE ATTACK FLOW: You are given a formal Schneier AND/OR `attack_tree` derived from the topology (root OR-goal -> alternative OR-branches -> sequential mandatory AND-subgoals with Trust Boundary crossings, STRIDE tags, preconditions/postconditions, and defenses). Select the OR-branch that best matches the user prompt, execute its mandatory AND-subgoals in causal order, wire `precondition`/`postcondition` via `requires_facts`/`produces_facts`, and explicitly reflect each crossed Trust Boundary and active defense!
- Never place Exfiltration or Impact before establishing access/foothold.
- When components carry `vulnerabilities` (CVEs or misconfigs like `imds_v1`, `mfa_disabled`, `public_bucket`) or `criticality: tier0_crown_jewel`, exploit those exact vulnerabilities and progress along the provided `attack_paths_hint` hops toward crown jewel targets.
- TELEMETRY-TTP ATTRIBUTION: Never attribute link-local IMDS (`169.254.169.254`) HTTP metadata requests to `cloud_audit` (CloudTrail). Log IMDS retrieval on host/workload telemetry (`http_access`, `edr_network`, or `k8s_audit`) and log the subsequent AWS API call (`sts:GetCallerIdentity`, `s3:GetObject`) on `cloud_audit` / `iam_audit` / `storage_access`.
- WAF & HARDENED POSTURE: When an obvious exploit payload (`CVE-2021-44228`/JNDI, SQLi) hits a `waf`, either mark `outcome: "blocked"` followed by an evasion/alternate vector, or include explicit `waf_mode: "monitor_only"` / obfuscation context. Respect `security_posture_controls`: if `imds_v2_required` or `mfa_enforced` is true, do not trivially bypass it without an explicit block/pivot or MFA-fatigue/token-theft vector.
- SINGLE COHERENT CREDENTIAL MECHANISM: Pick ONE realistic credential theft mechanism per cloud pivot and NEVER conflate them — EC2 IMDS (`169.254.169.254` -> `sts:AssumeRole` / temporary node credentials), EKS IRSA/OIDC (read `/var/run/secrets/eks.amazonaws.com/serviceaccount/token` -> `sts:AssumeRoleWithWebIdentity`), or IdP SSO/SAML (Okta token theft -> `sts:AssumeRoleWithSAML`). Do NOT jump from an IMDS HTTP request directly into `AssumeRoleWithWebIdentity` without reading a projected serviceaccount token.
- BLOCKED-STEP EVASION CONTINUITY: If a step has `outcome: "blocked"` (e.g., WAF blocks a raw JNDI/SQLi payload), the immediately following `alert`/`success` step on the same or downstream asset MUST explicitly explain the bypass/evasion (e.g., set `details.evasion_technique` to obfuscated nested JNDI lookup, alternate header/endpoint, or `waf_mode: "monitor_only"`).
- CONCRETE FORENSIC IOCs & BURSTS: Every step MUST include concrete, realistic IOCs in `details` (e.g., realistic `command_line`, `uri_path`, `user_agent`, `http_method`, `dst_port`, `role_arn`, `session_id`, `src_ip`) instead of vague stubs. Include at least one realistic spray/recon/probe burst (`burst_count: 4` to `6`, `burst_interval_seconds: 2`) for WAF probing, recon, or brute-force steps.
- EDGE PORT COMPLIANCE: Any `dst_port` in a network step's `details` MUST be allowed by the traversed edge's `allowed_ports` (unless the step is a `blocked` probe).
- Include realistic, SIEM-detectable forensic fields inside `details` (e.g., `http_method`, `uri_path`, `status_code`, `command_line`, `query`, `pod_name`, `namespace`, `cve`, `dst_port`).
- mitre_technique MUST match Txxxx or Txxxx.xxx.
- You may use placeholders {domain}, {user}, {db_name}, {bucket}, {namespace}, {service}, {temp_access_key}, {assumed_role_arn}, {session_id}, {stolen_token}, {parent_pid}, {client_ip} inside string details so correlation artifacts stay identical across steps (Fact-Chaining).
- Set `requires_facts` / `produces_facts` on linked steps (e.g. `produces_facts: ["temp_aws_creds"]` -> `requires_facts: ["temp_aws_creds"]`).
- For brute-force, password spraying, or port scanning steps, set `burst_count: 5` to `8` (and `burst_interval_seconds: 2`) so SIEM/Wazuh `<frequency>`/`<timeframe>` correlation rules fire reliably.
- Include 60-second Triage Context fields in `details` (`parent_process`, `command_line`, `session_id`, `role_arn`, `src_ip`).
- Scenario `name` and `id` MUST accurately reflect ONLY the actual `target_component`, `log_source`, and vulnerabilities present in `steps` — NEVER mention RDS, S3, Log4Shell, or AD in `name` unless a step actually targets them.
- Never put .exe or C:\\ in steps with os_filter macos/linux, and never emit invalid DNS domains. For `edr_*` log sources on Windows/Linux/macOS endpoints, set `os_filter` explicitly to match the target OS so runtime endpoint selection stays consistent.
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
    component_log_sources: dict[str, list[LogSourceType]] | None = None,
    *,
    strict_no_fallback: bool = False,
) -> CustomAttackScenario:
    if not isinstance(raw, dict):
        if strict_no_fallback:
            raise LLMError("LLM scenario response was not a JSON object.")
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
            if step.target_component and component_log_sources is not None:
                comp_srcs = component_log_sources.get(step.target_component) or []
                if comp_srcs and step.log_source not in comp_srcs:
                    step = step.model_copy(update={"log_source": comp_srcs[0]})
            if allowed_log_sources and step.log_source not in allowed_log_sources:
                continue
            if _step_has_leak_marker(step):
                continue
            valid_steps.append(step)

    if not valid_steps:
        if strict_no_fallback:
            raise LLMError("LLM scenario response contained no valid steps after sanitization.")
        valid_steps = list(fallback.steps)

    # Align scenario title if LLM mentioned assets/CVEs absent from actual compiled steps
    step_blob_parts: list[str] = []
    for st in valid_steps:
        step_blob_parts.append(str(st.target_component or ""))
        step_blob_parts.append(st.log_source.value)
        step_blob_parts.append(st.event_type)
        step_blob_parts.append(st.action)
        step_blob_parts.append(json.dumps(st.details, ensure_ascii=False))
    step_blob = " ".join(step_blob_parts).lower()
    name_low = name.lower()
    mismatch_checks: tuple[tuple[str, tuple[str, ...]], ...] = (
        ("log4shell", ("log4j", "cve-2021-44228", "jndi")),
        ("rds", ("rds", "db_audit", "postgres", "mysql", "sql")),
        ("s3", ("s3", "storage_access", "bucket", "getobject")),
        ("imds", ("imds", "169.254.169.254", "t1552.005", "getcalleridentity", "temp_access_key")),
        ("kubernetes", ("eks", "k8s", "kubernetes", "k8s_audit", "pod")),
        ("active directory", ("active directory", "kerberos", "ldap", "ntlm", "corp_ad")),
        ("ransomware", ("ransom", "vssadmin", "t1486", "t1490", "encrypt")),
        ("ci/cd", ("cicd", "ci/cd", "github", "gitlab", "jenkins", "ecr", "workflow")),
    )

    def _has_token(text: str, tok: str) -> bool:
        if re.fullmatch(r"[a-z0-9_]+", tok):
            return re.search(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", text) is not None
        return tok in text

    has_title_mismatch = any(
        _has_token(name_low, kw) and not any(_has_token(step_blob, tok) for tok in backing)
        for kw, backing in mismatch_checks
    )
    if has_title_mismatch:
        unique_hops = list(dict.fromkeys((s.target_component or s.log_source.value) for s in valid_steps))
        cat_label = "Threat" if cat == ActorCategory.EXTERNAL_ATTACKER else cat.value.replace("_", " ").title()
        name = f"{cat_label}: {' → '.join(unique_hops[:5])}"

    return CustomAttackScenario(
        id=sc_id,
        name=name,
        description=desc,
        actor_category=cat,
        required_any_assets=req_assets,
        steps=valid_steps,
    )


def _summarize_security_posture_controls(spec: ArchitectureSpec) -> list[dict[str, Any]]:
    canonical_map = {
        "imdsv2_required": "imds_v2_required",
        "imds_v2_enforced": "imds_v2_required",
        "mfa_enabled": "mfa_enforced",
    }
    keys = (
        "security_posture",
        "imds_v2_required",
        "imds_v2_enforced",
        "imdsv2_required",
        "mfa_enforced",
        "mfa_enabled",
        "waf_mode",
        "network_policy_enforced",
        "least_privilege_iam",
    )
    out: list[dict[str, Any]] = []
    for c in spec.components:
        meta = c.metadata or {}
        active: dict[str, Any] = {}
        for k in keys:
            if k in meta:
                canon = canonical_map.get(k, k)
                active.setdefault(canon, meta[k])
        if active:
            out.append({"id": c.id, "type": c.type.value, "controls": active})
    return out


def _build_llm_scenario_context(cleaned_prompt: str, spec: ArchitectureSpec) -> dict[str, Any]:
    from archsim.simulator.context import TopologyContext
    from archsim.simulator.threats.graph_path import find_attack_paths
    from archsim.threat_model import build_attack_tree

    topo_ctx = TopologyContext(spec)
    attack_tree = build_attack_tree(spec, objective=cleaned_prompt, max_branches=5)
    attack_paths_hint = []
    for raw_path in find_attack_paths(topo_ctx, max_hops=5, include_internal=True)[:8]:
        hop_ids: list[str] = []
        for item in raw_path:
            node = item[0] if isinstance(item, tuple) else item
            nid = node.id if hasattr(node, "id") else str(node)
            if nid and (not hop_ids or hop_ids[-1] != nid):
                hop_ids.append(nid)
        if len(hop_ids) >= 2:
            attack_paths_hint.append({"hops": hop_ids, "target": hop_ids[-1]})
    vulnerable_targets = [
        {"id": c.id, "type": c.type.value, "vulnerabilities": list(c.vulnerabilities), "criticality": c.criticality}
        for c in spec.components
        if c.vulnerabilities or c.criticality == "tier0_crown_jewel"
    ]
    prompt_low = cleaned_prompt.lower()
    ordered_comps = sorted(
        spec.components,
        key=lambda c: (
            0 if (c.id.lower() in prompt_low or c.type.value.lower() in prompt_low) else 1,
            0 if (c.vulnerabilities or c.criticality == "tier0_crown_jewel") else 1,
            0 if c.exposure == "public" else 1,
        ),
    )
    selected_comps = ordered_comps[:30]
    selected_ids = {c.id for c in selected_comps}
    selected_edges = [e for e in spec.edges if e.source in selected_ids and e.target in selected_ids][:50]
    return {
        "prompt": cleaned_prompt,
        "architecture": spec.name,
        "detected_log_sources": [ls.value for ls in spec.detected_log_sources],
        "attack_tree": {
            "root_goal": attack_tree["root_goal"],
            "minimal_cut_sets": attack_tree["minimal_cut_sets"][:3],
            "or_branches": [
                {
                    "branch_id": b["branch_id"],
                    "surface": b["surface_en"],
                    "hops": b["hops"],
                    "difficulty": b["overall_difficulty"],
                    "and_subgoals": [
                        {
                            "from": s["from_component"],
                            "to": s["component_id"],
                            "boundary": s["boundary"],
                            "stride": s["stride"],
                            "mitre": f"{s['mitre_tactic']}/{s['mitre_technique']}",
                            "pre": s["precondition"],
                            "post": s["postcondition"],
                            "defenses": s["defenses"],
                        }
                        for s in b["subgoals"]
                    ],
                }
                for b in attack_tree["branches"]
            ],
        },
        "attack_paths_hint": attack_paths_hint,
        "vulnerable_targets": vulnerable_targets,
        "security_posture_controls": _summarize_security_posture_controls(spec),
        "components": [
            {
                "id": c.id,
                "type": c.type.value,
                "zone": c.zone.value,
                "exposure": c.exposure,
                "criticality": c.criticality,
                "ip_address": c.ip_address,
                "vulnerabilities": list(c.vulnerabilities),
                "metadata": dict(c.metadata),
                "log_sources": [ls.value for ls in c.log_sources],
            }
            for c in selected_comps
        ],
        "edges": [
            {
                "source": e.source,
                "target": e.target,
                "protocol": e.protocol,
                "edge_type": e.edge_type,
                "allowed_ports": list(e.allowed_ports),
            }
            for e in selected_edges
        ],
    }


def generate_scenario_with_harness(
    prompt: str,
    spec: ArchitectureSpec,
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    *,
    attacker_profile: str | None = None,
    attack_goal: str | None = None,
    detail_level: str | None = None,
    stealth_level: str | None = None,
    threat_group: str | None = None,
    execution_mode: str = "kill_chain",
    attack_path_hops: list[str] | None = None,
    raw_steps_out: list[CustomScenarioStep] | None = None,
) -> tuple[CustomAttackScenario, Any]:
    """Compile a CustomAttackScenario with closed-world context, formal verification & 1-shot LLM repair."""
    from archsim.verifier import verify_custom_scenario

    cleaned_prompt = prompt.strip()
    if not cleaned_prompt:
        if attack_path_hops:
            cleaned_prompt = f"Attack path emulation: {' -> '.join(attack_path_hops)}"
        elif threat_group and threat_group.strip().lower() in THREAT_GROUP_PROFILES:
            cleaned_prompt = f"Threat group emulation: {THREAT_GROUP_PROFILES[threat_group.strip().lower()]['label']}"
        else:
            raise ValueError("Custom scenario prompt must not be empty.")

    fallback = build_fallback_custom_scenario(
        cleaned_prompt,
        spec,
        attacker_profile=attacker_profile,
        attack_goal=attack_goal,
        detail_level=detail_level,
        stealth_level=stealth_level,
        threat_group=threat_group,
        execution_mode=execution_mode,
        attack_path_hops=attack_path_hops,
    )
    if execution_mode == "atomic" and not use_llm:
        return fallback, verify_custom_scenario(fallback, spec)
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

    payload = _build_llm_scenario_context(cleaned_prompt, spec)
    valid_ids = {c.id for c in spec.components}
    allowed_sources = set(spec.detected_log_sources)
    comp_sources = {c.id: list(c.log_sources) for c in spec.components}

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
        component_log_sources=comp_sources,
        strict_no_fallback=not allow_fallback,
    )
    if raw_steps_out is not None:
        raw_steps_out.clear()
        raw_steps_out.extend(scenario.steps)
    scenario = scenario.model_copy(
        update={"steps": _infer_missing_movement_fields(scenario.steps, spec, actor_category=scenario.actor_category)}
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
                component_log_sources=comp_sources,
                strict_no_fallback=not allow_fallback,
            )
            repaired_raw = list(repaired_sc.steps)
            repaired_sc = repaired_sc.model_copy(
                update={"steps": _infer_missing_movement_fields(repaired_sc.steps, spec, actor_category=repaired_sc.actor_category)}
            )
            repaired_rep = verify_custom_scenario(repaired_sc, spec)
            if repaired_rep.passed:
                if raw_steps_out is not None:
                    raw_steps_out.clear()
                    raw_steps_out.extend(repaired_raw)
                repaired_rep.repair_attempts = repair_attempts
                repaired_rep.repairs = [
                    f"1-shot LLM repair resolved {len(report.errors)} scenario invariant error(s)"
                ]
                return repaired_sc, repaired_rep
        except LLMError:
            if not allow_fallback:
                raise

        if not allow_fallback:
            raise LLMError(
                f"LLM scenario failed invariant verification after repair: {report.errors[0].code} ({report.errors[0].message})"
            )
        if raw_steps_out is not None:
            raw_steps_out.clear()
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


def _bounded_scenario_id(base_id: str, suffix: str) -> str:
    clean_suffix = re.sub(r"[^a-z0-9_-]+", "_", suffix.strip().lower()).strip("_-") or "v"
    max_base = max(2, 48 - len(clean_suffix) - 1)
    trimmed = base_id[:max_base].rstrip("_-")
    if len(trimmed) < 2:
        trimmed = "sc"
    return f"{trimmed}_{clean_suffix}"


def _bounded_scenario_name(base_name: str, suffix: str) -> str:
    max_base = max(1, 120 - len(suffix))
    trimmed = base_name[:max_base].rstrip()
    return f"{trimmed}{suffix}"


def generate_scenarios_best_of_n(
    prompt: str,
    spec: ArchitectureSpec,
    *,
    num_candidates: int = 3,
    quality_mode: Literal["balanced", "deep"] = "deep",
    llm_client: LLMClient | None = None,
    use_llm: bool = True,
    allow_fallback: bool = True,
    lang: str = "en",
    attacker_profile: str | None = None,
    attack_goal: str | None = None,
    detail_level: str | None = None,
    stealth_level: str | None = None,
    threat_group: str | None = None,
    execution_mode: str = "kill_chain",
    attack_path_hops: list[str] | None = None,
) -> tuple[CustomAttackScenario, Any, list[dict[str, Any]]]:
    """Generate N scenario candidates (parallel for real HTTP clients), verify & score each, and pick best."""
    from archsim.scoring import score_scenario_candidate
    from archsim.verifier import verify_custom_scenario

    if quality_mode == "balanced":
        n = 1 if execution_mode == "atomic" else max(1, min(2, num_candidates))
        run_judge = True
        run_auto_refine = True
        refine_threshold = 82.0
    else:
        n = 1 if execution_mode == "atomic" else max(1, min(5, num_candidates))
        run_judge = True
        run_auto_refine = True
        refine_threshold = 96.0

    cleaned_prompt = prompt.strip()
    if not cleaned_prompt:
        if attack_path_hops:
            cleaned_prompt = f"Attack path emulation: {' -> '.join(attack_path_hops)}"
        elif threat_group and threat_group.strip().lower() in THREAT_GROUP_PROFILES:
            cleaned_prompt = f"Threat group emulation: {THREAT_GROUP_PROFILES[threat_group.strip().lower()]['label']}"
        else:
            raise ValueError("Scenario prompt must not be empty.")
    lang_hint = ""
    if lang == "ko":
        lang_hint = " [Output Language] Write scenario 'name' and 'description' in Korean (keep 'id', 'mitre_tactic', 'mitre_technique', 'action', and 'log_source' in English)."
    llm_prompt = f"{cleaned_prompt}{lang_hint}"

    pool: list[tuple[CustomAttackScenario, Any]] = []
    raw_steps_by_id: dict[str, list[CustomScenarioStep]] = {}
    seen_ids: set[str] = set()

    def _add_candidate(
        sc: CustomAttackScenario,
        rep: Any,
        raw_steps: list[CustomScenarioStep] | None = None,
    ) -> None:
        base_id = sc.id
        idx = 2
        while sc.id in seen_ids:
            sc = sc.model_copy(update={"id": _bounded_scenario_id(base_id, str(idx))})
            idx += 1
        seen_ids.add(sc.id)
        pool.append((sc, rep))
        if raw_steps is not None:
            raw_steps_by_id[sc.id] = raw_steps

    client = llm_client
    if client is None and use_llm:
        try:
            cfg = LLMConfig.from_env()
            if cfg is not None:
                client = OpenAICompatibleLLMClient(cfg)
        except LLMError:
            client = None

    raw_multi: Any = None
    multi_err: LLMError | None = None
    valid_ids = {c.id for c in spec.components}
    allowed_sources = set(spec.detected_log_sources)
    multi_prompt = (
        f"{_DSL_SYSTEM_PROMPT}\n"
        f"Generate {n - 1} ADDITIONAL distinct, realistic attack scenario variants for the same request. "
        "CRITICAL: NEVER skip a fronting WAF (never jump directly from external to a WAF-protected ALB/API-GW — that violates hard-gate perimeter rules). "
        "Differentiate variants legally by varying downstream hops (e.g. edge_waf -> api_gw vs edge_waf -> public_alb), "
        "evasion techniques, discovery/credential TTPs, or valid OR-branches from `attack_tree.or_branches` while keeping every edge and DMZ rule valid. "
        'Return ONLY a JSON object: {"candidates": [<scenario_obj_1>, ...]}.'
    )

    primary_raw: list[CustomScenarioStep] = []
    if n > 1 and client is not None and isinstance(client, OpenAICompatibleLLMClient):
        multi_payload_json = json.dumps(_build_llm_scenario_context(llm_prompt, spec), ensure_ascii=False)

        def _run_primary() -> tuple[CustomAttackScenario, Any]:
            return generate_scenario_with_harness(
                llm_prompt if use_llm else cleaned_prompt,
                spec,
                llm_client=client,
                use_llm=use_llm,
                allow_fallback=allow_fallback,
                attacker_profile=attacker_profile,
                attack_goal=attack_goal,
                detail_level=detail_level,
                stealth_level=stealth_level,
                threat_group=threat_group,
                execution_mode=execution_mode,
                attack_path_hops=attack_path_hops,
                raw_steps_out=primary_raw,
            )

        def _run_multi() -> Any:
            return client.complete_json(multi_prompt, multi_payload_json)

        with ThreadPoolExecutor(max_workers=2) as executor:
            fut_primary = executor.submit(_run_primary)
            fut_multi = executor.submit(_run_multi)
            primary_sc, primary_rep = fut_primary.result()
            try:
                raw_multi = fut_multi.result()
            except LLMError as exc:
                multi_err = exc
    else:
        primary_sc, primary_rep = generate_scenario_with_harness(
            llm_prompt if use_llm else cleaned_prompt,
            spec,
            llm_client=client,
            use_llm=use_llm,
            allow_fallback=allow_fallback,
            attacker_profile=attacker_profile,
            attack_goal=attack_goal,
            detail_level=detail_level,
            stealth_level=stealth_level,
            threat_group=threat_group,
            execution_mode=execution_mode,
            attack_path_hops=attack_path_hops,
            raw_steps_out=primary_raw,
        )
        if n > 1 and client is not None:
            multi_payload = _build_llm_scenario_context(llm_prompt, spec)
            try:
                raw_multi = client.complete_json(multi_prompt, json.dumps(multi_payload, ensure_ascii=False))
            except LLMError as exc:
                multi_err = exc

    _add_candidate(primary_sc, primary_rep, raw_steps=primary_raw or None)

    if n > 1:
        if multi_err is not None and not allow_fallback:
            raise multi_err
        raw_list = raw_multi.get("candidates") if isinstance(raw_multi, dict) else None
        if isinstance(raw_list, list):
            for idx_m, item in enumerate(raw_list[: n - 1], start=2):
                if not isinstance(item, dict):
                    continue
                fb = build_fallback_custom_scenario(
                    f"{cleaned_prompt} ({_MULTI_CANDIDATE_ANGLES[(idx_m - 1) % len(_MULTI_CANDIDATE_ANGLES)][1]})",
                    spec,
                )
                cand_sc = _sanitize_llm_scenario_payload(
                    item,
                    fb,
                    allowed_log_sources=allowed_sources,
                    valid_component_ids=valid_ids,
                    component_log_sources={c.id: list(c.log_sources) for c in spec.components},
                    strict_no_fallback=not allow_fallback,
                )
                cand_raw = list(cand_sc.steps)
                cand_sc = cand_sc.model_copy(
                    update={"steps": _infer_missing_movement_fields(cand_sc.steps, spec, actor_category=cand_sc.actor_category)}
                )
                _add_candidate(cand_sc, verify_custom_scenario(cand_sc, spec), raw_steps=cand_raw)

        if allow_fallback:
            angle_idx = 0
            while len(pool) < n and angle_idx < len(_MULTI_CANDIDATE_ANGLES):
                angle_tag, angle_hint = _MULTI_CANDIDATE_ANGLES[angle_idx]
                angle_idx += 1
                variant_sc = build_fallback_custom_scenario(
                    f"{cleaned_prompt} — focus: {angle_hint}",
                    spec,
                    attacker_profile=attacker_profile,
                    attack_goal=attack_goal,
                    detail_level=detail_level,
                    stealth_level=stealth_level,
                )
                variant_sc = variant_sc.model_copy(
                    update={
                        "id": _bounded_scenario_id(variant_sc.id, angle_tag),
                        "name": _bounded_scenario_name(variant_sc.name, f" ({angle_tag})"),
                    }
                )
                _add_candidate(variant_sc, verify_custom_scenario(variant_sc, spec))

    from archsim.scoring import apply_llm_judge_to_scores

    scores_by_id = {
        sc.id: score_scenario_candidate(
            sc,
            spec,
            rep,
            prompt=cleaned_prompt,
            raw_steps=raw_steps_by_id.get(sc.id),
        )
        for sc, rep in pool
    }
    def _build_judge_entry(sc: CustomAttackScenario, rep: Any) -> dict[str, Any]:
        return {
            "candidate_id": sc.id,
            "name": sc.name,
            "actor_category": sc.actor_category.value,
            "verifier_warnings": [f"[{w.code}] {w.target}: {w.message}" for w in rep.warnings],
            "steps": [
                {
                    "src": s.source_component or "external",
                    "dst": s.target_component or s.log_source.value,
                    "movement_type": s.movement_type or "",
                    "movement_vector": s.movement_vector or "",
                    "mitre": f"{s.mitre_tactic}/{s.mitre_technique}",
                    "log_source": s.log_source.value,
                    "action": s.action,
                    "outcome": s.outcome,
                    "severity": s.severity.value if hasattr(s.severity, "value") else str(s.severity),
                    "os_filter": s.os_filter,
                    "delay_seconds": s.delay_seconds,
                    "burst_count": s.burst_count,
                    "requires_facts": list(s.requires_facts),
                    "produces_facts": list(s.produces_facts),
                    "details": dict(s.details),
                }
                for s in sc.steps
            ],
        }

    judge_inputs = [_build_judge_entry(sc, rep) for sc, rep in pool]
    if run_judge:
        apply_llm_judge_to_scores(
            judge_inputs,
            scores_by_id,
            spec,
            llm_client=client,
            use_llm=use_llm,
            lang=lang,
            prompt=cleaned_prompt,
        )

    # Closed-loop Judge-guided 1-shot Auto-Refine when enabled and score < threshold or >=2 warnings
    pool.sort(key=lambda item: (scores_by_id[item[0].id].gate_passed, scores_by_id[item[0].id].total), reverse=True)
    top_sc, _top_rep = pool[0]
    top_score = scores_by_id[top_sc.id]
    rubric_weaknesses = [
        f"{m.key}: {m.points}/{round(m.weight * 100.0, 1)} ({m.explanation})"
        for m in top_score.metrics
        if m.raw_ratio < 0.99
    ]
    if (
        run_auto_refine
        and use_llm
        and client is not None
        and (
            top_score.total < refine_threshold
            or (top_score.llm_judge_score is not None and top_score.llm_judge_score < refine_threshold)
            or len(_top_rep.warnings) >= (1 if quality_mode == "deep" else 2)
        )
        and (
            top_score.llm_improvement_hint
            or top_score.llm_critiques
            or _top_rep.warnings
            or rubric_weaknesses
        )
        and execution_mode != "atomic"
    ):
        refine_payload = {
            "prompt": cleaned_prompt,
            "architecture": spec.name,
            "previous_scenario": top_sc.model_dump(mode="json"),
            "rubric_score": top_score.rubric_score,
            "rubric_weaknesses": rubric_weaknesses,
            "judge_score": top_score.llm_judge_score,
            "judge_critiques": list(top_score.llm_critiques),
            "judge_improvement_hint": top_score.llm_improvement_hint,
            "verifier_warnings": [f"[{w.code}] {w.target}: {w.message}" for w in _top_rep.warnings],
            "security_posture_controls": _summarize_security_posture_controls(spec),
            "edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "protocol": e.protocol,
                    "edge_type": e.edge_type,
                    "allowed_ports": list(e.allowed_ports),
                }
                for e in spec.edges[:50]
            ],
            "components": [
                {
                    "id": c.id,
                    "type": c.type.value,
                    "zone": c.zone.value,
                    "exposure": c.exposure,
                    "criticality": c.criticality,
                    "ip_address": c.ip_address,
                    "vulnerabilities": list(c.vulnerabilities),
                    "metadata": dict(c.metadata),
                    "log_sources": [ls.value for ls in c.log_sources],
                }
                for c in spec.components[:30]
            ],
            "instruction": (
                "Fix ALL rubric_weaknesses (especially eliminating extra same-node repeats so stalls <= 1 "
                "and filling missing triage fields), ALL judge_critiques, and ALL verifier_warnings. "
                "Do NOT repeat WAF->WAF or S3->S3/RDS->RDS; keep consistent private internal src_ip across "
                "internal hops, valid log_source per component, explicit vertical/horizontal movement_type "
                "and movement_vector, and closed Fact-Chaining."
            ),
        }
        try:
            raw_ref = client.complete_json(_DSL_SYSTEM_PROMPT, json.dumps(refine_payload, ensure_ascii=False))
            ref_sc = _sanitize_llm_scenario_payload(
                raw_ref,
                top_sc,
                allowed_log_sources=set(spec.detected_log_sources),
                valid_component_ids={c.id for c in spec.components},
                component_log_sources={c.id: list(c.log_sources) for c in spec.components},
            )
            ref_raw = list(ref_sc.steps)
            ref_steps = _infer_missing_movement_fields(ref_sc.steps, spec, actor_category=ref_sc.actor_category)
            ref_sc = ref_sc.model_copy(update={"steps": ref_steps})
            if ref_sc.id in seen_ids:
                ref_sc = ref_sc.model_copy(update={"id": _bounded_scenario_id(ref_sc.id, "refined")})
            ref_rep = verify_custom_scenario(ref_sc, spec)
            if ref_rep.passed:
                ref_score = score_scenario_candidate(
                    ref_sc,
                    spec,
                    ref_rep,
                    prompt=cleaned_prompt,
                    raw_steps=ref_raw,
                )
                ref_scores_map = {
                    top_sc.id: score_scenario_candidate(
                        top_sc,
                        spec,
                        _top_rep,
                        prompt=cleaned_prompt,
                        raw_steps=raw_steps_by_id.get(top_sc.id),
                    ),
                    ref_sc.id: ref_score,
                }
                apply_llm_judge_to_scores(
                    [
                        _build_judge_entry(top_sc, _top_rep),
                        _build_judge_entry(ref_sc, ref_rep),
                    ],
                    ref_scores_map,
                    spec,
                    llm_client=client,
                    use_llm=True,
                    lang=lang,
                    prompt=cleaned_prompt,
                )
                ref_total = ref_scores_map[ref_sc.id].total
                top_pair_total = ref_scores_map[top_sc.id].total
                if ref_total > top_pair_total or (
                    ref_total == top_pair_total and len(ref_rep.warnings) < len(_top_rep.warnings)
                ):
                    scores_by_id[top_sc.id] = ref_scores_map[top_sc.id]
                    pool.append((ref_sc, ref_rep))
                    scores_by_id[ref_sc.id] = ref_scores_map[ref_sc.id]
                    raw_steps_by_id[ref_sc.id] = ref_raw
        except LLMError:
            pass

    scored = [(sc, rep, scores_by_id[sc.id]) for sc, rep in pool]
    scored.sort(key=lambda item: (item[2].gate_passed, item[2].total, -len(item[1].warnings)), reverse=True)

    best_sc, best_rep, _ = scored[0]
    ranked_payload: list[dict[str, Any]] = []
    for rank, (sc, sc_rep, sc_score) in enumerate(scored, start=1):
        sc_dump = sc.model_dump(mode="json")
        ranked_payload.append(
            {
                "rank": rank,
                "selected": rank == 1,
                "id": sc.id,
                "name": sc.name,
                "description": sc.description,
                "actor_category": sc.actor_category.value,
                "step_count": len(sc.steps),
                "steps": sc_dump["steps"],
                "yaml": yaml.safe_dump({"scenarios": [sc_dump]}, sort_keys=False, allow_unicode=True),
                "verification": sc_rep.model_dump(mode="json"),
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
