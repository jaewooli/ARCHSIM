"""Shared models, Active Response state, MemoryRingSink, and preview helpers for Live SIEM Lab."""

from __future__ import annotations

import json
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

from archsim.llm.guardrails import (
    sanitize_actor_category,
    sanitize_actor_identity,
    sanitize_correlation_id,
    sanitize_event_details,
)
from archsim.models import LogSourceType, SecurityEvent
from archsim.siem.sinks import TelemetrySink

ActiveResponseActionType = Literal["block_ip", "isolate_host", "lock_user"]
_VALID_AR_ACTIONS = frozenset({"block_ip", "isolate_host", "lock_user"})


class MemoryRingSink(TelemetrySink):
    """Zero-network in-memory preview sink for dashboard Live Lab & automated testing."""

    def __init__(self, maxlen: int = 500) -> None:
        self.sink_type = "preview-only"
        self.target = "in-memory-preview"
        self.captured: deque[SecurityEvent] = deque(maxlen=maxlen)
        self._lock = threading.RLock()

    def send_batch(self, events: list[SecurityEvent]) -> tuple[int, int, list[str]]:
        if not events:
            return 0, 0, []
        total_bytes = 0
        with self._lock:
            for ev in events:
                self.captured.append(ev)
                total_bytes += len(json.dumps(ev.model_dump(mode="json"), ensure_ascii=False).encode("utf-8"))
        return total_bytes, 0, []


class ActiveResponseRule(BaseModel):
    """A live mitigation applied by an external SIEM/SOAR or Wazuh Active Response."""

    action_type: ActiveResponseActionType
    target: str
    reason: str = "SIEM/SOAR Active Response"
    applied_at: str


class ActiveResponseState:
    """Thread-safe active mitigation registry evaluated on every outgoing live event."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.blocked_ips: dict[str, ActiveResponseRule] = {}
        self.isolated_hosts: dict[str, ActiveResponseRule] = {}
        self.locked_users: dict[str, ActiveResponseRule] = {}

    def _bucket(self, action_type: ActiveResponseActionType) -> dict[str, ActiveResponseRule]:
        if action_type == "block_ip":
            return self.blocked_ips
        if action_type == "isolate_host":
            return self.isolated_hosts
        if action_type == "lock_user":
            return self.locked_users
        raise ValueError(f"Unsupported active response action_type '{action_type}'.")

    def apply_action(
        self,
        action_type: ActiveResponseActionType,
        target: str,
        reason: str = "SIEM/SOAR Active Response",
    ) -> ActiveResponseRule:
        cleaned = target.strip()
        if not cleaned:
            raise ValueError("Active response target must not be empty.")
        if action_type not in _VALID_AR_ACTIONS:
            raise ValueError(f"Unsupported active response action_type '{action_type}'.")
        rule = ActiveResponseRule(
            action_type=action_type,
            target=cleaned,
            reason=reason.strip() or "SIEM/SOAR Active Response",
            applied_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        with self._lock:
            self._bucket(action_type)[cleaned] = rule
        return rule

    def revoke_action(self, action_type: ActiveResponseActionType, target: str) -> bool:
        cleaned = target.strip()
        with self._lock:
            return self._bucket(action_type).pop(cleaned, None) is not None

    def clear(self) -> None:
        with self._lock:
            self.blocked_ips.clear()
            self.isolated_hosts.clear()
            self.locked_users.clear()

    def snapshot(self) -> dict[str, list[dict[str, Any]]]:
        with self._lock:
            return {
                "blocked_ips": [r.model_dump(mode="json") for r in self.blocked_ips.values()],
                "isolated_hosts": [r.model_dump(mode="json") for r in self.isolated_hosts.values()],
                "locked_users": [r.model_dump(mode="json") for r in self.locked_users.values()],
            }

    def evaluate_event(self, ev: SecurityEvent) -> tuple[bool, SecurityEvent]:
        """Apply active SIEM/SOAR mitigations to an event. Returns (mitigated, updated_event)."""
        with self._lock:
            ip_rule = self.blocked_ips.get(ev.src_ip)
            host_rule = self.isolated_hosts.get(ev.dst_component)
            if host_rule is None and ev.hostname:
                host_rule = self.isolated_hosts.get(ev.hostname)
            if host_rule is None:
                inst = ev.details.get("dst_instance")
                if isinstance(inst, str):
                    host_rule = self.isolated_hosts.get(inst)
            user_rule = None
            if ev.username and ev.username != "anonymous":
                user_rule = self.locked_users.get(ev.username)
                if user_rule is None:
                    _, stripped_user = sanitize_actor_identity(ev.actor_id, ev.username, True)
                    user_rule = self.locked_users.get(stripped_user)

        if ip_rule is None and host_rule is None and user_rule is None:
            return False, ev

        updated = ev.model_copy(deep=True)
        if ip_rule is not None:
            updated.outcome = "blocked"
            updated.details["defense_control"] = "Active Response (Firewall/WAF)"
            updated.details["active_response_action"] = "block_ip"
            updated.details["defense_reason"] = ip_rule.reason
            if updated.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
                updated.details["status_code"] = 403
            return True, updated

        if host_rule is not None:
            updated.outcome = "blocked"
            updated.details["defense_control"] = "Active Response (EDR Host Isolation)"
            updated.details["active_response_action"] = "isolate_host"
            updated.details["defense_reason"] = host_rule.reason
            if updated.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
                updated.details["status_code"] = 503
                updated.details["failure_reason"] = "host_isolated_service_unavailable"
            return True, updated

        assert user_rule is not None
        updated.outcome = "failure"
        updated.details["failure_reason"] = "account_locked_by_soar"
        updated.details["defense_control"] = "Active Response (IdP Account Lock)"
        updated.details["active_response_action"] = "lock_user"
        updated.details["defense_reason"] = user_rule.reason
        return True, updated


class InjectedAttackRecord(BaseModel):
    """Ground-truth metadata for an injected (or re-injected) attack scenario."""

    injection_id: str
    scenario_id: str
    seed: int
    injected_at: str
    status: Literal["running", "completed", "contained_by_soar"] = "running"
    total_steps: int = 0
    delivered_steps: int = 0
    blocked_steps: int = 0
    blocked_by_action: str | None = None
    contained_at: str | None = None
    attacker_ips: list[str] = Field(default_factory=list)
    compromised_users: list[str] = Field(default_factory=list)
    sanitized_users: list[str] = Field(default_factory=list)
    target_components: list[str] = Field(default_factory=list)
    target_hosts: list[str] = Field(default_factory=list)
    delivered_targets: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    reinjected_from: str | None = None
    from_drill: bool = False
    evasion_attempted: bool = False
    evasion_count: int = 0


class ScheduledDrillStep(BaseModel):
    """One timed attack step inside a Purple-Team blind drill."""

    step_index: int
    scenario_id: str
    trigger_mono: float
    trigger_at: str
    time_scale: float = 2.0
    seed: int
    status: Literal["scheduled", "injected", "cancelled"] = "scheduled"
    injection_id: str | None = None


def build_wazuh_setup_snippet(port: int = 514, api_port: int = 8000) -> dict[str, str]:
    """Generate copy-pasteable Wazuh remote syslog & Active Response webhook snippets."""
    scheme_http = "http" + "://"
    ossec_xml = (
        "<ossec_config>\n"
        "  <remote>\n"
        "    <connection>syslog</connection>\n"
        f"    <port>{port}</port>\n"
        "    <protocol>udp</protocol>\n"
        "    <allowed-ips>0.0.0.0/0</allowed-ips>\n"
        "    <local_ip>any</local_ip>\n"
        "  </remote>\n"
        "</ossec_config>"
    )
    ar_curl = (
        f"curl -X POST {scheme_http}127.0.0.1:{api_port}/api/v1/live/actions \\\n"
        '  -H "Content-Type: application/json" \\\n'
        '  -d \'{"action_type":"block_ip","target":"<ATTACKER_IP>","reason":"Wazuh Active Response"}\''
    )
    return {
        "ossec_remote_xml": ossec_xml,
        "active_response_curl": ar_curl,
        "virtual_agent_info": (
            "Wazuh Virtual Agent Fleet uses 1515/tcp (wazuh-authd TLS enrollment) "
            "and 1514/tcp (wazuh-remoted AES-256-CBC keep-alive + log channel) "
            "so virtual hosts appear as Active agents in the Wazuh Endpoints tab."
        ),
    }


def _preview_entry(ev: SecurityEvent, strip_labels: bool) -> dict[str, Any]:
    _, safe_user = sanitize_actor_identity(ev.actor_id, ev.username, strip_labels)
    safe_cat = sanitize_actor_category(ev.actor_category.value, strip_labels)
    safe_details = sanitize_event_details(ev.details, strip_labels, safe_user)
    safe_corr = sanitize_correlation_id(ev.correlation_id, strip_labels) if ev.correlation_id else None
    entry: dict[str, Any] = {
        "event_id": ev.event_id,
        "timestamp": ev.timestamp.isoformat().replace("+00:00", "Z"),
        "hostname": ev.hostname or ev.dst_component,
        "dst_component": ev.dst_component,
        "log_source": ev.log_source.value,
        "username": safe_user,
        "actor_category": safe_cat,
        "src_ip": ev.src_ip,
        "event_type": ev.event_type,
        "action": ev.action,
        "outcome": ev.outcome,
        "severity": ev.severity.value,
        "correlation_id": safe_corr,
        "active_response_action": safe_details.get("active_response_action"),
        "defense_control": safe_details.get("defense_control"),
    }
    if not strip_labels and ev.labels:
        entry["labels"] = dict(ev.labels)
    return entry
