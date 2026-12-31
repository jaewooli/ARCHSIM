from __future__ import annotations

import atexit
import heapq
import json
import random
import threading
import time
import uuid
from collections import deque
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, Field

from archsim.catalog import ATTACK_SCENARIOS
from archsim.guardrails import (
    sanitize_actor_category,
    sanitize_actor_identity,
    sanitize_correlation_id,
    sanitize_event_details,
)
from archsim.llm_content import DomainContext, TelemetryPlan, generate_telemetry_plan, summarize_telemetry_plan
from archsim.models import (
    ActorCategory,
    ActorNature,
    ArchitectureSpec,
    AssetType,
    BehaviorProfile,
    EndpointProfile,
    LogSourceType,
    MockActor,
    ScaleConfig,
    SecurityEvent,
    Severity,
    VolumeProfile,
)
from archsim.simulator import _apply_defense_outcome, _prepare_simulation_context
from archsim.simulator.adaptive import apply_adaptive_evasion
from archsim.simulator.baseline import generate_baseline_event, select_weighted_log_source
from archsim.simulator.cross_hop import expand_downstream_hops, expand_threat_ingress_hops
from archsim.simulator.gray_area import diurnal_hour_weight, iter_gray_area_events
from archsim.simulator.infra_noise import _pick_bg_event
from archsim.simulator.sessions import generate_baseline_session
from archsim.simulator.threats import generate_threat_chain
from archsim.simulator.world_state import (
    WorldStateTracker,
    attach_session_fingerprints,
    iter_world_state_ripple_events,
)
from archsim.sinks import SinkError, TelemetrySink

if TYPE_CHECKING:
    from archsim.simulator.context import TopologyContext
    from archsim.simulator.dsl import CustomAttackScenario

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


def _synthesize_actor_for_scenario(
    scenario_id: str,
    spec: ArchitectureSpec,
    seed: int,
    custom_scenarios: Mapping[str, CustomAttackScenario] | None,
    *,
    existing_hosts: list[dict[str, Any]] | None = None,
) -> MockActor:
    rng = random.Random(seed + 7919)
    custom_def = custom_scenarios.get(scenario_id) if custom_scenarios else None
    sc_spec = ATTACK_SCENARIOS.get(scenario_id)
    cat = (
        custom_def.actor_category
        if custom_def is not None
        else (sc_spec.actor_category if sc_spec is not None else ActorCategory.EXTERNAL_ATTACKER)
    )
    all_sources = list(spec.detected_log_sources) or [LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH]
    is_internal = cat in (
        ActorCategory.COMPROMISED_ENDPOINT,
        ActorCategory.INSIDER_THREAT,
        ActorCategory.COMPROMISED_SERVICE,
    )
    if is_internal:
        src_ip = f"10.20.{rng.randint(1, 200)}.{rng.randint(10, 240)}"
        username = f"emp_{rng.choice(('j.kim', 'm.park', 's.lee', 'a.chen'))}"
        geo = "KR"
    else:
        src_ip = f"{rng.choice((45, 91, 103, 185, 198, 203))}.{rng.randint(10, 240)}.{rng.randint(1, 245)}.{rng.randint(2, 245)}"
        username = "anonymous"
        geo = rng.choice(("RU", "CN", "NL", "DE", "US"))

    endpoint: EndpointProfile | None = None
    if cat in (ActorCategory.COMPROMISED_ENDPOINT, ActorCategory.INSIDER_THREAT):
        ep_candidates = [
            h for h in (existing_hosts or [])
            if str(h.get("type") or "").startswith("endpoint:")
        ]
        if ep_candidates:
            chosen_ep = ep_candidates[rng.randrange(len(ep_candidates))]
            ep_host = str(chosen_ep.get("instance_id") or chosen_ep.get("fqdn") or f"WS-LIVE-{rng.randint(10, 99)}")
            ep_os_raw = str(chosen_ep.get("os_type") or "windows").lower()
            ep_os: Literal["windows", "macos", "linux"] = (
                "macos" if "mac" in ep_os_raw or "darwin" in ep_os_raw else ("linux" if "linux" in ep_os_raw else "windows")
            )
            ep_ip = str(chosen_ep.get("ip") or src_ip)
            src_ip = ep_ip
            endpoint = EndpointProfile(
                hostname=ep_host,
                os_type=ep_os,
                os_version=str(chosen_ep.get("os_version") or "Windows 11 23H2"),
                edr_vendor=str(chosen_ep.get("edr_vendor") or "crowdstrike"),
                edr_agent_id=f"aid-{seed % 10000:04d}{rng.randint(10, 99)}",
                local_ip=ep_ip,
                mac_address=f"02:00:00:{rng.randint(10, 99):02x}:{rng.randint(10, 99):02x}:{rng.randint(10, 99):02x}",
            )
        else:
            step_os = next(
                (st.os_filter for st in custom_def.steps if st.os_filter != "any"),
                "windows",
            ) if custom_def is not None else "windows"
            ep_ver = (
                "macOS 14.5" if step_os == "macos" else ("Ubuntu 22.04" if step_os == "linux" else "Windows 11 23H2")
            )
            endpoint = EndpointProfile(
                hostname=f"WS-LIVE-{rng.randint(10, 99)}",
                os_type=step_os,  # type: ignore[arg-type]
                os_version=ep_ver,
                edr_vendor="crowdstrike",
                edr_agent_id=f"aid-{seed % 10000:04d}{rng.randint(10, 99)}",
                local_ip=src_ip,
                mac_address=f"02:00:00:{rng.randint(10, 99):02x}:{rng.randint(10, 99):02x}:{rng.randint(10, 99):02x}",
            )

    return MockActor(
        actor_id=f"live_threat_{seed % 10000:04d}",
        category=cat,
        nature=ActorNature.THREAT,
        display_name=f"Live Threat Actor ({scenario_id})",
        username=username,
        role="threat_actor",
        source_ip=src_ip,
        geo_country=geo,
        endpoint=endpoint,
        behavior=BehaviorProfile(
            target_components=[c.id for c in spec.components[:6]],
            activity_level="high",
            privilege_level="admin" if cat == ActorCategory.INSIDER_THREAT else "standard",
        ),
        log_sources=all_sources,
        is_threat=True,
        assigned_scenario=scenario_id,
        mitre_techniques=list(sc_spec.mitre_techniques) if sc_spec is not None else [],
    )


def _generate_endpoint_bg_event(
    rng: random.Random,
    actor: MockActor,
    ts: datetime,
    seq: int,
    seed: int,
    domain: DomainContext | str,
) -> SecurityEvent:
    corporate_domain = domain if isinstance(domain, str) else (domain.corporate_domain or 'internal.local')
    dom_ctx = None if isinstance(domain, str) else domain
    """Generate realistic OS-native background telemetry for one corporate workstation agent."""
    ep = actor.endpoint
    assert ep is not None
    os_low = (ep.os_type or "linux").lower()
    ev_id = f"epbg-{seed}-{seq}-{ep.hostname[-4:]}"
    base_details: dict[str, Any] = {
        "os_type": ep.os_type,
        "os_version": ep.os_version,
        "edr_vendor": ep.edr_vendor,
        "dst_instance": ep.hostname,
        "telemetry_kind": "endpoint_os_background",
    }
    if "win" in os_low:
        pick = seq % 6
        if pick == 0:
            src = LogSourceType.IDP_AUTH
            event_type = "windows_logon_session"
            action = "logon"
            details = {**base_details, "event_id": 4624, "logon_type": 3, "auth_protocol": "Kerberos", "channel": "Security"}
        elif pick == 1:
            src = LogSourceType.IDP_AUTH
            event_type = "windows_logoff_session"
            action = "logoff"
            details = {**base_details, "event_id": 4634, "logon_type": 3, "auth_protocol": "Kerberos", "channel": "Security"}
        elif pick == 2:
            if actor.category == ActorCategory.SECURITY_AGENT:
                win_pool = ["falcon-sensor.exe", "osqueryd.exe", "trivy.exe", "MsMpEng.exe"]
            elif actor.category == ActorCategory.PRIVILEGED_ADMIN:
                win_pool = ["pwsh.exe", "kubectl.exe", "ssh.exe", "mmc.exe"]
            else:
                win_pool = [p[1] for p in (dom_ctx.benign_win_processes if dom_ctx else [])] + ["OUTLOOK.EXE", "EXCEL.EXE", "Teams.exe", "chrome.exe"]
            proc = rng.choice(win_pool)
            src = LogSourceType.EDR_PROCESS
            event_type = "windows_process_create"
            action = "process_start"
            details = {
                **base_details,
                "event_id": 4688,
                "process_name": proc,
                "command_line": f"C:\\Windows\\System32\\{proc}",
                "channel": "Security",
            }
        elif pick == 3:
            win_pool = [p[1] for p in (dom_ctx.benign_win_processes if dom_ctx else [])] + ["svchost.exe", "WmiPrvSE.exe", "MsMpEng.exe", "chrome.exe"]
            proc = rng.choice(win_pool)
            src = LogSourceType.EDR_PROCESS
            event_type = "sysmon_process_create"
            action = "process_start"
            details = {
                **base_details,
                "event_id": 1,
                "process_name": proc,
                "command_line": f"C:\\Windows\\System32\\{proc}",
                "channel": "Microsoft-Windows-Sysmon/Operational",
            }
        elif pick == 4:
            src = LogSourceType.EDR_NETWORK
            event_type = "sysmon_network_connect"
            action = "connect"
            details = {
                **base_details,
                "event_id": 3,
                "dst_port": 443,
                "protocol": "tcp",
                "channel": "Microsoft-Windows-Sysmon/Operational",
            }
        else:
            src = LogSourceType.EDR_DNS
            event_type = "sysmon_dns_query"
            action = "dns_query"
            details = {
                **base_details,
                "event_id": 22,
                "query_name": rng.choice(
                    [f"portal.{corporate_domain}", f"metrics.{corporate_domain}", "settings-win.data.microsoft.com"]
                     + (list(dom_ctx.benign_domains[:6]) if dom_ctx else [])
                ),
                "channel": "Microsoft-Windows-Sysmon/Operational",
            }
        vendor = "microsoft_windows"
    else:
        pick = seq % 3
        if pick == 0:
            if actor.category == ActorCategory.SECURITY_AGENT:
                unix_base = ["falcon-sensor", "osqueryd", "trivy", "cspm-scanner"]
            elif actor.category == ActorCategory.PRIVILEGED_ADMIN:
                unix_base = ["kubectl", "ssh", "ansible", "sudo", "docker"]
            else:
                unix_base = ["launchd", "Slack", "osqueryd"] if "mac" in os_low else ["systemd", "cron", "osqueryd"]
                if dom_ctx and dom_ctx.benign_unix_processes:
                    unix_base = [p[1] for p in dom_ctx.benign_unix_processes[:6]] + unix_base
            proc = rng.choice(unix_base)
            src = LogSourceType.EDR_PROCESS
            event_type = "endpoint_daemon_process"
            action = "process_start"
            details = {**base_details, "process_name": proc, "command_line": f"/usr/sbin/{proc}"}
        elif pick == 1:
            src = LogSourceType.EDR_DNS
            event_type = "endpoint_dns_query"
            action = "dns_query"
            details = {
                **base_details,
                "query_name": rng.choice(
                    ("ocsp.apple.com" if "mac" in os_low else f"ntp.{corporate_domain}", f"metrics.{corporate_domain}")
                ),
            }
        else:
            src = LogSourceType.EDR_NETWORK
            event_type = "endpoint_edr_checkin"
            action = "connect"
            target_dom = rng.choice([f"edr.{corporate_domain}"] + (list(dom_ctx.benign_domains[:6]) if dom_ctx else []))
            details = {**base_details, "dst_port": 443, "protocol": "tcp", "domain": target_dom}
        vendor = ep.edr_vendor or "crowdstrike"

    return SecurityEvent(
        event_id=ev_id,
        timestamp=ts,
        log_source=src,
        vendor=vendor,
        event_type=event_type,
        action=action,
        outcome="success",
        severity=Severity.INFO,
        actor_id=actor.actor_id,
        actor_category=actor.category,
        username=actor.username,
        src_ip=ep.local_ip,
        dst_ip=ep.local_ip,
        dst_component="endpoint",
        hostname=ep.hostname,
        details=details,
    )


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


class LiveSessionManager:
    """Thread-safe controller for a single continuous `now`-anchored SIEM telemetry lab session."""

    def __init__(self) -> None:
        self._lifecycle_lock = threading.RLock()
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._sink: TelemetrySink | None = None

        self._running = False
        self._started_at: datetime | None = None
        self._started_mono: float = 0.0
        self._speed: float = 1.0
        self._tick_seconds: float = 1.0
        self._strip_labels: bool = True
        self._architecture_name: str = ""
        self._sink_type: str = "preview-only"
        self._sink_target: str = ""
        self._sink_port: int = 514

        self._spec: ArchitectureSpec | None = None
        self._cfg: ScaleConfig | None = None
        self._plan: TelemetryPlan | None = None
        self._ctx: TopologyContext | None = None
        self._rng: random.Random = random.Random(42)
        self._actors: list[MockActor] = []
        self._benign_actors: list[MockActor] = []
        self._benign_by_category: dict[ActorCategory, list[MockActor]] = {}
        self._benign_cat_cursor: int = 0
        self._virtual_hosts: list[dict[str, Any]] = []
        self._siem_servers: list[dict[str, Any]] = []
        self._custom_scenarios: dict[str, CustomAttackScenario] = {}

        self._active_responses = ActiveResponseState()
        self._world_state = WorldStateTracker()
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=200)
        self._attack_queue: list[tuple[float, int, str, SecurityEvent]] = []
        self._queue_seq = 0
        self._episode_queue: list[tuple[float, int, SecurityEvent]] = []
        self._ep_queue_seq = 0
        self._gray_area_pool: deque[SecurityEvent] = deque()
        self._tick_counter = 0
        self._injections: dict[str, InjectedAttackRecord] = {}
        self._injection_order: list[str] = []
        self._injection_custom_map: dict[str, dict[str, CustomAttackScenario]] = {}
        self._contained_injections: set[str] = set()
        self._scenario_run_counts: dict[str, int] = {}

        self._drill_id: str | None = None
        self._drill_active: bool = False
        self._drill_blind: bool = True
        self._drill_steps: list[ScheduledDrillStep] = []
        self._drill_custom_map: dict[str, CustomAttackScenario] = {}
        self._action_history: list[dict[str, Any]] = []
        self._active_mission_id: str | None = None
        self._mission_lang: str = "en"
        self._live_hits_by_component: dict[str, int] = {}

        self._events_sent = 0
        self._failed_events = 0
        self._bytes_sent = 0
        self._bg_seq = 0
        self._baseline_seq = 0
        self._comp_bg_cursor = 0
        self._ep_bg_cursor = 0
        self._last_error: str | None = None
        self._last_tick_at: str | None = None
        self._events_per_agent_per_min: float | None = None
        self._max_events_per_tick: int = 1500
        self._max_duration_minutes: float = 0.0
        self._auto_stop_mono: float | None = None
        self._auto_stopped: bool = False
        self._adaptive_evasion: bool = False

    def start(
        self,
        spec: ArchitectureSpec,
        scale: ScaleConfig | None,
        sink: TelemetrySink,
        *,
        speed: float = 1.0,
        tick_seconds: float = 1.0,
        strip_labels: bool = True,
        events_per_agent_per_min: float | None = None,
        max_events_per_tick: int = 1500,
        max_duration_minutes: float = 0.0,
        telemetry_plan: TelemetryPlan | None = None,
        lang: str = "en",
        use_llm: bool = True,
        allow_fallback: bool = True,
        custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
        adaptive_evasion: bool = False,
    ) -> dict[str, Any]:
        """Start (or replace) the continuous `now`-anchored live telemetry stream."""
        if speed <= 0:
            raise ValueError("speed must be > 0.")
        if tick_seconds <= 0:
            raise ValueError("tick_seconds must be > 0.")
        if max_duration_minutes < 0:
            raise ValueError("max_duration_minutes must be >= 0.")
        if events_per_agent_per_min is not None and events_per_agent_per_min < 0:
            raise ValueError("events_per_agent_per_min must be >= 0.")
        if max_events_per_tick < 10:
            raise ValueError("max_events_per_tick must be >= 10.")

        with self._lifecycle_lock:
            return self._start_locked(
                spec,
                scale if scale is not None else ScaleConfig(),
                sink,
                speed=speed,
                tick_seconds=tick_seconds,
                strip_labels=strip_labels,
                events_per_agent_per_min=events_per_agent_per_min,
                max_events_per_tick=max_events_per_tick,
                max_duration_minutes=max_duration_minutes,
                use_llm=use_llm,
                allow_fallback=allow_fallback,
                lang=lang,
                telemetry_plan=telemetry_plan,
                custom_scenarios=custom_scenarios,
                adaptive_evasion=adaptive_evasion,
            )

    def _start_locked(
        self,
        spec: ArchitectureSpec,
        scale: ScaleConfig,
        sink: TelemetrySink,
        *,
        speed: float,
        tick_seconds: float,
        strip_labels: bool,
        events_per_agent_per_min: float | None,
        max_events_per_tick: int,
        max_duration_minutes: float,
        use_llm: bool,
        allow_fallback: bool,
        lang: str,
        telemetry_plan: TelemetryPlan | None,
        custom_scenarios: Mapping[str, CustomAttackScenario] | None,
        adaptive_evasion: bool = False,
    ) -> dict[str, Any]:
        self.stop()

        resolved_plan = (
            telemetry_plan
            if telemetry_plan is not None
            else generate_telemetry_plan(spec, use_llm=use_llm, allow_fallback=allow_fallback, lang=lang)
        )
        cfg, plan, pred, rng, ctx, _start_dt, _window_sec, _end_dt = _prepare_simulation_context(
            spec,
            scale,
            prediction=None,
            telemetry_plan=resolved_plan,
            llm_client=None,
            use_llm=False,
            allow_fallback=allow_fallback,
            custom_scenarios=custom_scenarios,
        )

        from archsim.wazuh_agent import classify_wazuh_collection_role

        has_actor_endpoints = any(a.endpoint is not None for a in pred.actors)
        ports_by_comp: dict[str, set[int]] = {}
        for edge in spec.edges:
            if edge.allowed_ports:
                bucket = ports_by_comp.setdefault(edge.target, set())
                for p_num in edge.allowed_ports:
                    if isinstance(p_num, int) and 1 <= p_num <= 65535:
                        bucket.add(p_num)

        virtual_hosts: list[dict[str, Any]] = []
        seen_host_ids: set[str] = set()
        def _ip_subnet24(ip_addr: str) -> str:
            parts = ip_addr.strip().split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24" if len(parts) == 4 and all(p.isdigit() for p in parts) else ""

        for comp in spec.components:
            if comp.type == AssetType.WORKSTATION and has_actor_endpoints:
                continue
            pool = ctx.instance_pools.get(comp.id, [])
            role = classify_wazuh_collection_role(comp.type.value, comp.vendor)
            comp_ports = sorted(ports_by_comp.get(comp.id, set()))
            for ep in pool:
                if ep.instance_id not in seen_host_ids:
                    seen_host_ids.add(ep.instance_id)
                    virtual_hosts.append(
                        {
                            "component_id": comp.id,
                            "instance_id": ep.instance_id,
                            "ip": ep.ip_address,
                            "fqdn": ep.fqdn or ep.instance_id,
                            "type": comp.type.value,
                            "vendor": comp.vendor,
                            "collection_role": role,
                            "subnet_cidr": _ip_subnet24(ep.ip_address),
                            "vulnerabilities": list(comp.vulnerabilities),
                            "exposure": comp.exposure,
                            "criticality": comp.criticality or "tier2_standard",
                            "zone": comp.zone.value,
                            "metadata": dict(comp.metadata),
                            "ports": list(comp_ports),
                        }
                    )
        for actor in pred.actors:
            if actor.endpoint is not None and actor.endpoint.hostname not in seen_host_ids:
                seen_host_ids.add(actor.endpoint.hostname)
                ep_type = f"endpoint:{actor.endpoint.os_type}"
                virtual_hosts.append(
                    {
                        "component_id": "endpoint",
                        "instance_id": actor.endpoint.hostname,
                        "ip": actor.endpoint.local_ip,
                        "fqdn": actor.endpoint.hostname,
                        "type": ep_type,
                        "os_type": actor.endpoint.os_type,
                        "os_version": actor.endpoint.os_version,
                        "edr_vendor": actor.endpoint.edr_vendor,
                        "department": actor.department or "General",
                        "actor_category": actor.category.value,
                        "subnet_cidr": _ip_subnet24(actor.endpoint.local_ip),
                        "collection_role": classify_wazuh_collection_role(ep_type),
                    }
                )
        siem_servers = [h for h in virtual_hosts if h.get("collection_role") == "siem_manager"]

        benign = [a for a in pred.actors if not a.is_threat]
        if not benign:
            benign = list(pred.actors)

        provision_fn = getattr(sink, "provision_hosts", None)
        if callable(provision_fn):
            provision_fn(virtual_hosts)

        with self._lock:
            self._stop_event = threading.Event()
            self._sink = sink
            self._running = True
            self._started_at = datetime.now(timezone.utc)
            self._started_mono = time.monotonic()
            self._speed = speed
            self._tick_seconds = tick_seconds
            self._strip_labels = strip_labels
            self._architecture_name = spec.name
            self._sink_type = sink.sink_type
            self._sink_target = sink.target
            self._sink_port = int(getattr(sink, "port", 514) or 514)

            self._spec = spec
            self._cfg = cfg
            self._plan = plan
            self._ctx = ctx
            self._rng = rng
            self._actors = list(pred.actors)
            self._benign_actors = benign
            by_cat: dict[ActorCategory, list[MockActor]] = {}
            for _ba in benign:
                by_cat.setdefault(_ba.category, []).append(_ba)
            self._benign_by_category = by_cat
            self._benign_cat_cursor = 0
            self._virtual_hosts = virtual_hosts
            self._siem_servers = siem_servers
            self._custom_scenarios = dict(custom_scenarios) if custom_scenarios else {}

            self._active_responses = ActiveResponseState()
            self._world_state = WorldStateTracker()
            self._recent_events.clear()
            self._attack_queue.clear()
            self._queue_seq = 0
            self._episode_queue.clear()
            self._ep_queue_seq = 0
            self._gray_area_pool.clear()
            self._tick_counter = 0
            self._injections.clear()
            self._injection_order.clear()
            self._injection_custom_map.clear()
            self._contained_injections.clear()
            self._scenario_run_counts.clear()

            self._drill_id = None
            self._drill_active = False
            self._drill_blind = True
            self._drill_steps.clear()
            self._drill_custom_map.clear()
            self._action_history.clear()
            self._active_mission_id = None
            self._mission_lang = lang
            self._live_hits_by_component.clear()

            self._events_sent = 0
            self._failed_events = 0
            self._bytes_sent = 0
            self._bg_seq = 0
            self._baseline_seq = 0
            self._comp_bg_cursor = 0
            self._ep_bg_cursor = 0
            self._last_error = None
            self._last_tick_at = None
            self._events_per_agent_per_min = (
                float(events_per_agent_per_min)
                if events_per_agent_per_min is not None and events_per_agent_per_min > 0
                else None
            )
            self._max_events_per_tick = int(max(10, min(5000, max_events_per_tick)))
            self._max_duration_minutes = float(max_duration_minutes)
            self._auto_stop_mono = (
                self._started_mono + self._max_duration_minutes * 60.0
                if self._max_duration_minutes > 0
                else None
            )
            self._auto_stopped = False
            self._adaptive_evasion = bool(adaptive_evasion)

            self._thread = threading.Thread(
                target=self._run_loop,
                args=(self._stop_event,),
                name="archsim-live-engine",
                daemon=True,
            )
            self._thread.start()

        set_ar_cb = getattr(sink, "set_active_response_callback", None)
        if callable(set_ar_cb):
            def _handle_ar_callback(act: str, tgt: str, rsn: str) -> None:
                if act.startswith("revoke:"):
                    self.revoke_action(act[len("revoke:") :], tgt)  # type: ignore[arg-type]
                else:
                    self.apply_action(act, tgt, rsn)  # type: ignore[arg-type]

            set_ar_cb(_handle_ar_callback)

        return self.status()

    def stop(self) -> dict[str, Any]:
        """Stop the active live telemetry session and close its sink cleanly."""
        with self._lock:
            thread = self._thread
            stop_ev = self._stop_event
            sink = self._sink
            self._running = False
            self._thread = None
            self._sink = None
            self._drill_active = False
            for step in self._drill_steps:
                if step.status == "scheduled":
                    step.status = "cancelled"
            stop_ev.set()

        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=3.0)
        if sink is not None:
            try:
                sink.close()
            except Exception:
                pass
        return self.status()

    def _effective_active_hosts(self) -> int:
        sink = self._sink
        summary_fn = getattr(sink, "agent_summary", None) if sink is not None else None
        if callable(summary_fn):
            try:
                enrolled = int(summary_fn().get("enrolled_count") or 0)
                if enrolled > 0:
                    return enrolled
            except Exception:
                pass
        return max(1, len(self._virtual_hosts) or len(self._benign_actors))

    def _pick_benign_actor_locked(self, rng: random.Random) -> MockActor:
        """Stratified round-robin across benign ActorCategory buckets so rare actors stay visible."""
        if self._benign_by_category:
            cats = list(self._benign_by_category.keys())
            chosen_cat = cats[self._benign_cat_cursor % len(cats)]
            self._benign_cat_cursor += 1
            return rng.choice(self._benign_by_category[chosen_cat])
        return rng.choice(self._benign_actors)

    def _compute_tick_counts(self, now: datetime) -> tuple[int, int]:
        cfg = self._cfg
        if cfg is None:
            return 2, 1
        active_hosts = self._effective_active_hosts()
        diurnal = max(0.5, diurnal_hour_weight(now.hour) / 1.3)
        speed_mult = max(0.25, min(20.0, self._speed))
        if self._events_per_agent_per_min is not None:
            epm = self._events_per_agent_per_min
            max_t = min(self._max_events_per_tick, 5000)
            min_t = max(2, active_hosts // 8)
        elif cfg.volume_profile == VolumeProfile.COMPACT:
            epm = 15.0
            max_t = min(120, self._max_events_per_tick)
            min_t = 2
        elif cfg.volume_profile == VolumeProfile.REALISTIC:
            epm = 60.0
            max_t = min(self._max_events_per_tick, 5000)
            min_t = max(2, active_hosts // 8)
        else:
            epm = 240.0
            max_t = min(self._max_events_per_tick, 5000)
            min_t = max(2, active_hosts // 8)
        per_agent_eps = (epm / 60.0) * diurnal * speed_mult
        raw_total = int(round(active_hosts * per_agent_eps * self._tick_seconds))
        total = max(min_t, min(max_t, raw_total))
        bg_count = max(1, int(round(total * 0.55)))
        baseline_count = max(1, total - bg_count)
        return baseline_count, bg_count

    def _tick_once(self) -> None:
        now = datetime.now(timezone.utc)
        now_mono = time.monotonic()
        batch: list[SecurityEvent] = []

        with self._lock:
            if not self._running or self._spec is None or self._ctx is None or self._plan is None or self._cfg is None:
                return
            sink = self._sink
            spec = self._spec
            ctx = self._ctx
            plan = self._plan
            cfg = self._cfg
            rng = self._rng
            strip_labels = self._strip_labels
            fallback_sources = spec.detected_log_sources or [LogSourceType.HTTP_ACCESS, LogSourceType.IDP_AUTH]

            due_steps = [
                step
                for step in self._drill_steps
                if step.status == "scheduled" and step.trigger_mono <= now_mono
            ]
            if due_steps:
                drill_custom = dict(self._drill_custom_map)
                for step in due_steps:
                    try:
                        inj_rec = self.inject_attack(
                            step.scenario_id,
                            seed=step.seed,
                            time_scale=step.time_scale,
                            custom_scenarios=drill_custom or None,
                            from_drill=True,
                        )
                        step.status = "injected"
                        step.injection_id = str(inj_rec["injection_id"])
                    except (ValueError, RuntimeError):
                        step.status = "cancelled"
                if not any(s.status == "scheduled" for s in self._drill_steps) and not any(
                    r.from_drill and r.status == "running" for r in self._injections.values()
                ):
                    self._drill_active = False

            while self._attack_queue and self._attack_queue[0][0] <= now_mono:
                _deliver_at, _seq, inj_id, raw_ev = heapq.heappop(self._attack_queue)
                rec = self._injections.get(inj_id)
                if inj_id in self._contained_injections:
                    continue

                ev = raw_ev.model_copy(deep=True)
                ev.timestamp = now
                mitigated, processed_ev = self._active_responses.evaluate_event(ev)
                batch.append(processed_ev)

                if rec is not None:
                    rec.delivered_steps += 1
                    rec.timeline.append(
                        {
                            "timestamp": processed_ev.timestamp.isoformat().replace("+00:00", "Z"),
                            "dst_component": processed_ev.dst_component,
                            "log_source": processed_ev.log_source.value,
                            "event_type": processed_ev.event_type,
                            "outcome": processed_ev.outcome,
                            "severity": processed_ev.severity.value,
                            "mitre_technique": processed_ev.labels.get("mitre_technique"),
                            "active_response_action": processed_ev.details.get("active_response_action"),
                        }
                    )
                    if mitigated:
                        ar_act = str(processed_ev.details.get("active_response_action") or "mitigated")
                        if (
                            self._adaptive_evasion
                            and not rec.evasion_attempted
                            and ar_act == "block_ip"
                        ):
                            rem_items = [item for item in self._attack_queue if item[2] == inj_id]
                            if rem_items:
                                self._attack_queue = [item for item in self._attack_queue if item[2] != inj_id]
                                heapq.heapify(self._attack_queue)
                                rem_evs = [item[3] for item in sorted(rem_items, key=lambda x: (x[0], x[1]))]
                                evade_actor = next(
                                    (a for a in self._actors if a.actor_id == processed_ev.actor_id),
                                    None,
                                )
                                if evade_actor is None:
                                    evade_actor = MockActor(
                                        actor_id=processed_ev.actor_id,
                                        category=processed_ev.actor_category,
                                        nature=ActorNature.THREAT,
                                        display_name=f"Injected Actor ({rec.scenario_id})",
                                        username=processed_ev.username,
                                        role="threat_actor",
                                        source_ip=processed_ev.src_ip,
                                        geo_country="XX",
                                        behavior=BehaviorProfile(),
                                        is_threat=True,
                                        assigned_scenario=rec.scenario_id,
                                    )
                                adapted = apply_adaptive_evasion(
                                    [processed_ev],
                                    [processed_ev, *rem_evs],
                                    evade_actor,
                                    ctx,
                                    rng,
                                    blocked_idx=0,
                                    control=ar_act,
                                    evasion_prob=1.0,
                                )
                                new_steps = adapted[1:]
                                if new_steps:
                                    rec.evasion_attempted = True
                                    rec.evasion_count += 1
                                    rec.total_steps = rec.delivered_steps + len(new_steps)
                                    for st_idx, st_ev in enumerate(new_steps):
                                        if st_ev.src_ip and st_ev.src_ip not in rec.attacker_ips:
                                            rec.attacker_ips.append(st_ev.src_ip)
                                        self._queue_seq += 1
                                        heapq.heappush(
                                            self._attack_queue,
                                            (now_mono + 1.0 + st_idx * 1.5, self._queue_seq, inj_id, st_ev),
                                        )
                                    continue
                        remaining = max(0, rec.total_steps - rec.delivered_steps)
                        rec.blocked_steps = min(rec.total_steps, rec.blocked_steps + 1 + remaining)
                        if rec.contained_at is None:
                            rec.contained_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
                        rec.status = "contained_by_soar"
                        rec.blocked_by_action = ar_act
                        self._contained_injections.add(inj_id)
                    else:
                        if processed_ev.dst_component and processed_ev.dst_component not in rec.delivered_targets:
                            rec.delivered_targets.append(processed_ev.dst_component)
                        if rec.delivered_steps >= rec.total_steps and rec.status == "running":
                            rec.status = "completed"

                if not mitigated:
                    self._world_state.observe(processed_ev)

            if self._drill_active and not any(s.status == "scheduled" for s in self._drill_steps) and not any(
                r.from_drill and r.status == "running" for r in self._injections.values()
            ):
                self._drill_active = False

            if self._world_state.incidents:
                ripples = list(
                    iter_world_state_ripple_events(
                        self._world_state,
                        rng,
                        spec,
                        self._actors,
                        cfg,
                        ctx,
                        now + timedelta(seconds=120),
                        plan,
                    )
                )
                self._world_state.incidents.clear()
                for rip_ev in ripples:
                    rip_ev.timestamp = now
                    _, processed_rip = self._active_responses.evaluate_event(rip_ev)
                    batch.append(processed_rip)

            self._tick_counter += 1
            while self._episode_queue and self._episode_queue[0][0] <= now_mono:
                _ep_at, _ep_seq, ep_raw_ev = heapq.heappop(self._episode_queue)
                ep_item = ep_raw_ev.model_copy(update={"timestamp": now})
                _, processed_ep_step = self._active_responses.evaluate_event(ep_item)
                batch.append(processed_ep_step)

            baseline_count, bg_count = self._compute_tick_counts(now)
            max_ep_q = max(200, self._max_events_per_tick * 4)
            ep_launch_count = max(1, baseline_count // 3) if (self._benign_actors and len(self._episode_queue) < max_ep_q) else 0
            direct_count = max(0, baseline_count - ep_launch_count)

            for _ in range(ep_launch_count):
                if not self._benign_actors:
                    break
                actor = rng.choice(self._benign_actors)
                self._baseline_seq += 1
                sess_events = generate_baseline_session(
                    rng,
                    spec,
                    actor,
                    now,
                    now + timedelta(seconds=60),
                    ctx=ctx,
                    max_steps=4,
                    session_idx=self._baseline_seq,
                    telemetry_plan=plan,
                )
                if sess_events:
                    attach_session_fingerprints(sess_events, actor)
                    _, processed_first = self._active_responses.evaluate_event(sess_events[0])
                    batch.append(processed_first)
                    cum_delay = 0.0
                    for step_ev in sess_events[1:]:
                        if len(self._episode_queue) >= max_ep_q:
                            break
                        cum_delay += rng.uniform(1.5, 4.0)
                        self._ep_queue_seq += 1
                        heapq.heappush(self._episode_queue, (now_mono + min(12.0, cum_delay), self._ep_queue_seq, step_ev))

            for _ in range(direct_count):
                if not self._benign_actors:
                    break
                actor = self._pick_benign_actor_locked(rng)
                sources = actor.log_sources or fallback_sources
                src = select_weighted_log_source(rng, actor, sources)
                self._baseline_seq += 1
                ev_ts = now + timedelta(milliseconds=rng.randint(0, 200))
                ev = generate_baseline_event(
                    rng,
                    spec,
                    actor,
                    src,
                    ev_ts,
                    self._baseline_seq,
                    ctx=ctx,
                    telemetry_plan=plan,
                )
                ev_list = [ev]
                if self._baseline_seq % 3 == 0 and ev.dst_component in ctx.by_id:
                    hops = expand_downstream_hops(
                        ev,
                        rng=rng,
                        spec=spec,
                        actor=actor,
                        ctx=ctx,
                        plan=plan,
                        end_dt=ev_ts + timedelta(seconds=2),
                        seq_base=self._baseline_seq * 10,
                        actor_source_set=set(sources),
                        max_hops=2,
                    )
                    ev_list.extend(hops)
                attach_session_fingerprints(ev_list, actor)
                for item in ev_list:
                    _, processed_item = self._active_responses.evaluate_event(item)
                    batch.append(processed_item)

            is_gray_tick = (self._tick_counter % 15 == 0) or (
                self._tick_counter == 3 and cfg.volume_profile != VolumeProfile.COMPACT
            )
            if is_gray_tick and self._benign_actors:
                if not self._gray_area_pool:
                    try:
                        ga_events = list(
                            iter_gray_area_events(
                                rng,
                                spec,
                                self._benign_actors,
                                cfg,
                                ctx,
                                now,
                                600,
                                telemetry_plan=plan,
                            )
                        )
                        self._gray_area_pool.extend(ga_events[:40])
                    except Exception:
                        pass
                emit_ga = 2 if cfg.volume_profile != VolumeProfile.COMPACT else 1
                for _ in range(emit_ga):
                    if not self._gray_area_pool:
                        break
                    ga_ev = self._gray_area_pool.popleft().model_copy(update={"timestamp": now})
                    _, processed_ga = self._active_responses.evaluate_event(ga_ev)
                    batch.append(processed_ga)

            noise_targets: list[tuple[Any, Any]] = []
            for comp in spec.components:
                if not comp.log_sources:
                    continue
                for ep in ctx.instance_pools.get(comp.id, []):
                    noise_targets.append((comp, ep))
            ep_actors = [a for a in self._benign_actors if a.endpoint is not None]
            if ep_actors and noise_targets:
                ep_bg_count = max(1, int(round(bg_count * 0.45)))
                comp_bg_count = max(0, bg_count - ep_bg_count)
            elif ep_actors:
                ep_bg_count = bg_count
                comp_bg_count = 0
            else:
                ep_bg_count = 0
                comp_bg_count = bg_count if noise_targets else 0

            for _ in range(ep_bg_count):
                ep_actor = ep_actors[self._ep_bg_cursor % len(ep_actors)]
                self._ep_bg_cursor += 1
                self._bg_seq += 1
                ep_ts = now + timedelta(milliseconds=rng.randint(0, 400))
                ep_ev = _generate_endpoint_bg_event(rng, ep_actor, ep_ts, self._bg_seq, cfg.seed, plan.domain)
                _, processed_ep = self._active_responses.evaluate_event(ep_ev)
                batch.append(processed_ep)

            for _ in range(comp_bg_count):
                comp, ep = noise_targets[self._comp_bg_cursor % len(noise_targets)]
                self._comp_bg_cursor += 1
                pool = ctx.instance_pools[comp.id]
                src = rng.choice(comp.log_sources)
                self._bg_seq += 1
                bg_ts = now + timedelta(milliseconds=rng.randint(0, 400))
                bg_ev = _pick_bg_event(
                    rng,
                    comp,
                    ep,
                    src,
                    bg_ts,
                    self._bg_seq,
                    cfg.seed,
                    plan.domain,
                    len(pool),
                )
                _, processed_bg = self._active_responses.evaluate_event(bg_ev)
                batch.append(processed_bg)

            self._last_tick_at = now.isoformat().replace("+00:00", "Z")

        if sink is None or not batch:
            return
        sink_strips_wire = bool(getattr(sink, "strip_labels", False))
        if strip_labels and not sink_strips_wire:
            valid_cats = {c.value for c in ActorCategory}
            ship_batch: list[SecurityEvent] = []
            for ev in batch:
                safe_id, safe_user = sanitize_actor_identity(ev.actor_id, ev.username, True)
                sanitized_cat = sanitize_actor_category(ev.actor_category.value, True)
                safe_cat = ActorCategory(sanitized_cat) if sanitized_cat in valid_cats else ev.actor_category
                safe_corr = sanitize_correlation_id(ev.correlation_id, True) if ev.correlation_id else ev.correlation_id
                safe_details = sanitize_event_details(ev.details, True, safe_user)
                ship_batch.append(
                    ev.model_copy(
                        update={
                            "actor_id": safe_id,
                            "username": safe_user,
                            "actor_category": safe_cat,
                            "correlation_id": safe_corr,
                            "details": safe_details,
                            "labels": {},
                        }
                    )
                )
        else:
            ship_batch = batch

        sent_bytes = 0
        failed_cnt = 0
        err_msg: str | None = None
        try:
            sent_bytes, failed_cnt, errs = sink.send_batch(ship_batch)
            if errs:
                err_msg = errs[0]
        except SinkError as exc:
            failed_cnt = len(ship_batch)
            err_msg = str(exc)
        except Exception as exc:
            failed_cnt = len(ship_batch)
            err_msg = f"Unexpected sink error: {exc}"

        with self._lock:
            self._events_sent += max(0, len(ship_batch) - failed_cnt)
            self._failed_events += failed_cnt
            self._bytes_sent += sent_bytes
            if err_msg:
                self._last_error = err_msg
            elif failed_cnt == 0:
                self._last_error = None
            for ev in batch:
                self._recent_events.append(_preview_entry(ev, self._strip_labels))
                if (
                    ev.dst_component
                    and (
                        bool(ev.labels.get("is_malicious"))
                        or ev.severity in (Severity.HIGH, Severity.CRITICAL)
                        or ev.outcome in ("blocked", "alert")
                    )
                ):
                    self._live_hits_by_component[ev.dst_component] = (
                        self._live_hits_by_component.get(ev.dst_component, 0) + 1
                    )

    def _run_loop(self, stop_ev: threading.Event) -> None:
        while not stop_ev.is_set():
            with self._lock:
                auto_stop_at = self._auto_stop_mono
            if auto_stop_at is not None and time.monotonic() >= auto_stop_at:
                with self._lock:
                    sink = self._sink
                    self._running = False
                    self._thread = None
                    self._sink = None
                    self._auto_stop_mono = None
                    self._auto_stopped = True
                    for step in self._drill_steps:
                        if step.status == "scheduled":
                            step.status = "cancelled"
                    self._drill_active = False
                    stop_ev.set()
                if sink is not None:
                    try:
                        sink.close()
                    except Exception:
                        pass
                return
            t0 = time.monotonic()
            try:
                self._tick_once()
            except Exception as exc:
                with self._lock:
                    self._last_error = f"Live tick error: {exc}"
            elapsed = time.monotonic() - t0
            wait_sec = max(0.05, self._tick_seconds - elapsed)
            stop_ev.wait(timeout=wait_sec)

    def inject_attack(
        self,
        scenario_id: str,
        *,
        seed: int | None = None,
        time_scale: float = 1.0,
        custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
        reinjected_from: str | None = None,
        from_drill: bool = False,
    ) -> dict[str, Any]:
        """Queue a real-time attack chain anchored at `now` for on-demand injection."""
        with self._lock:
            if not self._running or self._spec is None or self._ctx is None or self._plan is None:
                raise RuntimeError("No active live session. Start a live session first.")
            spec = self._spec
            ctx = self._ctx
            plan = self._plan
            merged_custom = dict(self._custom_scenarios)
            if custom_scenarios:
                merged_custom.update(custom_scenarios)
            speed = self._speed

            if scenario_id not in ATTACK_SCENARIOS and scenario_id not in merged_custom:
                raise ValueError(f"Unknown scenario_id '{scenario_id}'.")

            chosen_seed = seed if seed is not None else random.SystemRandom().randint(1000, 999_999)
            sc_rng = random.Random(chosen_seed)
            threat_actor = _synthesize_actor_for_scenario(
                scenario_id,
                spec,
                chosen_seed,
                merged_custom or None,
                existing_hosts=self._virtual_hosts,
            )

            now = datetime.now(timezone.utc)
            chain_events = generate_threat_chain(
                sc_rng,
                spec,
                threat_actor,
                now,
                ctx=ctx,
                telemetry_plan=plan,
                custom_scenarios=merged_custom or None,
            )
            run_idx = self._scenario_run_counts.get(scenario_id, 0)
            self._scenario_run_counts[scenario_id] = run_idx + 1
            chain_events = _apply_defense_outcome(
                chain_events, spec, sc_rng, run_idx, actor=threat_actor, ctx=ctx
            )
            chain_events = expand_threat_ingress_hops(
                chain_events,
                rng=sc_rng,
                ctx=ctx,
                start_dt=now - timedelta(seconds=2),
            )
            attach_session_fingerprints(chain_events, threat_actor)

            if not chain_events:
                raise ValueError(f"Scenario '{scenario_id}' produced zero events for the active architecture.")

            inj_id = f"inj-{uuid.uuid4().hex[:8]}"
            now_mono = time.monotonic()
            base_ts = chain_events[0].timestamp
            cumulative_delay = 0.0
            for idx, ev in enumerate(chain_events):
                if idx == 0:
                    deliver_at = now_mono
                else:
                    rel_sec = max(0.3, (ev.timestamp - base_ts).total_seconds() - ((chain_events[idx - 1].timestamp - base_ts).total_seconds()))
                    step_delay = min(15.0, max(0.3, rel_sec / max(0.5, speed * max(0.1, time_scale))))
                    cumulative_delay += step_delay
                    deliver_at = now_mono + cumulative_delay
                self._queue_seq += 1
                heapq.heappush(self._attack_queue, (deliver_at, self._queue_seq, inj_id, ev))

            attacker_ip_set = {ev.src_ip for ev in chain_events if ev.src_ip and not ev.src_ip.startswith("10.")}
            if threat_actor.source_ip:
                attacker_ip_set.add(threat_actor.source_ip)
            attacker_ips = sorted(attacker_ip_set)
            comp_users = sorted({ev.username for ev in chain_events if ev.username and ev.username != "anonymous"})
            sanitized_users = sorted(
                {
                    sanitize_actor_identity(ev.actor_id, ev.username, True)[1]
                    for ev in chain_events
                    if ev.username and ev.username != "anonymous"
                }
            )
            targets = sorted({ev.dst_component for ev in chain_events if ev.dst_component})
            target_host_set: set[str] = set()
            for ev in chain_events:
                if ev.dst_component:
                    target_host_set.add(ev.dst_component)
                if ev.hostname:
                    target_host_set.add(ev.hostname)
                inst = ev.details.get("dst_instance")
                if isinstance(inst, str) and inst:
                    target_host_set.add(inst)
            target_hosts = sorted(target_host_set)
            techs = sorted({str(ev.labels.get("mitre_technique")) for ev in chain_events if ev.labels.get("mitre_technique")})

            rec = InjectedAttackRecord(
                injection_id=inj_id,
                scenario_id=scenario_id,
                seed=chosen_seed,
                injected_at=now.isoformat().replace("+00:00", "Z"),
                status="running",
                total_steps=len(chain_events),
                delivered_steps=0,
                attacker_ips=attacker_ips,
                compromised_users=comp_users,
                sanitized_users=sanitized_users,
                target_components=targets,
                target_hosts=target_hosts,
                mitre_techniques=techs,
                reinjected_from=reinjected_from,
                from_drill=from_drill,
            )
            self._injections[inj_id] = rec
            self._injection_order.append(inj_id)
            if merged_custom:
                self._injection_custom_map[inj_id] = merged_custom
            return rec.model_dump(mode="json")

    def reinject_attack(self, injection_id: str, *, time_scale: float = 1.0) -> dict[str, Any]:
        """Time-shift re-inject a prior attack with identical scenario_id & seed anchored at `now`."""
        with self._lock:
            prev = self._injections.get(injection_id)
            if prev is None:
                raise KeyError(f"Unknown injection_id '{injection_id}'.")
            custom_map = self._injection_custom_map.get(injection_id)
            scenario_id = prev.scenario_id
            seed = prev.seed
        return self.inject_attack(
            scenario_id,
            seed=seed,
            time_scale=time_scale,
            custom_scenarios=custom_map,
            reinjected_from=injection_id,
        )

    def apply_action(
        self,
        action_type: ActiveResponseActionType,
        target: str,
        reason: str = "SIEM/SOAR Active Response",
    ) -> dict[str, Any]:
        with self._lock:
            if not self._running:
                raise RuntimeError("No active live session. Start a live session first.")
            rule = self._active_responses.apply_action(action_type, target, reason)
            rec_dict = rule.model_dump(mode="json")
            matched_ids: list[str] = []
            for iid, inj in self._injections.items():
                host_match = (
                    rule.target in inj.target_components
                    or rule.target in inj.target_hosts
                    or any(rule.target.startswith(f"{c}-") for c in inj.target_components)
                )
                user_match = rule.target in inj.compromised_users or rule.target in inj.sanitized_users
                if (
                    (action_type == "block_ip" and rule.target in inj.attacker_ips)
                    or (action_type == "lock_user" and user_match)
                    or (action_type == "isolate_host" and host_match)
                ):
                    matched_ids.append(iid)
                    defer_for_evasion = (
                        action_type == "block_ip"
                        and self._adaptive_evasion
                        and not inj.evasion_attempted
                    )
                    if inj.status == "running" and not defer_for_evasion:
                        remaining = max(0, inj.total_steps - inj.delivered_steps)
                        inj.blocked_steps = min(inj.total_steps, inj.blocked_steps + remaining)
                        inj.status = "contained_by_soar"
                        inj.blocked_by_action = action_type
                        if inj.contained_at is None:
                            inj.contained_at = rule.applied_at
                        self._contained_injections.add(iid)
            if not any(
                a.get("action_type") == action_type and a.get("target") == rule.target
                for a in self._action_history
            ):
                self._action_history.append({**rec_dict, "matched_injection_ids": matched_ids})
            if self._drill_active and not any(s.status == "scheduled" for s in self._drill_steps) and not any(
                r.from_drill and r.status == "running" for r in self._injections.values()
            ):
                self._drill_active = False
        return rec_dict

    def revoke_action(self, action_type: ActiveResponseActionType, target: str) -> bool:
        return self._active_responses.revoke_action(action_type, target)

    def _drill_snapshot_locked(self, *, mask_blind: bool = True) -> dict[str, Any]:
        now_mono = time.monotonic()
        hide = mask_blind and self._drill_active and self._drill_blind
        scheduled = [s for s in self._drill_steps if s.status == "scheduled"]
        injected = [s for s in self._drill_steps if s.status == "injected"]
        next_in: float | None = None
        if scheduled:
            next_in = round(max(0.0, min(s.trigger_mono for s in scheduled) - now_mono), 1)
        steps_out: list[dict[str, Any]] = []
        for s in self._drill_steps:
            steps_out.append(
                {
                    "step_index": s.step_index,
                    "scenario_id": "<hidden — blind drill>" if hide else s.scenario_id,
                    "trigger_at": s.trigger_at,
                    "status": s.status,
                    "injection_id": s.injection_id,
                }
            )
        return {
            "drill_id": self._drill_id,
            "active": self._drill_active,
            "blind": self._drill_blind,
            "total_steps": len(self._drill_steps),
            "injected_count": len(injected),
            "remaining_count": len(scheduled),
            "next_trigger_in_seconds": next_in,
            "steps": steps_out,
        }

    def start_drill(
        self,
        *,
        scenario_ids: list[str] | None = None,
        count: int = 3,
        interval_seconds: float = 20.0,
        jitter_seconds: float = 5.0,
        time_scale: float = 2.0,
        blind: bool = True,
        seed: int | None = None,
        custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
    ) -> dict[str, Any]:
        """Schedule a timed multi-scenario Purple-Team drill on the active live stream."""
        if not (1 <= count <= 6):
            raise ValueError("count must be between 1 and 6.")
        if interval_seconds < 1.0:
            raise ValueError("interval_seconds must be >= 1.0.")
        if jitter_seconds < 0.0:
            raise ValueError("jitter_seconds must be >= 0.0.")
        if time_scale <= 0.0:
            raise ValueError("time_scale must be > 0.")

        with self._lock:
            if not self._running or self._spec is None:
                raise RuntimeError("No active live session. Start a live session first.")
            merged_custom = dict(self._custom_scenarios)
            if custom_scenarios:
                merged_custom.update(custom_scenarios)
            available = list(dict.fromkeys([*merged_custom.keys(), *ATTACK_SCENARIOS.keys()]))
            if scenario_ids:
                cleaned = [s.strip() for s in scenario_ids if s and s.strip()]
                for sid in cleaned:
                    if sid not in ATTACK_SCENARIOS and sid not in merged_custom:
                        raise ValueError(f"Unknown scenario_id '{sid}'.")
                pool = cleaned
            else:
                pool = available
            if not pool:
                raise ValueError("No attack scenarios available for drill.")

            drill_seed = seed if seed is not None else random.SystemRandom().randint(1000, 999_999)
            rng = random.Random(drill_seed)
            if len(pool) >= count:
                chosen = rng.sample(pool, k=count)
            else:
                chosen = [pool[i % len(pool)] for i in range(count)]

            now_dt = datetime.now(timezone.utc)
            now_mono = time.monotonic()
            max_jitter = min(jitter_seconds, interval_seconds * 0.5)
            steps: list[ScheduledDrillStep] = []
            for idx, sid in enumerate(chosen):
                if idx == 0:
                    delay = 0.0 if interval_seconds <= 2.0 else min(3.0, interval_seconds * 0.25)
                else:
                    delay = idx * interval_seconds + (rng.uniform(0.0, max_jitter) if max_jitter > 0 else 0.0)
                trig_dt = now_dt + timedelta(seconds=delay)
                steps.append(
                    ScheduledDrillStep(
                        step_index=idx + 1,
                        scenario_id=sid,
                        trigger_mono=now_mono + delay,
                        trigger_at=trig_dt.isoformat().replace("+00:00", "Z"),
                        time_scale=time_scale,
                        seed=rng.randint(1000, 999_999),
                    )
                )

            self._active_mission_id = None
            self._drill_id = f"drill-{uuid.uuid4().hex[:8]}"
            self._drill_active = True
            self._drill_blind = blind
            self._drill_steps = steps
            self._drill_custom_map = merged_custom
            return self._drill_snapshot_locked(mask_blind=True)

    def stop_drill(self) -> dict[str, Any]:
        """Cancel any remaining scheduled steps in the active Purple-Team drill."""
        with self._lock:
            for step in self._drill_steps:
                if step.status == "scheduled":
                    step.status = "cancelled"
            self._drill_active = False
            return self._drill_snapshot_locked(mask_blind=False)

    def status(self) -> dict[str, Any]:
        with self._lock:
            elapsed = max(0.001, time.monotonic() - self._started_mono) if self._started_at and self._running else 0.0
            eps = round(self._events_sent / elapsed, 2) if self._running and elapsed > 0 else 0.0
            recent_list = list(self._recent_events)[-40:]
            recent_list.reverse()
            mask_blind = self._drill_active and self._drill_blind
            injections_list: list[dict[str, Any]] = []
            for iid in reversed(self._injection_order[-20:]):
                rec_dict = self._injections[iid].model_dump(mode="json")
                if mask_blind and rec_dict.get("from_drill"):
                    rec_dict["scenario_id"] = "<hidden — blind drill>"
                    rec_dict["attacker_ips"] = []
                    rec_dict["compromised_users"] = []
                    rec_dict["sanitized_users"] = []
                    rec_dict["target_components"] = []
                    rec_dict["target_hosts"] = []
                    rec_dict["mitre_techniques"] = []
                    rec_dict["timeline"] = []
                injections_list.append(rec_dict)
            sink_obj = self._sink
            agent_summary_fn = getattr(sink_obj, "agent_summary", None) if sink_obj is not None else None
            virtual_agents = agent_summary_fn() if callable(agent_summary_fn) else None
            mission_brief = None
            ar_snap = self._active_responses.snapshot()
            isolated_hosts = sorted(str(r.get("target") or "") for r in ar_snap.get("isolated_hosts", []) if r.get("target"))
            comp_ids = [c.id for c in self._spec.components] if self._spec is not None else []
            host_to_comp = {
                str(h.get("instance_id") or ""): str(h.get("component_id") or "")
                for h in self._virtual_hosts
                if h.get("instance_id") and h.get("component_id")
            }
            iso_comps: set[str] = set()
            for tgt in isolated_hosts:
                if tgt in comp_ids:
                    iso_comps.add(tgt)
                mapped_c = host_to_comp.get(tgt)
                if mapped_c and mapped_c in comp_ids:
                    iso_comps.add(mapped_c)
                for cid in comp_ids:
                    if tgt.startswith(f"{cid}-"):
                        iso_comps.add(cid)
            return {
                "running": self._running,
                "architecture_name": self._architecture_name,
                "sink_type": self._sink_type,
                "sink_target": self._sink_target,
                "speed": self._speed,
                "tick_seconds": self._tick_seconds,
                "strip_labels": self._strip_labels,
                "adaptive_evasion": self._adaptive_evasion,
                "started_at": self._started_at.isoformat().replace("+00:00", "Z") if self._started_at else None,
                "last_tick_at": self._last_tick_at,
                "events_sent": self._events_sent,
                "failed_events": self._failed_events,
                "bytes_sent": self._bytes_sent,
                "events_per_second": eps,
                "events_per_agent_per_min": self._events_per_agent_per_min,
                "per_agent_events_per_minute": (
                    round((eps / max(1, self._effective_active_hosts())) * 60.0, 1)
                    if self._running
                    else 0.0
                ),
                "max_events_per_tick": self._max_events_per_tick,
                "telemetry_plan_source": self._plan.source if self._plan is not None else "fallback",
                "telemetry_plan_summary": summarize_telemetry_plan(self._plan) if self._plan is not None else None,
                "queued_episode_steps": len(self._episode_queue),
                "queued_attack_steps": len(self._attack_queue),
                "virtual_host_count": len(self._virtual_hosts),
                "os_host_count": sum(1 for h in self._virtual_hosts if h.get("collection_role") == "wazuh_agent"),
                "agentless_source_count": sum(1 for h in self._virtual_hosts if h.get("collection_role") == "agentless_collector"),
                "siem_servers": list(self._siem_servers),
                "virtual_hosts": list(self._virtual_hosts[:60]),
                "virtual_agents": virtual_agents,
                "max_duration_minutes": self._max_duration_minutes,
                "remaining_seconds": (
                    round(max(0.0, self._auto_stop_mono - time.monotonic()), 1)
                    if self._running and self._auto_stop_mono is not None
                    else None
                ),
                "auto_stopped": self._auto_stopped,
                "last_error": self._last_error,
                "active_responses": ar_snap,
                "live_overlay": {
                    "running": self._running,
                    "hits_by_component": dict(self._live_hits_by_component),
                    "isolated_hosts": isolated_hosts,
                    "isolated_components": sorted(iso_comps),
                    "blocked_ips_count": len(ar_snap.get("blocked_ips", [])),
                    "locked_users_count": len(ar_snap.get("locked_users", [])),
                },
                "injections": injections_list,
                "drill": self._drill_snapshot_locked(mask_blind=True),
                "mission": mission_brief,
                "crown_jewels": (
                    sorted(c.id for c in self._spec.components if c.criticality == "tier0_crown_jewel")
                    if self._spec is not None
                    else []
                ),
                "recent_events": recent_list,
                "wazuh_setup": build_wazuh_setup_snippet(port=self._sink_port),
            }

    def active_architecture(self) -> dict[str, Any] | None:
        """Return the active live session's ArchitectureSpec JSON snapshot, if running."""
        with self._lock:
            if self._spec is None:
                return None
            return self._spec.model_dump(mode="json")

    def get_telemetry_plan(self) -> dict[str, Any] | None:
        """Return the active session's TelemetryPlan candidates (LLM or fallback)."""
        with self._lock:
            if self._plan is None:
                return None
            return {
                "source": self._plan.source,
                "summary": summarize_telemetry_plan(self._plan),
                "telemetry_plan": self._plan.model_dump(mode="json"),
            }

    def generate_aar(self, *, lang: str = "en") -> dict[str, Any]:
        """Compute a graded After-Action Report (AAR) and Markdown summary for session injections."""
        with self._lock:
            records = [self._injections[iid] for iid in self._injection_order]
            if not records:
                raise ValueError("No attack injections recorded in this session yet.")

            total_inj = len(records)
            contained = [r for r in records if r.status == "contained_by_soar"]
            contained_cnt = len(contained)

            mttr_samples: list[float] = []
            for r in contained:
                if r.injected_at and r.contained_at:
                    try:
                        t0 = datetime.fromisoformat(r.injected_at.replace("Z", "+00:00"))
                        t1 = datetime.fromisoformat(r.contained_at.replace("Z", "+00:00"))
                        mttr_samples.append(max(0.0, (t1 - t0).total_seconds()))
                    except ValueError:
                        pass
            mttr_seconds: float | None = (
                round(sum(mttr_samples) / len(mttr_samples), 1) if mttr_samples else None
            )

            interception_ratios = [
                (r.blocked_steps / max(1, r.total_steps)) * 100.0 for r in records
            ]
            early_interception_pct = round(sum(interception_ratios) / len(interception_ratios), 1)

            false_positives = sum(
                1 for act in self._action_history if not act.get("matched_injection_ids")
            )

            containment_pts = 55.0 * (contained_cnt / total_inj)
            intercept_pts = 0.25 * early_interception_pct
            if mttr_seconds is None:
                speed_pts = 0.0
            elif mttr_seconds <= 30.0:
                speed_pts = 20.0
            elif mttr_seconds >= 300.0:
                speed_pts = 0.0
            else:
                speed_pts = 20.0 * (1.0 - (mttr_seconds - 30.0) / 270.0)
            score = round(max(0.0, min(100.0, containment_pts + intercept_pts + speed_pts - false_positives * 8.0)), 1)

            if score >= 95.0:
                grade = "S"
            elif score >= 85.0:
                grade = "A"
            elif score >= 70.0:
                grade = "B"
            elif score >= 55.0:
                grade = "C"
            elif score >= 40.0:
                grade = "D"
            else:
                grade = "F"

            mission_id = self._drill_id or f"live-{uuid.uuid4().hex[:8]}"
            is_ko = str(lang or "").lower().startswith("ko")
            mission_title = (
                f"블라인드 드릴 AAR ({total_inj}개 시나리오)"
                if is_ko
                else f"Blind Drill AAR ({total_inj} scenario{'s' if total_inj != 1 else ''})"
            )
            arch_name = self._architecture_name or "Live Session"
            now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
            mttr_label = f"{mttr_seconds:.1f}s" if mttr_seconds is not None else "N/A"

            lines: list[str] = [
                f"# {mission_title}",
                "",
                f"- **Architecture**: {arch_name}",
                f"- **Generated At**: {now_iso}",
                f"- **Grade / Score**: **{grade}** ({score}/100)",
                f"- **Contained**: {contained_cnt}/{total_inj}",
                f"- **Average MTTR**: {mttr_label}",
                f"- **Early Interception**: {early_interception_pct}%",
                f"- **False Positive Actions**: {false_positives}",
                "",
                "## Scenario Breakdown",
                "",
                "| Scenario | Status | Delivered / Blocked / Total | MITRE | Attacker IPs | Blocking Action |",
                "| :--- | :--- | :---: | :--- | :--- | :--- |",
            ]
            for r in records:
                techs = ", ".join(r.mitre_techniques[:4]) or "-"
                ips = ", ".join(r.attacker_ips[:3]) or "-"
                blocker = r.blocked_by_action or "-"
                lines.append(
                    f"| `{r.scenario_id}` | `{r.status}` | "
                    f"{r.delivered_steps} / {r.blocked_steps} / {r.total_steps} | "
                    f"{techs} | {ips} | `{blocker}` |"
                )

            if self._action_history:
                lines.extend(["", "## Active Response Log", ""])
                for act in self._action_history:
                    matched = act.get("matched_injection_ids") or []
                    tag = "TP" if matched else "FP"
                    lines.append(
                        f"- `[{tag}]` `{act.get('action_type')}` → `{act.get('target')}` "
                        f"({act.get('reason', '')})"
                    )

            return {
                "mission_id": mission_id,
                "mission_title": mission_title,
                "architecture_name": arch_name,
                "grade": grade,
                "score": score,
                "mttr_seconds": mttr_seconds,
                "contained_injections": contained_cnt,
                "total_injections": total_inj,
                "early_interception_pct": early_interception_pct,
                "false_positives": false_positives,
                "generated_at": now_iso,
                "markdown": "\n".join(lines),
            }

    def answer_key(self) -> dict[str, Any]:
        """Return ground-truth IoCs, drill summary, and containment scorecard for debriefing."""
        with self._lock:
            records = [self._injections[iid].model_dump(mode="json") for iid in reversed(self._injection_order)]
            all_ips = sorted({ip for iid in self._injection_order for ip in self._injections[iid].attacker_ips})
            all_users = sorted({u for iid in self._injection_order for u in self._injections[iid].compromised_users})
            all_targets = sorted({t for iid in self._injection_order for t in self._injections[iid].target_components})
            all_techs = sorted({t for iid in self._injection_order for t in self._injections[iid].mitre_techniques})

            ar_snap = self._active_responses.snapshot()
            blocked_ip_set = {r["target"] for r in ar_snap["blocked_ips"]}
            locked_user_set = {r["target"] for r in ar_snap["locked_users"]}
            isolated_host_set = {r["target"] for r in ar_snap["isolated_hosts"]}

            contained_cnt = sum(1 for r in records if r["status"] == "contained_by_soar")
            total_inj = len(records)
            scorecard = {
                "total_injections": total_inj,
                "contained_injections": contained_cnt,
                "mitigated_attacker_ips": sorted(set(all_ips) & blocked_ip_set),
                "mitigated_users": sorted(set(all_users) & locked_user_set),
                "mitigated_hosts": sorted(set(all_targets) & isolated_host_set),
                "containment_rate_pct": round((contained_cnt / total_inj) * 100.0, 1) if total_inj > 0 else 0.0,
            }
            return {
                "architecture_name": self._architecture_name,
                "injection_count": total_inj,
                "ioc_summary": {
                    "attacker_ips": all_ips,
                    "compromised_users": all_users,
                    "mitre_techniques": all_techs,
                },
                "scorecard": scorecard,
                "drill": self._drill_snapshot_locked(mask_blind=False) if self._drill_id else None,
                "injections": records,
            }

LIVE_MANAGER = LiveSessionManager()
atexit.register(LIVE_MANAGER.stop)
