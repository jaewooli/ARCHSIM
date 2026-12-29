"""Live Continuous SIEM Lab Engine (V2 Roadmap #9).

Streams `now`-anchored multi-host security telemetry continuously to any configured
SIEM sink (Wazuh/Syslog UDP/TCP, Splunk HEC, OpenSearch, or in-memory preview) with:
- On-demand attack scenario injection compressed into real wall-clock pacing
- Time-shift re-injection (identical scenario & seed anchored at `now`) for rule-tuning loops
- Closed-loop SIEM/SOAR/Wazuh Active Response hooks (`block_ip`, `isolate_host`, `lock_user`)
- Ground-truth Answer Key export (IoC summary & attack timeline) separate from stripped logs
"""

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
    VolumeProfile,
)
from archsim.simulator import _apply_defense_outcome, _prepare_simulation_context
from archsim.simulator.baseline import generate_baseline_event, select_weighted_log_source
from archsim.simulator.cross_hop import expand_downstream_hops, expand_threat_ingress_hops
from archsim.simulator.gray_area import diurnal_hour_weight
from archsim.simulator.infra_noise import _pick_bg_event
from archsim.simulator.threats import generate_threat_chain
from archsim.simulator.world_state import (
    WorldStateTracker,
    attach_session_fingerprints,
    iter_world_state_ripple_events,
)
from archsim.sinks import SinkError, TelemetrySink

if TYPE_CHECKING:
    from archsim.llm_content import TelemetryPlan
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
    blocked_by_action: str | None = None
    attacker_ips: list[str] = Field(default_factory=list)
    compromised_users: list[str] = Field(default_factory=list)
    target_components: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    timeline: list[dict[str, Any]] = Field(default_factory=list)
    reinjected_from: str | None = None
    from_drill: bool = False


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


def build_wazuh_setup_snippet(port: int = 514, api_port: int = 8767) -> dict[str, str]:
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
) -> MockActor:
    """Create a deterministic threat actor tailored to an injected scenario (even if threat_ratio=0)."""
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
        endpoint = EndpointProfile(
            hostname=f"WS-LIVE-{rng.randint(10, 99)}",
            os_type="windows",
            os_version="Windows 11 23H2",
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


def _preview_entry(ev: SecurityEvent, strip_labels: bool) -> dict[str, Any]:
    """Build a compact JSON-serializable preview row respecting strip_labels."""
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
        self._virtual_hosts: list[dict[str, Any]] = []
        self._siem_servers: list[dict[str, Any]] = []
        self._custom_scenarios: dict[str, CustomAttackScenario] = {}

        self._active_responses = ActiveResponseState()
        self._world_state = WorldStateTracker()
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=200)
        self._attack_queue: list[tuple[float, int, str, SecurityEvent]] = []
        self._queue_seq = 0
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

        self._events_sent = 0
        self._failed_events = 0
        self._bytes_sent = 0
        self._bg_seq = 0
        self._baseline_seq = 0
        self._last_error: str | None = None
        self._last_tick_at: str | None = None
        self._max_duration_minutes: float = 0.0
        self._auto_stop_mono: float | None = None
        self._auto_stopped: bool = False

    def start(
        self,
        spec: ArchitectureSpec,
        scale: ScaleConfig | None,
        sink: TelemetrySink,
        *,
        speed: float = 1.0,
        tick_seconds: float = 1.0,
        strip_labels: bool = True,
        max_duration_minutes: float = 0.0,
        use_llm: bool = False,
        allow_fallback: bool = True,
        custom_scenarios: Mapping[str, CustomAttackScenario] | None = None,
    ) -> dict[str, Any]:
        """Start (or replace) the continuous `now`-anchored live telemetry stream."""
        if speed <= 0:
            raise ValueError("speed must be > 0.")
        if tick_seconds <= 0:
            raise ValueError("tick_seconds must be > 0.")
        if max_duration_minutes < 0:
            raise ValueError("max_duration_minutes must be >= 0.")

        self.stop()

        cfg, plan, pred, rng, ctx, _start_dt, _window_sec, _end_dt = _prepare_simulation_context(
            spec,
            scale,
            prediction=None,
            telemetry_plan=None,
            llm_client=None,
            use_llm=use_llm,
            allow_fallback=allow_fallback,
            custom_scenarios=custom_scenarios,
        )

        from archsim.wazuh_agent import classify_wazuh_collection_role

        # Build virtual host inventory from component instance pools + individual actor endpoints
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
            # Avoid adding the dummy corporate_workstations-01 placeholder when real actor PCs exist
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

        set_ar_cb = getattr(sink, "set_active_response_callback", None)
        if callable(set_ar_cb):
            set_ar_cb(lambda act, tgt, rsn: self.apply_action(act, tgt, rsn))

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
            self._virtual_hosts = virtual_hosts
            self._siem_servers = siem_servers
            self._custom_scenarios = dict(custom_scenarios) if custom_scenarios else {}

            self._active_responses = ActiveResponseState()
            self._world_state = WorldStateTracker()
            self._recent_events.clear()
            self._attack_queue.clear()
            self._queue_seq = 0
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

            self._events_sent = 0
            self._failed_events = 0
            self._bytes_sent = 0
            self._bg_seq = 0
            self._baseline_seq = 0
            self._last_error = None
            self._last_tick_at = None
            self._max_duration_minutes = float(max_duration_minutes)
            self._auto_stop_mono = (
                self._started_mono + self._max_duration_minutes * 60.0
                if self._max_duration_minutes > 0
                else None
            )
            self._auto_stopped = False

            self._thread = threading.Thread(
                target=self._run_loop,
                args=(self._stop_event,),
                name="archsim-live-engine",
                daemon=True,
            )
            self._thread.start()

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

    def _compute_tick_counts(self, now: datetime) -> tuple[int, int]:
        """Compute (baseline_count, bg_noise_count) for the current tick."""
        cfg = self._cfg
        if cfg is None:
            return 2, 1
        vol_mult = 0.6 if cfg.volume_profile == VolumeProfile.COMPACT else (
            1.4 if cfg.volume_profile == VolumeProfile.REALISTIC else 2.6
        )
        diurnal = max(0.35, diurnal_hour_weight(now.hour) / 1.5)
        actor_base = max(1.0, len(self._benign_actors) * 0.12)
        total = int(round(actor_base * vol_mult * diurnal * max(0.5, min(6.0, self._speed)) * self._tick_seconds))
        total = max(2, min(40, total))
        bg_count = max(1, total // 2)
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

            # Phase 0: Fire due Purple-Team drill steps before popping queued attack steps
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
                if not any(s.status == "scheduled" for s in self._drill_steps):
                    self._drill_active = False

            # Phase A: Pop due injected attack steps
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
                        rec.status = "contained_by_soar"
                        rec.blocked_by_action = ar_act
                        self._contained_injections.add(inj_id)
                    elif rec.delivered_steps >= rec.total_steps and rec.status == "running":
                        rec.status = "completed"

                if not mitigated:
                    self._world_state.observe(processed_ev)

            # Emit immediate World State fallout ripples once per incident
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

            # Phase B: Live multi-host baseline actor events + infra background noise
            baseline_count, bg_count = self._compute_tick_counts(now)
            for _ in range(baseline_count):
                if not self._benign_actors:
                    break
                actor = rng.choice(self._benign_actors)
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

            # Per-instance background logs rotating across all components
            noise_comps = [c for c in spec.components if c.log_sources and ctx.instance_pools.get(c.id)]
            if noise_comps:
                for _ in range(bg_count):
                    comp = rng.choice(noise_comps)
                    pool = ctx.instance_pools[comp.id]
                    ep = rng.choice(pool)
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

        # Phase C: Ship outside lock so slow network sinks never block API calls
        if sink is None or not batch:
            return
        if strip_labels:
            ship_batch: list[SecurityEvent] = []
            for ev in batch:
                clean = ev.model_copy(deep=True)
                safe_id, safe_user = sanitize_actor_identity(ev.actor_id, ev.username, True)
                clean.actor_id = safe_id
                clean.username = safe_user
                sanitized_cat = sanitize_actor_category(ev.actor_category.value, True)
                clean.actor_category = (
                    ActorCategory(sanitized_cat)
                    if sanitized_cat in {c.value for c in ActorCategory}
                    else ev.actor_category
                )
                if clean.correlation_id:
                    clean.correlation_id = sanitize_correlation_id(clean.correlation_id, True)
                clean.details = sanitize_event_details(clean.details, True, safe_user)
                clean.labels = {}
                ship_batch.append(clean)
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
            threat_actor = _synthesize_actor_for_scenario(scenario_id, spec, chosen_seed, merged_custom or None)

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

            attacker_ips = sorted({ev.src_ip for ev in chain_events if ev.src_ip and not ev.src_ip.startswith("10.")})
            if not attacker_ips:
                attacker_ips = [threat_actor.source_ip]
            comp_users = sorted({ev.username for ev in chain_events if ev.username and ev.username != "anonymous"})
            targets = sorted({ev.dst_component for ev in chain_events if ev.dst_component})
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
                target_components=targets,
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
        rule = self._active_responses.apply_action(action_type, target, reason)
        return rule.model_dump(mode="json")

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
                    rec_dict["mitre_techniques"] = []
                injections_list.append(rec_dict)
            sink_obj = self._sink
            agent_summary_fn = getattr(sink_obj, "agent_summary", None) if sink_obj is not None else None
            virtual_agents = agent_summary_fn() if callable(agent_summary_fn) else None
            return {
                "running": self._running,
                "architecture_name": self._architecture_name,
                "sink_type": self._sink_type,
                "sink_target": self._sink_target,
                "speed": self._speed,
                "tick_seconds": self._tick_seconds,
                "strip_labels": self._strip_labels,
                "started_at": self._started_at.isoformat().replace("+00:00", "Z") if self._started_at else None,
                "last_tick_at": self._last_tick_at,
                "events_sent": self._events_sent,
                "failed_events": self._failed_events,
                "bytes_sent": self._bytes_sent,
                "events_per_second": eps,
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
                "active_responses": self._active_responses.snapshot(),
                "injections": injections_list,
                "drill": self._drill_snapshot_locked(mask_blind=True),
                "recent_events": recent_list,
                "wazuh_setup": build_wazuh_setup_snippet(port=self._sink_port),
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
