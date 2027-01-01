from __future__ import annotations

from typing import Any, Literal

import yaml
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from archsim.api.routes.replay import _resolve_replay_spec, _scrub_secret, _validate_sink_url
from archsim.exporters import ExportFormat
from archsim.llm.client import LLMError
from archsim.llm.content import TelemetryPlan, generate_telemetry_plan, summarize_telemetry_plan
from archsim.models import ArchitectureSpec, ScaleConfig
from archsim.parsers import InputFormat, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.siem.sinks import (
    OpenSearchSink,
    SinkError,
    SplunkHECSink,
    SyslogLineFormat,
    SyslogSink,
    TelemetrySink,
)
from archsim.siem.wazuh_agent import (
    WazuhAgentFleetSink,
    WazuhAgentScope,
    get_wazuh_storage_stats,
    probe_wazuh_connection,
    purge_wazuh_logs,
    reset_wazuh_manager_agents,
)
from archsim.simulator.dsl import CustomAttackScenario, load_custom_scenarios_yaml
from archsim.simulator.live_engine import (
    LIVE_MANAGER,
    ActiveResponseActionType,
    MemoryRingSink,
)

router = APIRouter(tags=["live"])

LiveSinkKind = Literal["preview-only", "syslog-udp", "syslog-tcp", "splunk-hec", "opensearch", "wazuh-agent"]


class LiveStartRequest(BaseModel):
    """Configuration for starting a continuous `now`-anchored live telemetry lab session."""

    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    scale: ScaleConfig = Field(default_factory=ScaleConfig)
    custom_scenarios_yaml: str | None = Field(default=None, max_length=256_000)
    custom_scenarios_yaml_list: list[str] = Field(default_factory=list)
    use_llm: bool = True
    strict_llm: bool = False
    lang: str = Field(default="en", max_length=8)
    telemetry_plan: TelemetryPlan | None = None

    sink_type: LiveSinkKind = "preview-only"
    host: str | None = Field(default=None, max_length=255)
    port: int = Field(default=514, ge=1, le=65535)
    line_format: SyslogLineFormat = "wazuh_raw"

    auth_port: int = Field(default=1515, ge=1, le=65535)
    enrollment_password: str | None = Field(default=None, max_length=256)
    agent_groups: str | None = Field(default="archsim", max_length=255)
    agent_version: str = Field(default="v4.9.2", max_length=32)
    max_agents: int = Field(default=150, ge=0, le=500)
    agent_scope: WazuhAgentScope = "os_hosts"
    agent_protocol: Literal["tcp", "udp"] = "tcp"
    enable_agent_modules: bool = True
    enable_native_formats: bool = True
    enable_ids_sensor: bool = True
    reset_before_start: bool = False
    purge_logs_before_start: bool = False
    api_port: int = Field(default=55000, ge=1, le=65535)
    api_username: str | None = Field(default="wazuh-wui", max_length=128)
    api_password: str | None = Field(default=None, max_length=256)
    indexer_port: int = Field(default=9200, ge=1, le=65535)
    indexer_username: str | None = Field(default="admin", max_length=128)
    indexer_password: str | None = Field(default=None, max_length=256)

    url: str | None = Field(default=None, max_length=512)
    token: str | None = Field(default=None, max_length=512)
    index: str = Field(default="archsim-live", max_length=255)
    sourcetype: str = Field(default="archsim:live", max_length=128)
    username: str | None = Field(default=None, max_length=128)
    password: str | None = Field(default=None, max_length=256)
    api_key: str | None = Field(default=None, max_length=512)
    verify_tls: bool = False
    export_format: ExportFormat = "wazuh"

    strip_labels: bool = True
    adaptive_evasion: bool = False
    speed: float = Field(default=1.0, ge=0.25, le=20.0)
    tick_seconds: float = Field(default=1.0, ge=0.2, le=5.0)
    events_per_agent_per_min: float | None = Field(default=None, ge=0.0, le=1200.0)
    max_events_per_tick: int = Field(default=1500, ge=10, le=5000)
    max_duration_minutes: float = Field(default=60.0, ge=0.0, le=1440.0)
    timeout_seconds: float = Field(default=5.0, gt=0.0, le=30.0)


class LiveInjectRequest(BaseModel):
    """Inject an attack scenario into the currently running live session at `now`."""

    scenario_id: str = Field(..., min_length=1, max_length=128)
    seed: int | None = None
    time_scale: float = Field(default=1.0, ge=0.1, le=50.0)
    custom_scenarios_yaml: str | None = Field(default=None, max_length=256_000)
    custom_scenarios_yaml_list: list[str] = Field(default_factory=list)


class LiveReinjectRequest(BaseModel):
    """Time-shift re-inject a prior attack with the exact same seed anchored at `now`."""

    injection_id: str = Field(..., min_length=1, max_length=64)
    time_scale: float = Field(default=1.0, ge=0.1, le=50.0)


class LiveActionRequest(BaseModel):
    """SIEM/SOAR/Wazuh Active Response webhook action."""

    action_type: ActiveResponseActionType
    target: str = Field(..., min_length=1, max_length=255)
    reason: str = Field(default="SIEM/SOAR Active Response", max_length=255)


class LiveDrillStartRequest(BaseModel):
    """Schedule a timed multi-scenario Purple-Team drill on the active live stream."""

    scenario_ids: list[str] = Field(default_factory=list)
    count: int = Field(default=3, ge=1, le=6)
    interval_seconds: float = Field(default=20.0, ge=1.0, le=600.0)
    jitter_seconds: float = Field(default=5.0, ge=0.0, le=120.0)
    time_scale: float = Field(default=2.0, ge=0.1, le=50.0)
    blind: bool = True
    seed: int | None = None
    custom_scenarios_yaml: str | None = Field(default=None, max_length=256_000)
    custom_scenarios_yaml_list: list[str] = Field(default_factory=list)


def _resolve_live_spec(req: LiveStartRequest) -> ArchitectureSpec:
    if req.architecture is not None:
        return enrich_architecture(req.architecture.model_copy(deep=True))
    if req.content:
        try:
            return parse_architecture_text(
                req.content,
                fmt=req.format,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
            )
        except LLMError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    from archsim.api.routes.replay import ReplayRequest

    return _resolve_replay_spec(ReplayRequest())


def _build_live_sink(req: LiveStartRequest) -> TelemetrySink:
    if req.sink_type == "preview-only":
        return MemoryRingSink(maxlen=500)
    if req.sink_type == "wazuh-agent":
        if not req.host or not req.host.strip():
            raise HTTPException(status_code=422, detail="Wazuh Agent Fleet sink requires a non-empty 'host'.")
        return WazuhAgentFleetSink(
            manager_host=req.host.strip(),
            port=req.port if req.port != 514 else 1514,
            auth_port=req.auth_port,
            protocol=req.agent_protocol,
            enrollment_password=req.enrollment_password,
            agent_groups=req.agent_groups,
            agent_version=req.agent_version,
            max_agents=req.max_agents,
            agent_scope=req.agent_scope,
            strip_labels=req.strip_labels,
            verify_tls=req.verify_tls,
            timeout_seconds=req.timeout_seconds,
            enable_agent_modules=req.enable_agent_modules,
            enable_native_formats=req.enable_native_formats,
            enable_ids_sensor=req.enable_ids_sensor,
        )
    if req.sink_type in ("syslog-udp", "syslog-tcp"):
        if not req.host or not req.host.strip():
            raise HTTPException(status_code=422, detail="Syslog sink requires a non-empty 'host'.")
        proto: Literal["udp", "tcp"] = "udp" if req.sink_type == "syslog-udp" else "tcp"
        return SyslogSink(
            host=req.host.strip(),
            port=req.port,
            protocol=proto,
            line_format=req.line_format,
            strip_labels=req.strip_labels,
            timeout_seconds=req.timeout_seconds,
        )
    if req.sink_type == "splunk-hec":
        if not req.url or not req.url.strip():
            raise HTTPException(status_code=422, detail="Splunk HEC sink requires a non-empty 'url'.")
        _validate_sink_url(req.url.strip())
        if not req.token or not req.token.strip():
            raise HTTPException(status_code=422, detail="Splunk HEC sink requires a non-empty 'token'.")
        return SplunkHECSink(
            url=req.url.strip(),
            token=req.token.strip(),
            index=req.index.strip() or "main",
            sourcetype=req.sourcetype.strip() or "archsim:live",
            export_format=req.export_format,
            strip_labels=req.strip_labels,
            verify_tls=req.verify_tls,
            timeout_seconds=req.timeout_seconds,
            max_retries=1,
        )
    if req.sink_type == "opensearch":
        if not req.url or not req.url.strip():
            raise HTTPException(status_code=422, detail="OpenSearch sink requires a non-empty 'url'.")
        _validate_sink_url(req.url.strip())
        return OpenSearchSink(
            url=req.url.strip(),
            index=req.index.strip() or "archsim-live",
            username=req.username.strip() if req.username else None,
            password=req.password if req.password else None,
            api_key=req.api_key.strip() if req.api_key else None,
            export_format=req.export_format,
            strip_labels=req.strip_labels,
            verify_tls=req.verify_tls,
            timeout_seconds=req.timeout_seconds,
            max_retries=1,
        )
    raise HTTPException(status_code=422, detail=f"Unsupported sink_type '{req.sink_type}'.")


def _load_custom_map(
    raw_yaml: str | None,
    raw_yaml_list: list[str] | None = None,
) -> dict[str, CustomAttackScenario] | None:
    merged: dict[str, CustomAttackScenario] = {}
    try:
        if raw_yaml and raw_yaml.strip():
            for sc_id, sc_obj in load_custom_scenarios_yaml(raw_yaml).items():
                if sc_id in merged:
                    raise ValueError(f"Duplicate custom scenario id '{sc_id}'.")
                merged[sc_id] = sc_obj
        for extra_yaml in raw_yaml_list or []:
            if not extra_yaml or not extra_yaml.strip():
                continue
            for sc_id, sc_obj in load_custom_scenarios_yaml(extra_yaml).items():
                if sc_id in merged:
                    raise ValueError(f"Duplicate custom scenario id '{sc_id}'.")
                merged[sc_id] = sc_obj
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return merged or None


class WazuhTestRequest(BaseModel):
    """Connectivity probe for Wazuh Manager enrollment (1515/tcp TLS) and remoted (1514/tcp)."""

    host: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=1514, ge=1, le=65535)
    auth_port: int = Field(default=1515, ge=1, le=65535)
    verify_tls: bool = False
    timeout_seconds: float = Field(default=4.0, gt=0.0, le=15.0)


@router.post("/api/v1/live/wazuh/test")
def api_live_wazuh_test(req: WazuhTestRequest) -> dict[str, Any]:
    """Probe reachability of Wazuh Manager ports 1515 (authd TLS) and 1514 (remoted TCP)."""
    return probe_wazuh_connection(
        req.host,
        port=req.port,
        auth_port=req.auth_port,
        verify_tls=req.verify_tls,
        timeout=req.timeout_seconds,
    )


class WazuhStorageRequest(BaseModel):
    """Request payload for inspecting Wazuh Indexer storage usage and local keystore size."""

    host: str = Field(..., min_length=1, max_length=255)
    indexer_port: int = Field(default=9200, ge=1, le=65535)
    indexer_username: str = Field(default="admin", max_length=128)
    indexer_password: str = Field(..., min_length=1, max_length=256)
    verify_tls: bool = False
    timeout_seconds: float = Field(default=8.0, gt=0.0, le=30.0)


class WazuhCleanupRequest(BaseModel):
    """Request payload for purging Wazuh telemetry indices and/or resetting agents back to #001."""

    host: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=1514, ge=1, le=65535)
    auth_port: int = Field(default=1515, ge=1, le=65535)
    api_port: int = Field(default=55000, ge=1, le=65535)
    api_username: str = Field(default="wazuh-wui", max_length=128)
    api_password: str | None = Field(default=None, max_length=256)
    indexer_port: int = Field(default=9200, ge=1, le=65535)
    indexer_username: str = Field(default="admin", max_length=128)
    indexer_password: str | None = Field(default=None, max_length=256)
    reset_agents: bool = False
    restart_manager: bool = True
    purge_alerts: bool = False
    purge_monitoring: bool = False
    purge_archives: bool = False
    clear_local_keystore: bool = False
    verify_tls: bool = False
    timeout_seconds: float = Field(default=15.0, gt=0.0, le=60.0)


@router.post("/api/v1/live/wazuh/storage")
def api_live_wazuh_storage(req: WazuhStorageRequest) -> dict[str, Any]:
    """Return Wazuh Indexer ``wazuh-*`` storage stats and local keystore usage."""
    try:
        return get_wazuh_storage_stats(
            req.host,
            indexer_port=req.indexer_port,
            indexer_username=req.indexer_username,
            indexer_password=req.indexer_password,
            verify_tls=req.verify_tls,
            timeout=req.timeout_seconds,
        )
    except SinkError as exc:
        raise HTTPException(
            status_code=422,
            detail=_scrub_secret(str(exc), req.indexer_password),
        ) from exc


@router.post("/api/v1/live/wazuh/cleanup")
def api_live_wazuh_cleanup(req: WazuhCleanupRequest) -> dict[str, Any]:
    """Purge selected Wazuh telemetry indices and/or delete all agents + restart manager (#001)."""
    result: dict[str, Any] = {"ok": True, "host": req.host.strip()}
    try:
        if req.reset_agents:
            LIVE_MANAGER.stop()
        if req.purge_alerts or req.purge_monitoring or req.purge_archives:
            if not req.indexer_password:
                raise HTTPException(status_code=422, detail="indexer_password is required to purge Wazuh logs.")
            result["logs"] = purge_wazuh_logs(
                req.host,
                indexer_port=req.indexer_port,
                indexer_username=req.indexer_username,
                indexer_password=req.indexer_password,
                purge_alerts=req.purge_alerts,
                purge_monitoring=req.purge_monitoring,
                purge_archives=req.purge_archives,
                clear_local_keystore=req.clear_local_keystore and not req.reset_agents,
                auth_port=req.auth_port,
                verify_tls=req.verify_tls,
                timeout=req.timeout_seconds,
            )
        elif req.clear_local_keystore and not req.reset_agents:
            from archsim.siem.wazuh_agent import WazuhKeyStore

            cleared = WazuhKeyStore(req.host.strip(), req.auth_port).clear()
            result["logs"] = {"ok": True, "cleared_keystore": cleared, "deleted_patterns": [], "freed_mb_estimate": 0.0}
        if req.reset_agents:
            if not req.api_password:
                raise HTTPException(status_code=422, detail="api_password is required to reset Wazuh agents.")
            result["agents"] = reset_wazuh_manager_agents(
                req.host,
                api_port=req.api_port,
                auth_port=req.auth_port,
                remoted_port=req.port,
                api_username=req.api_username,
                api_password=req.api_password,
                restart_manager=req.restart_manager,
                verify_tls=req.verify_tls,
                timeout=req.timeout_seconds,
            )
    except SinkError as exc:
        raise HTTPException(
            status_code=422,
            detail=_scrub_secret(str(exc), req.api_password, req.indexer_password),
        ) from exc
    return result


@router.post("/api/v1/live/start")
def api_live_start(req: LiveStartRequest) -> dict[str, Any]:
    """Start (or restart) a continuous `now`-anchored live telemetry stream."""
    spec = _resolve_live_spec(req)
    custom_map = _load_custom_map(req.custom_scenarios_yaml, req.custom_scenarios_yaml_list)
    sink: TelemetrySink | None = None
    try:
        if req.sink_type == "wazuh-agent" and (req.reset_before_start or req.purge_logs_before_start):
            if not req.host or not req.host.strip():
                raise HTTPException(status_code=422, detail="Wazuh Agent Fleet sink requires a non-empty 'host'.")
            if req.purge_logs_before_start and not req.indexer_password:
                raise HTTPException(status_code=422, detail="indexer_password is required when purge_logs_before_start is enabled.")
            if req.reset_before_start and not req.api_password:
                raise HTTPException(status_code=422, detail="api_password is required when reset_before_start is enabled.")
            LIVE_MANAGER.stop()
            if req.purge_logs_before_start and req.indexer_password:
                purge_wazuh_logs(
                    req.host.strip(),
                    indexer_port=req.indexer_port,
                    indexer_username=(req.indexer_username or "admin").strip() or "admin",
                    indexer_password=req.indexer_password,
                    purge_alerts=True,
                    purge_monitoring=True,
                    purge_archives=True,
                    verify_tls=req.verify_tls,
                    timeout=max(10.0, req.timeout_seconds),
                )
            if req.reset_before_start and req.api_password:
                reset_wazuh_manager_agents(
                    req.host.strip(),
                    api_port=req.api_port,
                    auth_port=req.auth_port,
                    remoted_port=req.port if req.port != 514 else 1514,
                    api_username=(req.api_username or "wazuh-wui").strip() or "wazuh-wui",
                    api_password=req.api_password,
                    restart_manager=True,
                    verify_tls=req.verify_tls,
                    timeout=max(10.0, req.timeout_seconds),
                )
        sink = _build_live_sink(req)
        try:
            status = LIVE_MANAGER.start(
                spec,
                req.scale,
                sink,
                speed=req.speed,
                tick_seconds=req.tick_seconds,
                strip_labels=req.strip_labels,
                events_per_agent_per_min=req.events_per_agent_per_min,
                max_events_per_tick=req.max_events_per_tick,
                max_duration_minutes=req.max_duration_minutes,
                telemetry_plan=req.telemetry_plan,
                lang=req.lang,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
                custom_scenarios=custom_map,
                adaptive_evasion=req.adaptive_evasion,
            )
        except Exception:
            try:
                sink.close()
            except Exception:
                pass
            raise
    except SinkError as exc:
        raise HTTPException(
            status_code=422,
            detail=_scrub_secret(
                str(exc),
                req.token,
                req.password,
                req.api_key,
                req.enrollment_password,
                req.api_password,
                req.indexer_password,
            ),
        ) from exc
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"ok": True, **status, "architecture": LIVE_MANAGER.active_architecture()}


@router.post("/api/v1/live/stop")
def api_live_stop() -> dict[str, Any]:
    """Stop the active live telemetry stream."""
    return {"ok": True, **LIVE_MANAGER.stop()}


class TelemetryPlanGenerateRequest(BaseModel):
    """Generate (or fallback-build) reusable LLM log traffic candidates for a topology."""

    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    use_llm: bool = True
    strict_llm: bool = False
    lang: str = Field(default="en", max_length=8)


@router.post("/api/v1/telemetry-plan/generate")
def api_generate_telemetry_plan(req: TelemetryPlanGenerateRequest) -> dict[str, Any]:
    """Generate inspectable/editable LLM log traffic candidates (TelemetryPlan)."""
    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content:
        try:
            spec = parse_architecture_text(
                req.content,
                fmt=req.format,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
            )
        except LLMError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        from archsim.api.routes.replay import ReplayRequest
        spec = _resolve_replay_spec(ReplayRequest())
    try:
        plan = generate_telemetry_plan(
            spec,
            use_llm=req.use_llm,
            allow_fallback=not req.strict_llm,
            lang=req.lang,
        )
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {
        "ok": True,
        "architecture_name": spec.name,
        "source": plan.source,
        "summary": summarize_telemetry_plan(plan),
        "telemetry_plan": plan.model_dump(mode="json"),
    }


@router.get("/api/v1/live/telemetry-plan")
def api_live_get_telemetry_plan() -> dict[str, Any]:
    """Return the active live session's TelemetryPlan candidates."""
    payload = LIVE_MANAGER.get_telemetry_plan()
    if payload is None:
        raise HTTPException(status_code=404, detail="No active live session telemetry plan.")
    return {"ok": True, **payload}


@router.get("/api/v1/live/status")
def api_live_status() -> dict[str, Any]:
    """Return live session status, virtual host inventory, delivery counters, recent events & Wazuh snippets."""
    return LIVE_MANAGER.status()


@router.post("/api/v1/live/inject")
def api_live_inject(req: LiveInjectRequest) -> dict[str, Any]:
    """Inject an attack scenario at `now` into the running live telemetry stream."""
    custom_map = _load_custom_map(req.custom_scenarios_yaml, req.custom_scenarios_yaml_list)
    try:
        rec = LIVE_MANAGER.inject_attack(
            req.scenario_id,
            seed=req.seed,
            time_scale=req.time_scale,
            custom_scenarios=custom_map,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"ok": True, "injection": rec}


@router.post("/api/v1/live/reinject")
def api_live_reinject(req: LiveReinjectRequest) -> dict[str, Any]:
    """Time-shift re-inject a prior attack with identical seed anchored at `now`."""
    try:
        rec = LIVE_MANAGER.reinject_attack(req.injection_id, time_scale=req.time_scale)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc.args[0]) if exc.args else str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"ok": True, "injection": rec}


@router.post("/api/v1/live/actions")
def api_live_apply_action(req: LiveActionRequest) -> dict[str, Any]:
    """Apply a SIEM/SOAR/Wazuh Active Response mitigation (`block_ip`, `isolate_host`, `lock_user`)."""
    try:
        rule = LIVE_MANAGER.apply_action(req.action_type, req.target, req.reason)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"ok": True, "rule": rule, "active_responses": LIVE_MANAGER.status()["active_responses"]}


@router.post("/api/v1/live/actions/revoke")
def api_live_revoke_action(req: LiveActionRequest) -> dict[str, Any]:
    """Revoke a previously applied Active Response mitigation."""
    removed = LIVE_MANAGER.revoke_action(req.action_type, req.target)
    return {"ok": True, "removed": removed, "active_responses": LIVE_MANAGER.status()["active_responses"]}


@router.delete("/api/v1/live/actions")
def api_live_delete_action(req: LiveActionRequest) -> dict[str, Any]:
    """REST DELETE alias for revoking an Active Response mitigation."""
    removed = LIVE_MANAGER.revoke_action(req.action_type, req.target)
    return {"ok": True, "removed": removed, "active_responses": LIVE_MANAGER.status()["active_responses"]}


@router.post("/api/v1/live/drill/start")
def api_live_drill_start(req: LiveDrillStartRequest) -> dict[str, Any]:
    """Start a timed blind Purple-Team drill on the running live telemetry stream."""
    custom_map = _load_custom_map(req.custom_scenarios_yaml, req.custom_scenarios_yaml_list)
    try:
        drill = LIVE_MANAGER.start_drill(
            scenario_ids=req.scenario_ids or None,
            count=req.count,
            interval_seconds=req.interval_seconds,
            jitter_seconds=req.jitter_seconds,
            time_scale=req.time_scale,
            blind=req.blind,
            seed=req.seed,
            custom_scenarios=custom_map,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"ok": True, "drill": drill}


@router.post("/api/v1/live/drill/stop")
def api_live_drill_stop() -> dict[str, Any]:
    """Stop any active Purple-Team drill and cancel remaining scheduled steps."""
    return {"ok": True, "drill": LIVE_MANAGER.stop_drill()}


class LiveAarRequest(BaseModel):
    """Generate a scored After-Action Report for the current live drill/session."""

    lang: str = Field(default="en", max_length=8)


@router.post("/api/v1/live/aar")
def api_live_generate_aar(req: LiveAarRequest) -> dict[str, Any]:
    """Generate a graded AAR scorecard and Markdown report from session injections."""
    try:
        aar = LIVE_MANAGER.generate_aar(lang=req.lang)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"ok": True, **aar}


@router.get("/api/v1/live/answer-key")
def api_live_answer_key() -> dict[str, Any]:
    """Return ground-truth IoCs and attack timelines for post-exercise debriefing."""
    return LIVE_MANAGER.answer_key()


class LiveSiemPlanRequest(BaseModel):
    """Analyze SIEM server placement and network firewall collection policies for a topology."""

    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    siem_vendor: str = Field(default="wazuh", max_length=64)
    target_component_id: str | None = Field(default=None, max_length=128)
    lang: str = Field(default="ko", max_length=8)


@router.post("/api/v1/live/siem-plan")
def api_live_siem_plan(req: LiveSiemPlanRequest) -> dict[str, Any]:
    """Return SIEM server placement, rationale, and per-zone firewall/collection policies."""
    from archsim.siem.topology import build_siem_deployment_plan

    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content and req.content.strip():
        try:
            spec = parse_architecture_text(req.content, fmt=req.format, use_llm=False)
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        raise HTTPException(status_code=422, detail="Provide 'content' or 'architecture'.")
    return build_siem_deployment_plan(
        spec,
        siem_vendor=req.siem_vendor,
        target_component_id=req.target_component_id,
        lang=req.lang,
    )


@router.post("/api/v1/live/siem-provision")
def api_live_siem_provision(req: LiveSiemPlanRequest) -> dict[str, Any]:
    """Auto-add a restricted management-zone SIEM server and collection edges to the topology."""
    from archsim.api.routes.refine import _serialize_architecture_yaml
    from archsim.siem.topology import build_siem_deployment_plan, ensure_siem_in_topology

    if req.architecture is not None:
        spec = enrich_architecture(req.architecture.model_copy(deep=True))
    elif req.content and req.content.strip():
        try:
            spec = parse_architecture_text(req.content, fmt=req.format, use_llm=False)
        except (ValueError, yaml.YAMLError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    else:
        raise HTTPException(status_code=422, detail="Provide 'content' or 'architecture'.")

    updated_spec, added = ensure_siem_in_topology(spec, siem_vendor=req.siem_vendor)
    plan = build_siem_deployment_plan(updated_spec, siem_vendor=req.siem_vendor, lang=req.lang)
    return {
        "ok": True,
        "added": added,
        "yaml": _serialize_architecture_yaml(updated_spec),
        "architecture": updated_spec.model_dump(mode="json"),
        "plan": plan,
    }


class WazuhVerifyDetectionsRequest(BaseModel):
    """Query Wazuh Indexer alerts and score real detection coverage against live injections."""

    host: str = Field(..., min_length=1, max_length=255)
    indexer_port: int = Field(default=9200, ge=1, le=65535)
    indexer_username: str = Field(default="admin", max_length=128)
    indexer_password: str = Field(..., min_length=1, max_length=256)
    min_level: int = Field(default=5, ge=0, le=16)
    window_after_seconds: float = Field(default=180.0, ge=0.0, le=3600.0)
    verify_tls: bool = False
    timeout_seconds: float = Field(default=10.0, gt=0.0, le=60.0)
    baseline_report: dict[str, Any] | None = None


@router.post("/api/v1/live/wazuh/verify-detections")
def api_live_wazuh_verify_detections(req: WazuhVerifyDetectionsRequest) -> dict[str, Any]:
    """Fetch real alerts from Wazuh Indexer and score current live session injections."""
    from archsim.siem.wazuh_collector import (
        compare_detection_runs,
        fetch_wazuh_indexer_alerts,
        score_injections_against_wazuh_alerts,
    )

    ak = LIVE_MANAGER.answer_key()
    injections = ak.get("injections") or []
    if not injections:
        raise HTTPException(status_code=422, detail="No attack injections recorded in the live session yet.")

    try:
        alerts = fetch_wazuh_indexer_alerts(
            req.host.strip(),
            indexer_port=req.indexer_port,
            indexer_username=req.indexer_username.strip() or "admin",
            indexer_password=req.indexer_password,
            min_level=req.min_level,
            verify_tls=req.verify_tls,
            timeout=req.timeout_seconds,
        )
    except SinkError as exc:
        raise HTTPException(
            status_code=502,
            detail=_scrub_secret(str(exc), req.indexer_password),
        ) from exc

    report = score_injections_against_wazuh_alerts(
        injections,
        alerts,
        window_after_seconds=req.window_after_seconds,
    )
    if req.baseline_report is not None:
        report["diff"] = compare_detection_runs(req.baseline_report, report)
    return {"ok": True, **report}


class WazuhRuleFetchRequest(BaseModel):
    """Fetch a custom XML rule file from Wazuh Manager API (:55000)."""

    host: str = Field(..., min_length=1, max_length=255)
    filename: str = Field(default="z_archsim_lab_rules.xml", min_length=5, max_length=120)
    api_port: int = Field(default=55000, ge=1, le=65535)
    api_username: str = Field(default="wazuh-wui", max_length=128)
    api_password: str = Field(..., min_length=1, max_length=256)
    verify_tls: bool = False
    timeout_seconds: float = Field(default=10.0, gt=0.0, le=60.0)


@router.post("/api/v1/live/wazuh/rules/fetch")
def api_live_wazuh_rules_fetch(req: WazuhRuleFetchRequest) -> dict[str, Any]:
    """Fetch an existing custom XML rule file from Wazuh Manager API."""
    from archsim.siem.wazuh_admin import fetch_wazuh_custom_rule_file

    try:
        return fetch_wazuh_custom_rule_file(
            req.host.strip(),
            req.filename,
            api_port=req.api_port,
            api_username=req.api_username.strip() or "wazuh-wui",
            api_password=req.api_password,
            verify_tls=req.verify_tls,
            timeout=req.timeout_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except SinkError as exc:
        raise HTTPException(status_code=502, detail=_scrub_secret(str(exc), req.api_password)) from exc


class WazuhRuleDeployRequest(BaseModel):
    """Validate and deploy a custom XML rule file to Wazuh Manager API (:55000)."""

    host: str = Field(..., min_length=1, max_length=255)
    filename: str = Field(default="z_archsim_lab_rules.xml", min_length=5, max_length=120)
    xml_content: str = Field(..., min_length=1, max_length=512_000)
    api_port: int = Field(default=55000, ge=1, le=65535)
    api_username: str = Field(default="wazuh-wui", max_length=128)
    api_password: str = Field(..., min_length=1, max_length=256)
    overwrite: bool = True
    restart_manager: bool = True
    wait_ready_seconds: float = Field(default=45.0, ge=0.0, le=120.0)
    verify_tls: bool = False
    timeout_seconds: float = Field(default=15.0, gt=0.0, le=60.0)


@router.post("/api/v1/live/wazuh/rules/deploy")
def api_live_wazuh_rules_deploy(req: WazuhRuleDeployRequest) -> dict[str, Any]:
    """Validate XML locally and deploy a custom rule file to Wazuh Manager API."""
    from archsim.siem.wazuh_admin import deploy_wazuh_custom_rule_file

    try:
        return deploy_wazuh_custom_rule_file(
            req.host.strip(),
            req.filename,
            req.xml_content,
            api_port=req.api_port,
            api_username=req.api_username.strip() or "wazuh-wui",
            api_password=req.api_password,
            overwrite=req.overwrite,
            restart_manager=req.restart_manager,
            wait_ready_seconds=req.wait_ready_seconds,
            verify_tls=req.verify_tls,
            timeout=req.timeout_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except SinkError as exc:
        raise HTTPException(status_code=502, detail=_scrub_secret(str(exc), req.api_password)) from exc


class WazuhLogtestRequest(BaseModel):
    """Run explicit log lines or topology-generated sample events through Wazuh ``PUT /logtest``."""

    host: str = Field(..., min_length=1, max_length=255)
    api_port: int = Field(default=55000, ge=1, le=65535)
    api_username: str = Field(default="wazuh-wui", max_length=128)
    api_password: str = Field(..., min_length=1, max_length=256)
    log_lines: list[str] = Field(default_factory=list)
    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    max_samples: int = Field(default=8, ge=1, le=30)
    log_format: str = Field(default="syslog", max_length=32)
    location: str = Field(default="/var/log/archsim.json", max_length=255)
    verify_tls: bool = False
    timeout_seconds: float = Field(default=10.0, gt=0.0, le=60.0)


@router.post("/api/v1/live/wazuh/logtest")
def api_live_wazuh_logtest(req: WazuhLogtestRequest) -> dict[str, Any]:
    """Evaluate raw log lines against the live Wazuh Manager ``PUT /logtest`` engine."""
    from archsim.models import ScalePreset, VolumeProfile
    from archsim.siem.wazuh_admin import run_wazuh_api_logtest
    from archsim.siem.wazuh_agent import format_event_for_wazuh_agent
    from archsim.simulator import stream_telemetry

    lines = [str(ln).strip() for ln in req.log_lines if str(ln).strip()]
    if not lines:
        spec = _resolve_live_spec(
            LiveStartRequest(content=req.content, format=req.format, architecture=req.architecture, use_llm=False)
        )
        cfg = ScaleConfig(preset=ScalePreset.TINY, threat_ratio=0.35, volume_profile=VolumeProfile.COMPACT, seed=42)
        with stream_telemetry(spec, cfg, use_llm=False, sort_events=False) as stream:
            for ev in stream:
                if ev.labels.get("is_malicious"):
                    raw_msg = format_event_for_wazuh_agent(ev, strip_labels=True).decode("utf-8", errors="replace")
                    parts = raw_msg.split(":", 2)
                    lines.append(parts[2] if len(parts) == 3 else raw_msg)
                    if len(lines) >= req.max_samples:
                        break
    if not lines:
        raise HTTPException(status_code=422, detail="No log lines provided or generated for Wazuh logtest.")

    try:
        return run_wazuh_api_logtest(
            req.host.strip(),
            lines[:30],
            api_port=req.api_port,
            api_username=req.api_username.strip() or "wazuh-wui",
            api_password=req.api_password,
            log_format=req.log_format,
            location=req.location,
            verify_tls=req.verify_tls,
            timeout=req.timeout_seconds,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except SinkError as exc:
        raise HTTPException(status_code=502, detail=_scrub_secret(str(exc), req.api_password)) from exc
