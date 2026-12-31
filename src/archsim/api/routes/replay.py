from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any, Literal
from urllib.parse import urlparse

import yaml
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from archsim.exporters import ExportFormat
from archsim.llm.client import LLMError
from archsim.models import ArchitectureSpec, ScaleConfig, SecurityEvent
from archsim.parsers import InputFormat, parse_architecture_text
from archsim.parsers.base import enrich_architecture
from archsim.siem.sinks import (
    OpenSearchSink,
    SinkError,
    SinkKind,
    SplunkHECSink,
    SyslogLineFormat,
    SyslogSink,
    TelemetrySink,
    replay_events,
)
from archsim.simulator import stream_telemetry
from archsim.simulator.dsl import (
    CustomAttackScenario,
    generate_custom_scenario_from_prompt,
    load_custom_scenarios_yaml,
)

router = APIRouter(tags=["replay"])
_BLOCKED_METADATA_HOSTS = frozenset({"169.254.169.254", "metadata.google.internal", "metadata.goog"})


def _validate_sink_url(raw_url: str) -> str:
    import ipaddress

    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=422, detail="Sink URL must use http:// or https:// with a valid host.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    blocked = _BLOCKED_METADATA_HOSTS | {"169.254.170.2", "fd00:ec2::254"}
    if host in blocked:
        raise HTTPException(status_code=422, detail="Cloud metadata endpoints are not allowed.")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if str(ip) in blocked:
            raise HTTPException(status_code=422, detail="Cloud metadata endpoints are not allowed.")
    except ValueError:
        pass
    return raw_url


def _scrub_secret(msg: str, *secrets: str | None) -> str:
    cleaned = msg
    for sec in secrets:
        if sec:
            cleaned = cleaned.replace(sec, "***")
    return cleaned


class ReplayRequest(BaseModel):
    """Request payload for streaming simulated telemetry directly to a SIEM sink."""

    content: str | None = Field(default=None, max_length=512_000)
    format: InputFormat = "auto"
    architecture: ArchitectureSpec | None = None
    scale: ScaleConfig = Field(default_factory=ScaleConfig)
    custom_scenarios_yaml: str | None = Field(default=None, max_length=256_000)
    custom_scenarios_yaml_list: list[str] = Field(default_factory=list)
    custom_scenario_prompt: str | None = Field(default=None, max_length=4_000)
    use_llm: bool = True
    strict_llm: bool = False

    sink_type: SinkKind = "syslog-udp"
    host: str | None = Field(default=None, max_length=255)
    port: int = Field(default=514, ge=1, le=65535)
    line_format: SyslogLineFormat = "syslog"

    url: str | None = Field(default=None, max_length=512)
    token: str | None = Field(default=None, max_length=512)
    index: str = Field(default="archsim-telemetry", max_length=255)
    sourcetype: str = Field(default="archsim:telemetry", max_length=128)
    username: str | None = Field(default=None, max_length=128)
    password: str | None = Field(default=None, max_length=256)
    api_key: str | None = Field(default=None, max_length=512)
    verify_tls: bool = True

    export_format: ExportFormat = "ocsf"
    strip_labels: bool = False
    speed: float = Field(default=0.0, ge=0.0, le=1000.0)
    batch_size: int = Field(default=100, ge=1, le=1000)
    max_events: int = Field(default=500, ge=1, le=50_000)
    timeout_seconds: float = Field(default=5.0, gt=0.0, le=30.0)


def _iter_limited(events: Iterable[SecurityEvent], limit: int) -> Iterator[SecurityEvent]:
    it = iter(events)
    close_source = getattr(events, "close", None)
    try:
        yielded = 0
        for ev in it:
            if yielded >= limit:
                break
            yield ev
            yielded += 1
            if yielded >= limit:
                break
    finally:
        close_fn = getattr(it, "close", None)
        if callable(close_fn):
            close_fn()
        if callable(close_source) and close_source is not close_fn:
            close_source()


def _resolve_replay_spec(req: ReplayRequest) -> ArchitectureSpec:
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
    raise HTTPException(status_code=400, detail="Provide either 'content' or 'architecture'.")


def _resolve_replay_custom_scenarios(
    spec: ArchitectureSpec,
    req: ReplayRequest,
) -> dict[str, CustomAttackScenario]:
    custom_map: dict[str, CustomAttackScenario] = {}
    try:
        if req.custom_scenarios_yaml and req.custom_scenarios_yaml.strip():
            for sc_id, loaded_sc in load_custom_scenarios_yaml(req.custom_scenarios_yaml).items():
                if sc_id in custom_map:
                    raise ValueError(f"Duplicate custom scenario id '{sc_id}'.")
                custom_map[sc_id] = loaded_sc
        for extra_yaml in req.custom_scenarios_yaml_list:
            if not extra_yaml or not extra_yaml.strip():
                continue
            for sc_id, loaded_sc in load_custom_scenarios_yaml(extra_yaml).items():
                if sc_id in custom_map:
                    raise ValueError(f"Duplicate custom scenario id '{sc_id}'.")
                custom_map[sc_id] = loaded_sc
        if req.custom_scenario_prompt:
            sc_obj = generate_custom_scenario_from_prompt(
                req.custom_scenario_prompt,
                spec,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
            )
            custom_map[sc_obj.id] = sc_obj
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except (ValueError, yaml.YAMLError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return custom_map


def _build_sink(req: ReplayRequest) -> TelemetrySink:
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
            sourcetype=req.sourcetype.strip() or "archsim:telemetry",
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
            index=req.index.strip() or "archsim-telemetry",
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


@router.post("/api/v1/replay")
def api_replay_to_siem(req: ReplayRequest) -> dict[str, Any]:
    """Generate simulated security telemetry and ship it directly to a configured SIEM sink."""
    spec = _resolve_replay_spec(req)
    custom_map = _resolve_replay_custom_scenarios(spec, req)

    try:
        sink = _build_sink(req)
    except SinkError as exc:
        raise HTTPException(
            status_code=422,
            detail=_scrub_secret(str(exc), req.token, req.password, req.api_key),
        ) from exc

    try:
        with sink:
            with stream_telemetry(
                spec,
                req.scale,
                use_llm=req.use_llm,
                allow_fallback=not req.strict_llm,
                custom_scenarios=custom_map or None,
            ) as stream:
                report = replay_events(
                    _iter_limited(stream, req.max_events),
                    sink,
                    speed=req.speed,
                    batch_size=req.batch_size,
                    max_sleep_seconds=2.0,
                )
                summary = stream.summary or stream.current_summary()
    except SinkError as exc:
        raise HTTPException(
            status_code=502,
            detail=_scrub_secret(str(exc), req.token, req.password, req.api_key),
        ) from exc
    except LLMError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return {
        "ok": report.failed_events == 0 and not report.errors,
        "report": report.model_dump(mode="json"),
        "summary": summary.model_dump(mode="json"),
        "max_events": req.max_events,
    }
