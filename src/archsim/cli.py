from __future__ import annotations

import json
import os
import sys
from itertools import islice
from pathlib import Path
from typing import Literal

import typer
import uvicorn
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from archsim.api.llm_routes import load_persisted_llm_config
from archsim.audit import (
    FailOnLevel,
    format_audit_markdown,
    format_audit_sarif,
    run_architecture_audit,
)
from archsim.catalog import ATTACK_SCENARIOS, SCALE_PRESET_TOTALS
from archsim.exporters import ExportFormat, export_extension, write_events_stream
from archsim.llm import LLMError
from archsim.models import ActorCategory, ArchitectureSpec, ScaleConfig, ScalePreset, VolumeProfile
from archsim.parsers import InputFormat, parse_architecture_path, parse_architecture_text
from archsim.predictor import predict_actors
from archsim.rules_gen import RuleFormat, generate_detection_rules
from archsim.simulator import stream_telemetry
from archsim.simulator.dsl import (
    CustomAttackScenario,
    generate_custom_scenario_from_prompt,
    load_custom_scenarios_path,
)
from archsim.sinks import (
    OpenSearchSink,
    SinkError,
    SinkKind,
    SplunkHECSink,
    SyslogLineFormat,
    SyslogSink,
    TelemetrySink,
    replay_events,
)

app = typer.Typer(
    name="archsim",
    help="Predict mock security actors (external, internal EDR, admins, workloads, threats) from infrastructure architectures and generate security logs.",
    no_args_is_help=True,
)
console = Console()
load_persisted_llm_config()


def _load_spec(
    source: str | None,
    text: str | None,
    fmt: InputFormat,
    use_llm: bool = True,
    allow_fallback: bool = True,
) -> ArchitectureSpec:
    try:
        if text:
            return parse_architecture_text(text, fmt=fmt, use_llm=use_llm, allow_fallback=allow_fallback)
        if source:
            p = Path(source)
            try:
                path_exists = p.exists()
            except OSError:
                path_exists = False
            if path_exists:
                return parse_architecture_path(p, fmt=fmt, use_llm=use_llm, allow_fallback=allow_fallback)
            _looks_like_path = (
                source.startswith(("./", "../", "~", "/"))
                or "\\" in source
                or ("/" in source and " " not in source.strip())
                or p.suffix.lower() in {".yaml", ".yml", ".json", ".tf", ".hcl", ".txt", ".md"}
            )
            if fmt != "natural_language" and _looks_like_path:
                raise FileNotFoundError(f"Architecture file or directory not found: {source}")
            return parse_architecture_text(source, fmt=fmt, use_llm=use_llm, allow_fallback=allow_fallback)
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (ValidationError, ValueError, yaml.YAMLError, FileNotFoundError) as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    raise typer.BadParameter("Provide either a file/directory path or --text.")


def _parse_overrides(overrides: list[str]) -> dict[ActorCategory, int]:
    result: dict[ActorCategory, int] = {}
    for item in overrides:
        if "=" not in item:
            raise typer.BadParameter(f"Invalid override '{item}'. Expected format: category=count")
        raw_cat, raw_val = item.split("=", 1)
        try:
            cat = ActorCategory(raw_cat.strip())
            val = int(raw_val.strip())
            if val < 0:
                raise ValueError("count must be >= 0")
        except ValueError as exc:
            raise typer.BadParameter(f"Invalid override '{item}': {exc}") from exc
        result[cat] = val
    return result


def _load_custom_scenarios(
    paths: list[Path],
    prompt: str | None,
    spec: ArchitectureSpec,
    *,
    use_llm: bool,
    allow_fallback: bool,
) -> dict[str, CustomAttackScenario]:
    merged: dict[str, CustomAttackScenario] = {}
    try:
        for path in paths:
            loaded = load_custom_scenarios_path(path)
            for sc_id, sc in loaded.items():
                if sc_id in merged:
                    raise ValueError(f"Duplicate custom scenario id '{sc_id}'.")
                merged[sc_id] = sc
        if prompt:
            compiled = generate_custom_scenario_from_prompt(
                prompt,
                spec,
                use_llm=use_llm,
                allow_fallback=allow_fallback,
            )
            merged[compiled.id] = compiled
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (ValidationError, ValueError, yaml.YAMLError, FileNotFoundError) as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    return merged


@app.command("parse")
def cmd_parse(
    source: str | None = typer.Argument(None, help="Path to topology YAML/JSON, .tf file/dir, K8s YAML, or inline text."),
    text: str | None = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    fmt: InputFormat = typer.Option("auto", "--format", "-f", help="auto|topology|terraform|kubernetes|docker_compose|natural_language"),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM for natural language parsing."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail instead of falling back to rule-based parser if LLM fails or is unconfigured."),
    json_out: bool = typer.Option(False, "--json", help="Print normalized ArchitectureSpec as JSON."),
) -> None:
    """Parse an infrastructure architecture and inspect components & detected security log sources."""
    spec = _load_spec(source, text, fmt, use_llm=use_llm, allow_fallback=not strict_llm)
    if json_out:
        typer.echo(spec.model_dump_json(indent=2))
        return

    console.print(f"[bold cyan]Architecture:[/bold cyan] {spec.name} ([dim]{spec.source_format}[/dim])")
    table = Table(title=f"Parsed Components ({len(spec.components)})")
    table.add_column("ID", style="cyan")
    table.add_column("Type", style="green")
    table.add_column("Zone")
    table.add_column("Exposure")
    table.add_column("Vendor")
    table.add_column("Log Sources", style="yellow")
    for comp in spec.components:
        table.add_row(
            comp.id,
            comp.type.value,
            comp.zone.value,
            comp.exposure,
            comp.vendor,
            ", ".join(ls.value for ls in comp.log_sources),
        )
    console.print(table)
    console.print(
        f"[bold]Detected Log Sources ({len(spec.detected_log_sources)}):[/bold] "
        + ", ".join(ls.value for ls in spec.detected_log_sources)
    )
    for w in spec.warnings:
        console.print(f"[yellow]Warning:[/yellow] {w}")


@app.command("predict")
def cmd_predict(
    source: str | None = typer.Argument(None, help="Architecture file/dir path or inline text."),
    text: str | None = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    fmt: InputFormat = typer.Option("auto", "--input-format", help="Input format."),
    scale: ScalePreset = typer.Option(ScalePreset.SMALL, "--scale", "-s", help="tiny|startup|small|medium|enterprise"),
    total_actors: int | None = typer.Option(None, "--total-actors", "-n", help="Exact total mock actor count."),
    multiplier: float = typer.Option(1.0, "--multiplier", "-m", help="Scale multiplier."),
    threat_ratio: float = typer.Option(0.05, "--threat-ratio", help="Fraction of threat/compromised actors (0.0-0.5)."),
    scenario: list[str] = typer.Option([], "--scenario", help="Specific MITRE attack scenario IDs (repeatable)."),
    custom_scenario: list[Path] = typer.Option([], "--custom-scenario", help="Path to custom YAML attack scenario DSL file (repeatable)."),
    scenario_prompt: str | None = typer.Option(None, "--scenario-prompt", help="Natural-language prompt to compile into a custom attack scenario DSL."),
    override: list[str] = typer.Option([], "--override", help="Override category count, e.g. internal_employee=200."),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM for natural language parsing."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail instead of falling back to rule-based parser if LLM fails or is unconfigured."),
    seed: int = typer.Option(42, "--seed", help="Random seed for reproducibility."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write full PredictionResult JSON to file."),
) -> None:
    """Predict security actor cohorts and materialize mock user/endpoint/workload personas."""
    spec = _load_spec(source, text, fmt, use_llm=use_llm, allow_fallback=not strict_llm)
    custom_map = _load_custom_scenarios(
        custom_scenario,
        scenario_prompt,
        spec,
        use_llm=use_llm,
        allow_fallback=not strict_llm,
    )
    try:
        cfg = ScaleConfig(
            preset=scale,
            total_actors=total_actors,
            scale_multiplier=multiplier,
            category_overrides=_parse_overrides(override),
            threat_ratio=threat_ratio,
            attack_scenarios=scenario,
            seed=seed,
        )
        pred = predict_actors(
            spec,
            cfg,
            use_llm=use_llm,
            allow_fallback=not strict_llm,
            custom_scenarios=custom_map or None,
        )
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (ValidationError, ValueError) as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title=f"Predicted Security Actors — {spec.name} (Total: {pred.total_actors})")
    table.add_column("Category", style="cyan")
    table.add_column("Nature")
    table.add_column("Count", justify="right", style="bold")
    table.add_column("Share", justify="right")
    table.add_column("Log Sources", style="yellow")
    table.add_column("MITRE", style="red")
    for c in pred.cohorts:
        table.add_row(
            c.category.value,
            c.nature.value,
            str(c.count),
            f"{c.ratio * 100:.1f}%",
            ", ".join(ls.value for ls in c.expected_log_sources[:4]),
            ", ".join(c.mitre_techniques) if c.mitre_techniques else "-",
        )
    console.print(table)

    if out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(pred.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"[green]Saved prediction & {len(pred.actors)} mock actors to {out}[/green]")


@app.command("generate")
def cmd_generate(
    source: str | None = typer.Argument(None, help="Architecture file/dir path or inline text."),
    text: str | None = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    input_fmt: InputFormat = typer.Option("auto", "--input-format", help="Input format."),
    scale: ScalePreset = typer.Option(ScalePreset.TINY, "--scale", "-s", help="tiny|startup|small|medium|enterprise"),
    total_actors: int | None = typer.Option(None, "--total-actors", "-n", help="Exact total mock actor count."),
    multiplier: float = typer.Option(1.0, "--multiplier", "-m", help="Scale multiplier."),
    threat_ratio: float = typer.Option(0.08, "--threat-ratio", help="Fraction of threat/compromised actors."),
    scenario: list[str] = typer.Option([], "--scenario", help="Specific MITRE attack scenario IDs."),
    custom_scenario: list[Path] = typer.Option([], "--custom-scenario", help="Path to custom YAML attack scenario DSL file (repeatable)."),
    scenario_prompt: str | None = typer.Option(None, "--scenario-prompt", help="Natural-language prompt to compile into a custom attack scenario DSL."),
    override: list[str] = typer.Option([], "--override", help="Override category count, e.g. internal_employee=50."),
    duration: int = typer.Option(60, "--duration", "-d", help="Simulation time window in minutes."),
    events_per_actor: float = typer.Option(6.0, "--events-per-actor", help="Average baseline events per actor."),
    volume: VolumeProfile = typer.Option(
        VolumeProfile.COMPACT,
        "--volume",
        help="Log volume profile: compact | realistic (Wazuh/SIEM-scale host noise) | high_noise.",
    ),
    export_fmt: ExportFormat = typer.Option(
        "ndjson",
        "--format",
        "-f",
        help="json|ndjson|ocsf|syslog|cef|wazuh|windows_event|nginx|firewall|suricata|zeek|cloudtrail|okta|crowdstrike|native",
    ),
    strip_labels: bool = typer.Option(False, "--strip-labels", help="Omit ground-truth malicious/MITRE labels from exported logs."),
    chunk_size: int = typer.Option(10000, "--chunk-size", min=100, help="Max events buffered in RAM before external merge spill."),
    unsorted: bool = typer.Option(False, "--unsorted", help="Stream events directly in O(1) RAM without chronological sorting."),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM for natural language parsing."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail instead of falling back to rule-based parser if LLM fails or is unconfigured."),
    seed: int = typer.Option(42, "--seed", help="Random seed."),
    out_dir: Path = typer.Option(Path("./archsim_output"), "--out", "-o", help="Output directory for generated dataset."),
) -> None:
    """Run full pipeline: parse -> predict mock actors -> stream telemetry -> export logs."""
    spec = _load_spec(source, text, input_fmt, use_llm=use_llm, allow_fallback=not strict_llm)
    custom_map = _load_custom_scenarios(
        custom_scenario,
        scenario_prompt,
        spec,
        use_llm=use_llm,
        allow_fallback=not strict_llm,
    )
    try:
        cfg = ScaleConfig(
            preset=scale,
            total_actors=total_actors,
            scale_multiplier=multiplier,
            category_overrides=_parse_overrides(override),
            threat_ratio=threat_ratio,
            attack_scenarios=scenario,
            duration_minutes=duration,
            events_per_actor=events_per_actor,
            volume_profile=volume,
            seed=seed,
        )
        stream = stream_telemetry(
            spec,
            cfg,
            use_llm=use_llm,
            allow_fallback=not strict_llm,
            custom_scenarios=custom_map or None,
            sort_events=not unsorted,
            chunk_size=chunk_size,
        )
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (ValidationError, ValueError) as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "architecture.json").write_text(spec.model_dump_json(indent=2), encoding="utf-8")
    (out_dir / "actors.json").write_text(stream.prediction.model_dump_json(indent=2), encoding="utf-8")

    events_file = out_dir / f"events{export_extension(export_fmt)}"
    try:
        write_events_stream(stream, events_file, fmt=export_fmt, strip_labels=strip_labels)
        summary = stream.summary or stream.current_summary()
    finally:
        stream.close()
    (out_dir / "summary.json").write_text(summary.model_dump_json(indent=2), encoding="utf-8")

    console.print(f"[bold green]Simulation complete![/bold green] Output written to [cyan]{out_dir.resolve()}[/cyan]")
    console.print(
        f"Actors: [bold]{summary.total_actors}[/bold] (Threat: [red]{summary.threat_actors}[/red]) | "
        f"Events: [bold]{summary.total_events}[/bold] "
        f"(Benign: {summary.benign_events}, Malicious: [red]{summary.malicious_events}[/red])"
    )
    if summary.mitre_technique_counts:
        console.print(
            "[bold]MITRE ATT&CK Coverage:[/bold] "
            + ", ".join(f"{k}({v})" for k, v in summary.mitre_technique_counts.items())
        )
    console.print(f"Telemetry file: [yellow]{events_file}[/yellow] ({export_fmt})")


def _parse_host_port(target: str, default_port: int = 514) -> tuple[str, int]:
    cleaned = target.strip()
    if not cleaned:
        raise SinkError("Syslog target must not be empty.")
    if cleaned.startswith("["):
        end_idx = cleaned.find("]")
        if end_idx == -1:
            raise SinkError(f"Invalid IPv6 Syslog target '{target}': missing closing ']'.")
        host = cleaned[1:end_idx].strip()
        if not host:
            raise SinkError(f"Empty host in Syslog target '{target}'.")
        rest = cleaned[end_idx + 1 :]
        if not rest:
            return host, default_port
        if rest.startswith(":"):
            try:
                port = int(rest[1:])
            except ValueError as exc:
                raise SinkError(f"Invalid Syslog port in target '{target}'.") from exc
            return host, port
        raise SinkError(f"Invalid Syslog target '{target}'. Expected '[host]:port'.")
    if cleaned.count(":") > 1:
        raise SinkError("IPv6 syslog targets must wrap the host in brackets, e.g. '[::1]:514'.")
    if ":" in cleaned:
        host, raw_port = cleaned.rsplit(":", 1)
        try:
            port = int(raw_port)
        except ValueError as exc:
            raise SinkError(f"Invalid Syslog port in target '{target}'.") from exc
        return host, port
    return cleaned, default_port


def _build_sink(
    sink_kind: SinkKind,
    target: str,
    *,
    export_fmt: ExportFormat | None,
    strip_labels: bool,
    token: str | None,
    username: str | None,
    password: str | None,
    index: str,
    verify_tls: bool,
    sourcetype: str = "archsim:telemetry",
    timeout_seconds: float = 10.0,
) -> TelemetrySink:
    if sink_kind in ("syslog-udp", "syslog-tcp"):
        resolved_fmt = export_fmt or "syslog"
        syslog_fmt_map: dict[str, SyslogLineFormat] = {
            "syslog": "syslog",
            "cef": "cef",
            "wazuh": "wazuh_raw",
            "nginx": "nginx",
            "firewall": "firewall",
        }
        if resolved_fmt not in syslog_fmt_map:
            raise SinkError(
                "Syslog sink only supports 'syslog', 'cef', 'wazuh', 'nginx', or 'firewall' formats, "
                f"got '{resolved_fmt}'."
            )
        host, port = _parse_host_port(target)
        proto: Literal["udp", "tcp"] = "udp" if sink_kind == "syslog-udp" else "tcp"
        line_fmt: SyslogLineFormat = syslog_fmt_map[resolved_fmt]
        return SyslogSink(
            host=host,
            port=port,
            protocol=proto,
            line_format=line_fmt,
            strip_labels=strip_labels,
            timeout_seconds=timeout_seconds,
        )
    if sink_kind == "splunk-hec":
        hec_token = (token if token is not None else (os.environ.get("SPLUNK_HEC_TOKEN") or "")).strip()
        return SplunkHECSink(
            url=target,
            token=hec_token,
            index=index,
            sourcetype=sourcetype,
            export_format=export_fmt or "ocsf",
            strip_labels=strip_labels,
            timeout_seconds=timeout_seconds,
            verify_tls=verify_tls,
        )
    if sink_kind == "opensearch":
        cleaned_user = username.strip() if username is not None else None
        cleaned_pwd = password if password else None
        if username is not None or password is not None:
            api_key = token
            os_user = cleaned_user
            os_pwd = cleaned_pwd
        else:
            env_key = (os.environ.get("OPENSEARCH_API_KEY") or "").strip()
            api_key = (token.strip() if token else None) or env_key or None
            if api_key:
                os_user = None
                os_pwd = None
            else:
                env_user = (os.environ.get("OPENSEARCH_USERNAME") or "").strip()
                env_pwd = os.environ.get("OPENSEARCH_PASSWORD") or ""
                os_user = env_user or None
                os_pwd = (env_pwd or None) if os_user else None
        return OpenSearchSink(
            url=target,
            index=index,
            api_key=api_key,
            username=os_user,
            password=os_pwd,
            export_format=export_fmt or "ocsf",
            strip_labels=strip_labels,
            timeout_seconds=timeout_seconds,
            verify_tls=verify_tls,
        )
    raise SinkError(f"Unsupported sink type: {sink_kind}")


@app.command("replay")
def cmd_replay(
    source: str | None = typer.Argument(None, help="Architecture file/dir path or inline text."),
    sink: SinkKind = typer.Option(..., "--sink", help="syslog-udp|syslog-tcp|splunk-hec|opensearch"),
    target: str = typer.Option(..., "--target", help="Destination host:port (syslog) or HTTP(S) URL (Splunk/OpenSearch)."),
    text: str | None = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    input_fmt: InputFormat = typer.Option("auto", "--input-format", help="Input format."),
    scale: ScalePreset = typer.Option(ScalePreset.TINY, "--scale", "-s", help="tiny|startup|small|medium|enterprise"),
    total_actors: int | None = typer.Option(None, "--total-actors", "-n", help="Exact total mock actor count."),
    threat_ratio: float = typer.Option(0.08, "--threat-ratio", help="Fraction of threat/compromised actors."),
    scenario: list[str] = typer.Option([], "--scenario", help="Specific MITRE attack scenario IDs."),
    custom_scenario: list[Path] = typer.Option([], "--custom-scenario", help="Path to custom YAML attack scenario DSL file."),
    scenario_prompt: str | None = typer.Option(None, "--scenario-prompt", help="Natural-language prompt for custom attack scenario."),
    duration: int = typer.Option(60, "--duration", "-d", help="Simulation window in minutes."),
    events_per_actor: float = typer.Option(4.0, "--events-per-actor", help="Average baseline events per actor."),
    volume: VolumeProfile = typer.Option(
        VolumeProfile.REALISTIC,
        "--volume",
        help="Log volume profile: compact | realistic (Wazuh/SIEM-scale host noise) | high_noise.",
    ),
    export_fmt: ExportFormat | None = typer.Option(
        None,
        "--format",
        "-f",
        help="Event payload format (defaults to 'syslog' for syslog sinks, 'ocsf' for HTTP sinks).",
    ),
    strip_labels: bool = typer.Option(False, "--strip-labels", help="Omit ground-truth labels before sending to SIEM."),
    token: str | None = typer.Option(None, "--token", help="Splunk HEC token or OpenSearch API key."),
    username: str | None = typer.Option(None, "--username", help="OpenSearch Basic auth username."),
    password: str | None = typer.Option(None, "--password", help="OpenSearch Basic auth password."),
    index: str = typer.Option("archsim-telemetry", "--index", help="Target index name for Splunk/OpenSearch."),
    sourcetype: str = typer.Option("archsim:telemetry", "--sourcetype", help="Splunk HEC sourcetype."),
    max_events: int | None = typer.Option(None, "--max-events", min=1, help="Stop replay after sending at most N events."),
    timeout: float = typer.Option(10.0, "--timeout", min=0.5, help="Sink network timeout in seconds."),
    speed: float = typer.Option(0.0, "--speed", help="Replay speed multiplier (0=burst, 1.0=real-time, 10.0=10x)."),
    batch_size: int = typer.Option(100, "--batch-size", min=1, help="Batch size per sink transmission."),
    max_sleep: float = typer.Option(5.0, "--max-sleep", min=0.0, help="Cap inter-event sleep in seconds during timed replay."),
    insecure: bool = typer.Option(False, "--insecure", help="Disable TLS certificate verification for lab SIEM endpoints."),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail if LLM fails or is unconfigured."),
    seed: int = typer.Option(42, "--seed", help="Random seed."),
) -> None:
    """Stream simulated telemetry directly into a SIEM or Syslog endpoint."""
    spec = _load_spec(source, text, input_fmt, use_llm=use_llm, allow_fallback=not strict_llm)
    custom_map = _load_custom_scenarios(
        custom_scenario,
        scenario_prompt,
        spec,
        use_llm=use_llm,
        allow_fallback=not strict_llm,
    )
    try:
        sink_client = _build_sink(
            sink,
            target,
            export_fmt=export_fmt,
            strip_labels=strip_labels,
            token=token,
            username=username,
            password=password,
            index=index,
            sourcetype=sourcetype,
            timeout_seconds=timeout,
            verify_tls=not insecure,
        )
        with sink_client:
            cfg = ScaleConfig(
                preset=scale,
                total_actors=total_actors,
                threat_ratio=threat_ratio,
                attack_scenarios=scenario,
                duration_minutes=duration,
                events_per_actor=events_per_actor,
                volume_profile=volume,
                seed=seed,
            )
            stream = stream_telemetry(
                spec,
                cfg,
                use_llm=use_llm,
                allow_fallback=not strict_llm,
                custom_scenarios=custom_map or None,
            )
            try:
                event_iter = islice(stream, max_events) if max_events is not None else stream
                report = replay_events(
                    event_iter,
                    sink_client,
                    speed=speed,
                    batch_size=batch_size,
                    max_sleep_seconds=max_sleep,
                )
            finally:
                stream.close()
    except LLMError as exc:
        console.print(f"[bold red]LLM Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except SinkError as exc:
        console.print(f"[bold red]Sink Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (ValidationError, ValueError) as exc:
        console.print(f"[bold red]Input Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    console.print(
        f"[bold green]Replay complete![/bold green] sink={report.sink_type} target={report.target} "
        f"sent={report.events_sent} failed={report.failed_events} batches={report.batches_sent} "
        f"bytes={report.bytes_sent} elapsed={report.elapsed_seconds}s"
    )
    if report.failed_events > 0:
        console.print(f"[yellow]Partial failures:[/yellow] {'; '.join(report.errors[:3])}")
    if report.events_sent == 0 and report.failed_events > 0:
        raise typer.Exit(code=1)


@app.command("catalog")
def cmd_catalog() -> None:
    """Display available scale presets and MITRE ATT&CK threat scenarios."""
    preset_table = Table(title="Scale Presets")
    preset_table.add_column("Preset", style="cyan")
    preset_table.add_column("Default Total Actors", justify="right", style="bold")
    for p, cnt in SCALE_PRESET_TOTALS.items():
        preset_table.add_row(p.value, str(cnt))
    console.print(preset_table)

    sc_table = Table(title="Built-in MITRE ATT&CK Threat Scenarios")
    sc_table.add_column("Scenario ID", style="cyan")
    sc_table.add_column("Actor Category", style="yellow")
    sc_table.add_column("MITRE Techniques", style="red")
    sc_table.add_column("Description")
    for sc in ATTACK_SCENARIOS.values():
        sc_table.add_row(sc.id, sc.actor_category.value, ", ".join(sc.mitre_techniques), sc.name)
    console.print(sc_table)


@app.command("live")
def cmd_live(
    source: str | None = typer.Argument(None, help="Architecture file/dir path or inline text."),
    text: str | None = typer.Option(None, "--text", "-t", help="Inline architecture description."),
    input_fmt: InputFormat = typer.Option("auto", "--input-format", help="Input format."),
    sink: Literal["preview-only", "syslog-udp", "syslog-tcp", "splunk-hec", "opensearch", "wazuh-agent"] = typer.Option(
        "preview-only",
        "--sink",
        help="preview-only|syslog-udp|syslog-tcp|splunk-hec|opensearch|wazuh-agent",
    ),
    target: str | None = typer.Option(
        None,
        "--target",
        help="Destination host:port or HTTP(S) URL (defaults to 127.0.0.1:1514 for wazuh-agent, 127.0.0.1:514 otherwise).",
    ),
    auth_port: int = typer.Option(1515, "--auth-port", help="Wazuh authd enrollment port (for --sink wazuh-agent)."),
    enrollment_password: str | None = typer.Option(
        None,
        "--enrollment-password",
        help="Optional Wazuh authd.pass enrollment password (for --sink wazuh-agent).",
    ),
    agent_groups: str = typer.Option("archsim", "--agent-groups", help="Wazuh agent group(s) (for --sink wazuh-agent)."),
    max_agents: int = typer.Option(150, "--max-agents", min=0, max=500, help="Max virtual Wazuh agents to enroll (0=auto-all up to 500)."),
    agent_scope: Literal["os_hosts", "all_assets"] = typer.Option(
        "os_hosts",
        "--agent-scope",
        help="Wazuh collection mode: os_hosts (realistic: OS hosts + 1 collector) | all_assets (enroll network/cloud devices too).",
    ),
    agent_version: str = typer.Option("v4.9.2", "--agent-version", help="Reported Wazuh agent version."),
    agent_modules: bool = typer.Option(
        True,
        "--agent-modules/--no-agent-modules",
        help="Emit Wazuh agent deep modules (Syscollector inventory, FIM, SCA) for OS hosts.",
    ),
    native_formats: bool = typer.Option(
        True,
        "--native-formats/--no-native-formats",
        help="Emit native Windows EventChannel XML-in-JSON and Linux auditd/sudo/PAM logs for Wazuh built-in rules.",
    ),
    ids_sensor: bool = typer.Option(
        True,
        "--ids-sensor/--no-ids-sensor",
        help="Emit paired Suricata EVE JSON and Zeek JSON virtual network IDS telemetry.",
    ),
    mission: str | None = typer.Option(
        None,
        "--mission",
        help="Launch a built-in defense Mission Lab Pack (see 'archsim missions').",
    ),
    aar_out: Path | None = typer.Option(
        None,
        "--aar-out",
        help="Write an After-Action Report (Markdown or .json) when the live session stops.",
    ),
    reset_agents: bool = typer.Option(False, "--reset-agents", help="Delete all existing Wazuh agents and restart manager so IDs reset to 001."),
    api_port: int = typer.Option(55000, "--api-port", help="Wazuh Manager API port (for --reset-agents)."),
    api_username: str = typer.Option("wazuh-wui", "--api-username", help="Wazuh Manager API username."),
    api_password: str | None = typer.Option(None, "--api-password", help="Wazuh Manager API password (for --reset-agents)."),
    purge_logs: bool = typer.Option(False, "--purge-logs", help="Delete existing wazuh-alerts/monitoring/statistics/archives indices before starting."),
    indexer_port: int = typer.Option(9200, "--indexer-port", help="Wazuh Indexer port (for --purge-logs)."),
    indexer_username: str = typer.Option("admin", "--indexer-username", help="Wazuh Indexer username."),
    indexer_password: str | None = typer.Option(None, "--indexer-password", help="Wazuh Indexer password (for --purge-logs)."),
    export_fmt: ExportFormat | None = typer.Option(
        None,
        "--format",
        "-f",
        help="Payload format (defaults to 'wazuh' for syslog sinks, 'ocsf' for HTTP sinks).",
    ),
    scale: ScalePreset = typer.Option(ScalePreset.TINY, "--scale", "-s", help="tiny|startup|small|medium|enterprise"),
    total_actors: int | None = typer.Option(None, "--total-actors", "-n", help="Exact total mock actor count."),
    volume: VolumeProfile = typer.Option(
        VolumeProfile.REALISTIC,
        "--volume",
        help="Log volume profile: compact | realistic | high_noise.",
    ),
    speed: float = typer.Option(1.0, "--speed", help="Pacing speed multiplier."),
    tick_seconds: float = typer.Option(1.0, "--tick-seconds", help="Interval between live ticks in seconds."),
    events_per_agent_min: float | None = typer.Option(
        None,
        "--events-per-agent-min",
        min=0.0,
        max=1200.0,
        help="Target logs per minute per active agent (0/omitted = auto by --volume).",
    ),
    max_events_per_tick: int = typer.Option(
        1500,
        "--max-events-per-tick",
        min=10,
        max=5000,
        help="Safety cap for generated events per tick.",
    ),
    duration_seconds: float = typer.Option(0.0, "--duration-seconds", help="Stop after N seconds (0 = run until Ctrl+C)."),
    strip_labels: bool = typer.Option(
        True,
        "--strip-labels/--keep-labels",
        help="Strip ground-truth labels before sending to SIEM (default: strip).",
    ),
    inject_scenario: str | None = typer.Option(None, "--inject-scenario", help="Optional attack scenario to inject during the run."),
    inject_delay: float = typer.Option(2.0, "--inject-delay", help="Seconds to wait before injecting --inject-scenario."),
    token: str | None = typer.Option(None, "--token", help="Splunk HEC token or OpenSearch API key."),
    username: str | None = typer.Option(None, "--username", help="OpenSearch Basic auth username."),
    password: str | None = typer.Option(None, "--password", help="OpenSearch Basic auth password."),
    index: str = typer.Option("archsim-live", "--index", help="Target index name for Splunk/OpenSearch."),
    sourcetype: str = typer.Option("archsim:live", "--sourcetype", help="Splunk HEC sourcetype."),
    insecure: bool = typer.Option(False, "--insecure", help="Disable TLS certificate verification."),
    telemetry_plan_in: Path | None = typer.Option(
        None,
        "--telemetry-plan-in",
        help="Path to a saved TelemetryPlan JSON file (reuses LLM log traffic candidates).",
    ),
    telemetry_plan_out: Path | None = typer.Option(
        None,
        "--telemetry-plan-out",
        help="Write the active TelemetryPlan JSON (LLM log traffic candidates) to this file.",
    ),
    use_llm: bool = typer.Option(True, "--llm/--no-llm", help="Use configured LLM to generate log traffic candidates (default: on, with fallback)."),
    strict_llm: bool = typer.Option(False, "--strict-llm", help="Fail if LLM fails or is unconfigured."),
    seed: int = typer.Option(42, "--seed", help="Random seed."),
) -> None:
    """Continuously stream now-anchored multi-host security telemetry for live SIEM/SOAR practice."""
    import time

    from archsim.simulator.live_engine import LiveSessionManager, MemoryRingSink

    mission_obj = None
    if mission is not None:
        from archsim.missions import get_mission

        try:
            mission_obj = get_mission(mission)
        except ValueError as exc:
            console.print(f"[bold red]Mission Error:[/bold red] {exc}")
            raise typer.Exit(code=1) from exc
        spec = parse_architecture_text(mission_obj.topology_yaml, fmt="topology", use_llm=False)
        scale = mission_obj.scale_preset
    else:
        spec = _load_spec(source, text, input_fmt, use_llm=use_llm, allow_fallback=not strict_llm)
    try:
        sink_client: TelemetrySink
        resolved_target = target or ("127.0.0.1:1514" if sink == "wazuh-agent" else "127.0.0.1:514")
        if sink == "preview-only":
            sink_client = MemoryRingSink(maxlen=500)
        elif sink == "wazuh-agent":
            from archsim.wazuh_agent import WazuhAgentFleetSink, purge_wazuh_logs, reset_wazuh_manager_agents

            wa_host, wa_port = _parse_host_port(resolved_target, default_port=1514)
            if purge_logs:
                if not indexer_password:
                    raise SinkError("--purge-logs requires --indexer-password.")
                res_p = purge_wazuh_logs(
                    wa_host.strip(),
                    indexer_port=indexer_port,
                    indexer_username=indexer_username,
                    indexer_password=indexer_password,
                    verify_tls=not insecure,
                )
                console.print(f"[yellow]Purged Wazuh indices:[/yellow] {res_p['deleted_patterns']} (~{res_p['freed_mb_estimate']} MB)")
            if reset_agents:
                if not api_password:
                    raise SinkError("--reset-agents requires --api-password.")
                res_r = reset_wazuh_manager_agents(
                    wa_host.strip(),
                    api_port=api_port,
                    auth_port=auth_port,
                    remoted_port=wa_port,
                    api_username=api_username,
                    api_password=api_password,
                    restart_manager=True,
                    verify_tls=not insecure,
                )
                console.print(f"[yellow]Reset Wazuh agents to #001:[/yellow] deleted={res_r['deleted_agents']} ready={res_r['manager_ready']}")
            sink_client = WazuhAgentFleetSink(
                manager_host=wa_host.strip(),
                port=wa_port,
                auth_port=auth_port,
                enrollment_password=enrollment_password,
                agent_groups=agent_groups,
                agent_version=agent_version,
                max_agents=max_agents,
                agent_scope=agent_scope,
                strip_labels=strip_labels,
                verify_tls=not insecure,
                enable_agent_modules=agent_modules,
                enable_native_formats=native_formats,
                enable_ids_sensor=ids_sensor,
            )
        else:
            default_fmt: ExportFormat = "wazuh" if sink in ("syslog-udp", "syslog-tcp") else "ocsf"
            sink_client = _build_sink(
                sink,
                resolved_target,
                export_fmt=export_fmt or default_fmt,
                strip_labels=strip_labels,
                token=token,
                username=username,
                password=password,
                index=index,
                sourcetype=sourcetype,
                verify_tls=not insecure,
            )
    except SinkError as exc:
        console.print(f"[bold red]Sink Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    cfg = ScaleConfig(
        preset=scale,
        total_actors=total_actors,
        volume_profile=volume,
        seed=seed,
    )
    loaded_plan = None
    if telemetry_plan_in is not None:
        from archsim.llm_content import TelemetryPlan

        try:
            loaded_plan = TelemetryPlan.model_validate_json(telemetry_plan_in.read_text(encoding="utf-8"))
        except (OSError, ValidationError, ValueError) as exc:
            sink_client.close()
            console.print(f"[bold red]TelemetryPlan Error:[/bold red] {exc}")
            raise typer.Exit(code=1) from exc

    manager = LiveSessionManager()
    try:
        st = manager.start(
            spec,
            cfg,
            sink_client,
            speed=speed,
            tick_seconds=tick_seconds,
            events_per_agent_per_min=events_per_agent_min,
            max_events_per_tick=max_events_per_tick,
            strip_labels=strip_labels,
            telemetry_plan=loaded_plan,
            use_llm=use_llm,
            allow_fallback=not strict_llm,
        )
        if telemetry_plan_out is not None:
            tp_payload = manager.get_telemetry_plan()
            if tp_payload is not None:
                telemetry_plan_out.parent.mkdir(parents=True, exist_ok=True)
                telemetry_plan_out.write_text(
                    json.dumps(tp_payload["telemetry_plan"], indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
    except SinkError as exc:
        manager.stop()
        sink_client.close()
        console.print(f"[bold red]Sink Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    except (LLMError, ValueError, OSError) as exc:
        manager.stop()
        sink_client.close()
        console.print(f"[bold red]Live Start Error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    if mission_obj is not None:
        brief = manager.schedule_mission_stages(mission_obj.mission_id)
        console.print(f"[bold cyan]Mission started:[/bold cyan] {brief['title']} ({brief['stage_count']} blind stages)")

    console.print(
        f"[bold green]Live SIEM session started[/bold green] | arch={spec.name} "
        f"hosts={st['virtual_host_count']} sink={st['sink_type']} target={st['sink_target']} "
        f"strip_labels={strip_labels}"
    )

    t0 = time.monotonic()
    injected = False
    last_print = 0.0
    try:
        while True:
            elapsed = time.monotonic() - t0
            if inject_scenario and not injected and elapsed >= inject_delay:
                inj = manager.inject_attack(inject_scenario)
                injected = True
                console.print(
                    f"[bold yellow]Injected attack:[/bold yellow] id={inj['injection_id']} "
                    f"scenario={inj['scenario_id']} steps={inj['total_steps']} seed={inj['seed']}"
                )
            if duration_seconds > 0 and elapsed >= duration_seconds:
                break
            if elapsed - last_print >= 5.0:
                cur = manager.status()
                console.print(
                    f"[dim]t={elapsed:5.1f}s[/dim] sent={cur['events_sent']} "
                    f"eps={cur['events_per_second']} failed={cur['failed_events']} "
                    f"queued_atk={cur['queued_attack_steps']}"
                )
                last_print = elapsed
            time.sleep(0.1)
    except KeyboardInterrupt:
        console.print("\n[yellow]Stopping live session...[/yellow]")
    finally:
        if aar_out is not None:
            aar_data = manager.after_action_report()
            aar_out.parent.mkdir(parents=True, exist_ok=True)
            if aar_out.suffix.lower() == ".json":
                aar_out.write_text(json.dumps(aar_data, indent=2, ensure_ascii=False), encoding="utf-8")
            else:
                aar_out.write_text(aar_data["markdown"], encoding="utf-8")
            console.print(f"[bold cyan]AAR saved:[/bold cyan] {aar_out} (grade={aar_data['grade']} score={aar_data['score']})")
        final = manager.stop()

    console.print(
        f"[bold green]Live session stopped![/bold green] sent={final['events_sent']} "
        f"failed={final['failed_events']} bytes={final['bytes_sent']} hosts={final['virtual_host_count']}"
    )


@app.command("missions")
def cmd_missions(
    lang: str = typer.Option("en", "--lang", help="Display language: en, ko, or ja."),
    export_id: str | None = typer.Option(
        None,
        "--export",
        help="Export a built-in or custom Mission Pack as portable YAML.",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help="Output file path when using --export.",
    ),
    import_file: Path | None = typer.Option(
        None,
        "--import-file",
        help="Import and save a custom Mission Pack YAML file.",
    ),
    delete_id: str | None = typer.Option(
        None,
        "--delete",
        help="Delete a saved custom Mission Pack by mission_id.",
    ),
) -> None:
    """List, export, import, or delete defense Mission Lab Packs for guided Wazuh/SIEM training."""
    from archsim.missions import (
        delete_custom_mission,
        export_mission_yaml,
        import_mission_yaml,
        list_missions,
    )

    if import_file is not None:
        if not import_file.exists():
            console.print(f"[bold red]Mission Import Error:[/bold red] File not found: {import_file}")
            raise typer.Exit(code=1)
        try:
            pack = import_mission_yaml(import_file.read_text(encoding="utf-8"), save=True, overwrite=True)
        except ValueError as exc:
            console.print(f"[bold red]Mission Import Error:[/bold red] {exc}")
            raise typer.Exit(code=1) from exc
        console.print(
            f"[bold green]Imported custom mission:[/bold green] {pack.mission_id} "
            f"({len(pack.stages)} stage(s), difficulty={pack.difficulty})"
        )
        return

    if delete_id is not None:
        try:
            deleted = delete_custom_mission(delete_id)
        except ValueError as exc:
            console.print(f"[bold red]Mission Delete Error:[/bold red] {exc}")
            raise typer.Exit(code=1) from exc
        if not deleted:
            console.print(f"[bold red]Mission Delete Error:[/bold red] Custom mission '{delete_id}' not found.")
            raise typer.Exit(code=1)
        console.print(f"[bold green]Deleted custom mission:[/bold green] {delete_id}")
        return

    if export_id is not None:
        try:
            yaml_text = export_mission_yaml(export_id)
        except ValueError as exc:
            console.print(f"[bold red]Mission Export Error:[/bold red] {exc}")
            raise typer.Exit(code=1) from exc
        if out is not None:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(yaml_text, encoding="utf-8")
            console.print(f"[bold green]Exported mission '{export_id}'[/bold green] -> {out}")
        else:
            typer.echo(yaml_text.rstrip("\n"))
        return

    table = Table(title="ArchSim Defense Mission Lab Packs")
    table.add_column("Mission ID", style="cyan", no_wrap=True)
    table.add_column("Source", no_wrap=True)
    table.add_column("Difficulty")
    table.add_column("Industry")
    table.add_column("Stages", justify="right")
    table.add_column("Target MTTR", justify="right")
    table.add_column("Title")
    for m in list_missions(lang=lang):
        table.add_row(
            m["mission_id"],
            "custom" if m.get("is_custom") else "built-in",
            m["difficulty"],
            m["industry"],
            str(m["stage_count"]),
            f"{m['target_mttr_seconds']:.0f}s",
            m["title"],
        )
    console.print(table)


@app.command("audit")
def cmd_audit(
    source: str = typer.Argument(
        ...,
        help="Path to architecture file (YAML, Terraform, K8s, Compose, NL) or '-' for stdin.",
    ),
    input_format: InputFormat = typer.Option("auto", "--input-format", "-i", help="Input format."),
    output_format: Literal["markdown", "sarif", "json"] = typer.Option(
        "markdown",
        "--format",
        "-f",
        help="Report format: markdown, sarif, or json.",
    ),
    fail_on: FailOnLevel = typer.Option(
        "high",
        "--fail-on",
        help="Fail CI gate (exit code 2) at or above severity: critical, high, medium, low, none.",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help="Write report output to file instead of stdout.",
    ),
    use_llm: bool = typer.Option(
        False,
        "--llm/--no-llm",
        help="Enable optional LLM remediation summary.",
    ),
) -> None:
    """Run Shift-Left architecture security audit (Markdown, SARIF v2.1.0, or JSON)."""
    if source == "-":
        raw = sys.stdin.read()
        spec = _load_spec(None, raw, fmt=input_format, use_llm=use_llm, allow_fallback=True)
        artifact_uri = "stdin"
    else:
        spec = _load_spec(source, None, fmt=input_format, use_llm=use_llm, allow_fallback=True)
        artifact_uri = source

    report = run_architecture_audit(spec, fail_on=fail_on, use_llm=use_llm, source_file=artifact_uri)
    if output_format == "markdown":
        rendered = format_audit_markdown(report)
    elif output_format == "sarif":
        rendered = json.dumps(format_audit_sarif(report, artifact_uri=artifact_uri), indent=2, ensure_ascii=False)
    else:
        rendered = report.model_dump_json(indent=2)

    if out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered if rendered.endswith("\n") else rendered + "\n", encoding="utf-8")
    else:
        typer.echo(rendered.rstrip("\n"))

    if not report.passed:
        raise typer.Exit(code=2)


@app.command("rules")
def cmd_rules(
    source: str = typer.Argument(
        ...,
        help="Path to architecture file (YAML, Terraform, K8s, Compose, NL) or '-' for stdin.",
    ),
    input_format: InputFormat = typer.Option("auto", "--input-format", "-i", help="Input format."),
    scenario: list[str] = typer.Option(
        [],
        "--scenario",
        help="Built-in or custom scenario ID(s) to cover (repeatable).",
    ),
    custom_scenario: list[Path] = typer.Option(
        [],
        "--custom-scenario",
        help="Path(s) to custom attack scenario YAML file(s).",
    ),
    rule_format: RuleFormat = typer.Option(
        "both",
        "--format",
        "-f",
        help="Output format: wazuh, sigma, or both.",
    ),
    base_rule_id: int = typer.Option(
        100600,
        "--base-rule-id",
        min=100000,
        max=120000,
        help="Starting Wazuh custom rule ID.",
    ),
    parent_rule_id: int | None = typer.Option(
        None,
        "--parent-rule-id",
        min=100000,
        max=120000,
        help="Attach generated JSON rules to an existing parent rule ID (e.g. 100500) to avoid shadowing.",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help="Output file (for wazuh/sigma) or directory (for both).",
    ),
    use_llm: bool = typer.Option(
        False,
        "--llm/--no-llm",
        help="Enable LLM for natural language topology parsing.",
    ),
) -> None:
    """Generate topology- & scenario-tailored Wazuh XML and Sigma YAML detection rules."""
    if source == "-":
        raw = sys.stdin.read()
        spec = _load_spec(None, raw, fmt=input_format, use_llm=use_llm, allow_fallback=True)
    else:
        spec = _load_spec(source, None, fmt=input_format, use_llm=use_llm, allow_fallback=True)

    custom_map: dict[str, CustomAttackScenario] = {}
    for p in custom_scenario:
        try:
            custom_map.update(load_custom_scenarios_path(p))
        except (OSError, ValueError, Exception) as exc:
            console.print(f"[bold red]Scenario Error:[/bold red] {exc}")
            raise typer.Exit(code=1) from exc

    result = generate_detection_rules(
        spec,
        scenario_ids=scenario or None,
        custom_scenarios=custom_map or None,
        base_rule_id=base_rule_id,
        parent_rule_id=parent_rule_id,
    )

    if out is not None:
        if rule_format == "both":
            out.mkdir(parents=True, exist_ok=True)
            (out / "archsim_generated_rules.xml").write_text(result.wazuh_xml, encoding="utf-8")
            (out / "archsim_sigma_rules.yml").write_text(result.sigma_yaml, encoding="utf-8")
            console.print(
                f"[bold green]Generated {result.rule_count} rules[/bold green] "
                f"-> {out / 'archsim_generated_rules.xml'}, {out / 'archsim_sigma_rules.yml'}"
            )
        elif rule_format == "wazuh":
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(result.wazuh_xml, encoding="utf-8")
        else:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(result.sigma_yaml, encoding="utf-8")
        return

    if rule_format == "wazuh":
        typer.echo(result.wazuh_xml.rstrip("\n"))
    elif rule_format == "sigma":
        typer.echo(result.sigma_yaml.rstrip("\n"))
    else:
        typer.echo("<!-- ===== WAZUH CUSTOM RULES ===== -->")
        typer.echo(result.wazuh_xml.rstrip("\n"))
        typer.echo("\n# ===== SIGMA YAML RULES =====")
        typer.echo(result.sigma_yaml.rstrip("\n"))


@app.command("serve")
def cmd_serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host."),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port."),
) -> None:
    """Launch the archsim FastAPI REST server."""
    console.print(
        f"[bold green]Starting archsim server[/bold green] | "
        f"Dashboard: http://{host}:{port}/ | API Docs: http://{host}:{port}/docs"
    )
    uvicorn.run("archsim.api.app:app", host=host, port=port, reload=False)


if __name__ == "__main__":
    app()
