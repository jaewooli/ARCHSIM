"""Real-time/accelerated replay engine and SIEM sinks (Syslog UDP/TCP, Splunk HEC, OpenSearch)."""

from __future__ import annotations

import json
import math
import re
import socket
import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from datetime import datetime
from typing import Any, Literal
from urllib.parse import urlparse, urlunparse

import httpx
from pydantic import BaseModel, Field, SecretStr

from archsim.exporters import ExportFormat, event_to_record
from archsim.exporters.siem_native import (
    to_firewall_line,
    to_nginx_line,
    to_wazuh_syslog_line,
)
from archsim.exporters.syslog_cef import to_cef_line, to_syslog_line
from archsim.models import SecurityEvent

SinkKind = Literal["syslog-udp", "syslog-tcp", "splunk-hec", "opensearch"]
SyslogLineFormat = Literal["syslog", "cef", "wazuh_raw", "nginx", "firewall"]
_VALID_SYSLOG_LINE_FORMATS = frozenset({"syslog", "cef", "wazuh_raw", "nginx", "firewall"})


class SinkError(RuntimeError):
    """Raised when SIEM sink configuration or delivery fails fatally."""


class SinkDeliveryReport(BaseModel):
    """Summary of a batch or replayed telemetry delivery run."""

    sink_type: str
    target: str
    events_sent: int = 0
    batches_sent: int = 0
    failed_events: int = 0
    bytes_sent: int = 0
    elapsed_seconds: float = 0.0
    errors: list[str] = Field(default_factory=list)


_OPENSEARCH_INDEX_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,254}$")
_MAX_HTTP_BATCH_BYTES = 4_500_000


def _validate_http_url(url: str) -> str:
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise SinkError(f"Invalid HTTP(S) sink URL '{url}'. Expected http:// or https:// URL.")
    return cleaned


def _redact_url_credentials(url: str) -> str:
    """Return URL with userinfo (username/password) stripped for safe display/logging."""
    parsed = urlparse(url)
    if parsed.username is None and parsed.password is None:
        return url
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    return urlunparse(parsed._replace(netloc=netloc))


def _extract_url_secrets(url: str) -> tuple[str, ...]:
    parsed = urlparse(url)
    out: list[str] = []
    if parsed.password:
        out.append(parsed.password)
    return tuple(out)


def _append_url_path(url: str, suffix: str, *, only_if_root: bool = False) -> str:
    """Append a path suffix cleanly to a validated HTTP(S) URL while preserving query params."""
    parsed = urlparse(url)
    path = parsed.path or ""
    if only_if_root:
        new_path = suffix if path in ("", "/") else path
    else:
        stripped = path.rstrip("/")
        new_path = path if stripped.endswith(suffix) else f"{stripped}{suffix}"
    return urlunparse(parsed._replace(path=new_path))


def _scrub_secrets(text: str, secrets: tuple[str, ...]) -> str:
    cleaned = text
    for secret in secrets:
        if secret:
            cleaned = cleaned.replace(secret, "***")
    return cleaned


def _retry_delay_seconds(resp: httpx.Response | None, attempt: int) -> float:
    if resp is not None and resp.status_code in (429, 503):
        ra = resp.headers.get("Retry-After")
        if ra is not None:
            try:
                val = float(ra.strip())
                if math.isfinite(val) and val >= 0:
                    return min(10.0, val)
            except ValueError:
                pass
    return min(1.0, 0.2 * attempt)


def _post_with_retries(
    client: httpx.Client,
    url: str,
    *,
    content: bytes,
    headers: dict[str, str],
    max_retries: int,
    sleep_fn: Callable[[float], Any],
    secrets: tuple[str, ...] = (),
) -> httpx.Response:
    """POST payload with bounded retries for 429/5xx/network errors without leaking credentials."""
    attempt = 0
    while True:
        try:
            resp = client.post(url, content=content, headers=headers)
        except httpx.HTTPError as exc:
            if attempt >= max_retries:
                raise SinkError(f"HTTP sink delivery error: {_scrub_secrets(str(exc), secrets)}") from exc
            attempt += 1
            sleep_fn(_retry_delay_seconds(None, attempt))
            continue

        if resp.status_code in (429, 500, 502, 503, 504) and attempt < max_retries:
            attempt += 1
            sleep_fn(_retry_delay_seconds(resp, attempt))
            continue
        if resp.status_code >= 400:
            body_preview = _scrub_secrets(resp.text[:240], secrets)
            raise SinkError(f"HTTP sink rejected batch with status {resp.status_code}: {body_preview}")
        return resp


class TelemetrySink(ABC):
    """Abstract destination sink for streaming or replayed SecurityEvent batches."""

    sink_type: str
    target: str

    @abstractmethod
    def send_batch(self, events: list[SecurityEvent]) -> tuple[int, int, list[str]]:
        """Deliver a batch and return (bytes_sent, failed_events, error_messages)."""

    def close(self) -> None:
        return None

    def __enter__(self) -> TelemetrySink:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class SyslogSink(TelemetrySink):
    """Syslog RFC 5424, ArcSight CEF, Wazuh-decoder raw, Nginx, or Firewall sender over UDP/TCP."""

    def __init__(
        self,
        host: str,
        port: int = 514,
        protocol: Literal["udp", "tcp"] = "udp",
        line_format: SyslogLineFormat = "syslog",
        strip_labels: bool = False,
        timeout_seconds: float = 5.0,
    ) -> None:
        cleaned_host = host.strip()
        if not cleaned_host:
            raise SinkError("Syslog host must not be empty.")
        if not (1 <= port <= 65535):
            raise SinkError(f"Invalid Syslog port '{port}'. Expected 1..65535.")
        if protocol not in ("udp", "tcp"):
            raise SinkError(f"SyslogSink protocol must be 'udp' or 'tcp', got '{protocol}'.")
        if line_format not in _VALID_SYSLOG_LINE_FORMATS:
            raise SinkError(
                f"SyslogSink line_format must be one of {sorted(_VALID_SYSLOG_LINE_FORMATS)}, got '{line_format}'."
            )
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise SinkError("SyslogSink timeout_seconds must be a finite number > 0.")

        self.host = cleaned_host
        self.port = port
        self.protocol = protocol
        self.line_format = line_format
        self.strip_labels = strip_labels
        self.timeout_seconds = timeout_seconds
        self.sink_type = f"syslog-{protocol}"
        self.target = f"{cleaned_host}:{port}"
        self._sock: socket.socket | None = None
        self._udp_target: tuple[Any, ...] | None = None

    def _ensure_socket(self) -> socket.socket:
        if self._sock is not None:
            return self._sock
        if self.protocol == "udp":
            try:
                infos = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_DGRAM)
            except OSError as exc:
                raise SinkError(f"Failed to resolve UDP syslog sink {self.target}: {exc}") from exc
            family, socktype, proto, _, sockaddr = infos[0]
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(self.timeout_seconds)
            self._sock = sock
            self._udp_target = sockaddr
            return sock
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout_seconds)
        except OSError as exc:
            raise SinkError(f"Failed to connect TCP syslog sink {self.target}: {exc}") from exc
        self._sock = sock
        return sock

    def _format_event(self, ev: SecurityEvent) -> bytes:
        if self.line_format == "cef":
            line = to_cef_line(ev, strip_labels=self.strip_labels)
        elif self.line_format == "wazuh_raw":
            line = to_wazuh_syslog_line(ev, strip_labels=self.strip_labels)
        elif self.line_format == "nginx":
            line = to_nginx_line(ev, strip_labels=self.strip_labels)
        elif self.line_format == "firewall":
            line = to_firewall_line(ev, strip_labels=self.strip_labels)
        else:
            line = to_syslog_line(ev, strip_labels=self.strip_labels)
        if self.protocol == "udp":
            raw = line.encode("utf-8")
            if len(raw) > 64000:
                return raw[:64000].decode("utf-8", errors="ignore").encode("utf-8")
            return raw
        return (line + "\n").encode("utf-8")

    def send_batch(self, events: list[SecurityEvent]) -> tuple[int, int, list[str]]:
        if not events:
            return 0, 0, []
        total_bytes = 0
        sock = self._ensure_socket()

        if self.protocol == "udp":
            target_addr = self._udp_target or (self.host, self.port)
            for ev in events:
                payload = self._format_event(ev)
                try:
                    sent = sock.sendto(payload, target_addr)
                    total_bytes += sent
                except OSError as exc:
                    raise SinkError(f"UDP syslog send failed for {self.target}: {exc}") from exc
            return total_bytes, 0, []

        payload = b"".join(self._format_event(ev) for ev in events)
        try:
            sock.sendall(payload)
        except OSError:
            # Reconnect once on broken/reset TCP stream
            self.close()
            try:
                sock = self._ensure_socket()
                sock.sendall(payload)
            except OSError as exc:
                raise SinkError(f"TCP syslog send failed for {self.target}: {exc}") from exc
        return len(payload), 0, []

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._udp_target = None


class SplunkHECSink(TelemetrySink):
    """Splunk HTTP Event Collector (HEC) batched JSON/NDJSON sender."""

    def __init__(
        self,
        url: str,
        token: str | SecretStr,
        *,
        index: str = "main",
        sourcetype: str = "archsim:telemetry",
        source: str = "archsim",
        export_format: ExportFormat = "ocsf",
        strip_labels: bool = False,
        verify_tls: bool = True,
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        transport: httpx.BaseTransport | None = None,
        sleep_fn: Callable[[float], Any] = time.sleep,
    ) -> None:
        base_url = _validate_http_url(url)
        hec_url = _append_url_path(base_url, "/services/collector/event", only_if_root=True)
        sec_token = token if isinstance(token, SecretStr) else SecretStr(token.strip())
        if not sec_token.get_secret_value():
            raise SinkError("Splunk HEC token must not be empty.")
        cleaned_index = index.strip()
        if not cleaned_index:
            raise SinkError("Splunk HEC index must not be empty.")
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise SinkError("SplunkHECSink timeout_seconds must be a finite number > 0.")

        self.url = hec_url
        self._token = sec_token
        self._url_secrets = _extract_url_secrets(hec_url)
        self.index = cleaned_index
        self.sourcetype = sourcetype
        self.source = source
        self.export_format = export_format
        self.strip_labels = strip_labels
        self.max_retries = max(0, max_retries)
        self._sleep_fn = sleep_fn
        self.sink_type = "splunk-hec"
        self.target = _redact_url_credentials(hec_url)
        self._client = httpx.Client(
            verify=verify_tls,
            timeout=timeout_seconds,
            transport=transport,
        )

    def _encode_event(self, ev: SecurityEvent) -> Any:
        if self.export_format == "syslog":
            return to_syslog_line(ev, strip_labels=self.strip_labels)
        if self.export_format == "cef":
            return to_cef_line(ev, strip_labels=self.strip_labels)
        if self.export_format == "nginx":
            return to_nginx_line(ev, strip_labels=self.strip_labels)
        if self.export_format == "firewall":
            return to_firewall_line(ev, strip_labels=self.strip_labels)
        return event_to_record(ev, fmt=self.export_format, strip_labels=self.strip_labels)

    def send_batch(self, events: list[SecurityEvent]) -> tuple[int, int, list[str]]:
        if not events:
            return 0, 0, []
        lines: list[str] = []
        for ev in events:
            envelope = {
                "time": round(ev.timestamp.timestamp(), 3),
                "host": ev.hostname or ev.dst_component,
                "source": self.source,
                "sourcetype": self.sourcetype,
                "index": self.index,
                "event": self._encode_event(ev),
            }
            lines.append(json.dumps(envelope, ensure_ascii=False))

        secret = self._token.get_secret_value()
        all_secrets = (secret, *self._url_secrets)
        headers = {
            "Authorization": f"Splunk {secret}",
            "Content-Type": "application/json",
        }

        total_bytes = 0
        chunk: list[str] = []
        chunk_bytes = 0
        for line in lines:
            line_bytes = len(line.encode("utf-8")) + 1
            if chunk and chunk_bytes + line_bytes > _MAX_HTTP_BATCH_BYTES:
                total_bytes += self._send_encoded_chunk(chunk, headers, all_secrets)
                chunk.clear()
                chunk_bytes = 0
            chunk.append(line)
            chunk_bytes += line_bytes
        if chunk:
            total_bytes += self._send_encoded_chunk(chunk, headers, all_secrets)
        return total_bytes, 0, []

    def _send_encoded_chunk(self, chunk: list[str], headers: dict[str, str], secrets: tuple[str, ...]) -> int:
        body = ("\n".join(chunk) + "\n").encode("utf-8")
        resp = _post_with_retries(
            self._client,
            self.url,
            content=body,
            headers=headers,
            max_retries=self.max_retries,
            sleep_fn=self._sleep_fn,
            secrets=secrets,
        )
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict) and payload.get("code", 0) != 0:
            detail = _scrub_secrets(
                f"Splunk HEC error code={payload.get('code')}: {payload.get('text', '')}",
                secrets,
            )
            raise SinkError(detail)
        return len(body)

    def close(self) -> None:
        self._client.close()


class OpenSearchSink(TelemetrySink):
    """OpenSearch / Elasticsearch `_bulk` NDJSON telemetry sink."""

    def __init__(
        self,
        url: str,
        *,
        index: str = "archsim-telemetry",
        api_key: str | SecretStr | None = None,
        username: str | None = None,
        password: str | SecretStr | None = None,
        export_format: ExportFormat = "ocsf",
        strip_labels: bool = False,
        verify_tls: bool = True,
        timeout_seconds: float = 10.0,
        max_retries: int = 2,
        transport: httpx.BaseTransport | None = None,
        sleep_fn: Callable[[float], Any] = time.sleep,
    ) -> None:
        base_url = _validate_http_url(url)
        bulk_url = _append_url_path(base_url, "/_bulk", only_if_root=False)
        cleaned_index = index.strip()
        if not _OPENSEARCH_INDEX_RE.fullmatch(cleaned_index):
            raise SinkError(
                f"Invalid OpenSearch index name '{index}'. Expected lowercase alphanumeric/._- starting with [a-z0-9]."
            )
        if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
            raise SinkError("OpenSearchSink timeout_seconds must be a finite number > 0.")

        self.url = bulk_url
        self._url_secrets = _extract_url_secrets(bulk_url)
        self.index = cleaned_index
        self._api_key = (
            api_key
            if isinstance(api_key, SecretStr) or api_key is None
            else SecretStr(api_key.strip())
        )
        if self._api_key is not None and not self._api_key.get_secret_value():
            raise SinkError("OpenSearch API key must not be empty.")

        cleaned_user = username.strip() if username is not None else None
        self._password = (
            password
            if isinstance(password, SecretStr) or password is None
            else SecretStr(password)
        )
        pwd_val = self._password.get_secret_value() if self._password is not None else ""
        if (username is not None and not cleaned_user) or (password is not None and not pwd_val):
            raise SinkError("OpenSearch Basic auth requires both non-empty username and password.")
        if bool(cleaned_user) != bool(pwd_val):
            raise SinkError("OpenSearch Basic auth requires both username and password.")
        if self._api_key is not None and cleaned_user:
            raise SinkError("Specify either OpenSearch API key or Basic auth (username/password), not both.")

        self.export_format = export_format
        self.strip_labels = strip_labels
        self.max_retries = max(0, max_retries)
        self._sleep_fn = sleep_fn
        self.sink_type = "opensearch"
        self.target = _redact_url_credentials(bulk_url)

        auth = (cleaned_user, pwd_val) if cleaned_user and pwd_val else None
        self._client = httpx.Client(
            verify=verify_tls,
            timeout=timeout_seconds,
            auth=auth,
            transport=transport,
        )

    def _encode_doc(self, ev: SecurityEvent) -> dict[str, Any]:
        if self.export_format == "syslog":
            return {
                "timestamp": ev.timestamp.isoformat(),
                "log_source": ev.log_source.value,
                "message": to_syslog_line(ev, strip_labels=self.strip_labels),
            }
        if self.export_format == "cef":
            return {
                "timestamp": ev.timestamp.isoformat(),
                "log_source": ev.log_source.value,
                "message": to_cef_line(ev, strip_labels=self.strip_labels),
            }
        if self.export_format == "nginx":
            return {
                "timestamp": ev.timestamp.isoformat(),
                "log_source": ev.log_source.value,
                "message": to_nginx_line(ev, strip_labels=self.strip_labels),
            }
        if self.export_format == "firewall":
            return {
                "timestamp": ev.timestamp.isoformat(),
                "log_source": ev.log_source.value,
                "message": to_firewall_line(ev, strip_labels=self.strip_labels),
            }
        return event_to_record(ev, fmt=self.export_format, strip_labels=self.strip_labels)

    def send_batch(self, events: list[SecurityEvent]) -> tuple[int, int, list[str]]:
        if not events:
            return 0, 0, []
        pairs: list[tuple[str, str]] = []
        for ev in events:
            action_meta = {"index": {"_index": self.index, "_id": ev.event_id}}
            doc = self._encode_doc(ev)
            pairs.append((json.dumps(action_meta, ensure_ascii=False), json.dumps(doc, ensure_ascii=False)))

        headers: dict[str, str] = {"Content-Type": "application/x-ndjson"}
        secrets: list[str] = list(self._url_secrets)
        if self._api_key is not None and self._api_key.get_secret_value():
            key_val = self._api_key.get_secret_value()
            headers["Authorization"] = f"ApiKey {key_val}"
            secrets.append(key_val)
        if self._password is not None:
            secrets.append(self._password.get_secret_value())
        secret_tuple = tuple(secrets)

        total_bytes = 0
        total_failed = 0
        errors: list[str] = []
        chunk_lines: list[str] = []
        chunk_bytes = 0

        for meta_line, doc_line in pairs:
            pair_bytes = len(meta_line.encode("utf-8")) + len(doc_line.encode("utf-8")) + 2
            if chunk_lines and chunk_bytes + pair_bytes > _MAX_HTTP_BATCH_BYTES:
                c_bytes, c_failed, c_errs = self._send_bulk_chunk(chunk_lines, headers, secret_tuple)
                total_bytes += c_bytes
                total_failed += c_failed
                for e in c_errs:
                    if len(errors) < 5:
                        errors.append(e)
                chunk_lines.clear()
                chunk_bytes = 0
            chunk_lines.extend((meta_line, doc_line))
            chunk_bytes += pair_bytes

        if chunk_lines:
            c_bytes, c_failed, c_errs = self._send_bulk_chunk(chunk_lines, headers, secret_tuple)
            total_bytes += c_bytes
            total_failed += c_failed
            for e in c_errs:
                if len(errors) < 5:
                    errors.append(e)

        return total_bytes, total_failed, errors

    def _send_bulk_chunk(
        self,
        chunk_lines: list[str],
        headers: dict[str, str],
        secrets: tuple[str, ...],
    ) -> tuple[int, int, list[str]]:
        body = ("\n".join(chunk_lines) + "\n").encode("utf-8")
        resp = _post_with_retries(
            self._client,
            self.url,
            content=body,
            headers=headers,
            max_retries=self.max_retries,
            sleep_fn=self._sleep_fn,
            secrets=secrets,
        )
        failed = 0
        errors: list[str] = []
        try:
            payload = resp.json()
            if isinstance(payload, dict) and payload.get("errors"):
                for item in payload.get("items", []):
                    if not isinstance(item, dict):
                        continue
                    for op_res in item.values():
                        if isinstance(op_res, dict) and op_res.get("error"):
                            failed += 1
                            if len(errors) < 5:
                                errors.append(_scrub_secrets(str(op_res["error"])[:180], secrets))
        except ValueError:
            pass
        return len(body), failed, errors

    def close(self) -> None:
        self._client.close()


def replay_events(
    events: Iterable[SecurityEvent],
    sink: TelemetrySink,
    *,
    speed: float = 1.0,
    batch_size: int = 100,
    max_sleep_seconds: float = 5.0,
    sleep_fn: Callable[[float], Any] = time.sleep,
) -> SinkDeliveryReport:
    """Replay or burst-ship streaming events into a SIEM sink in bounded O(batch_size) memory."""
    if not math.isfinite(speed) or speed < 0:
        raise ValueError("speed must be a finite number >= 0 (0 for burst, >0 for timed replay).")
    if batch_size < 1:
        raise ValueError("batch_size must be >= 1.")
    if not math.isfinite(max_sleep_seconds) or max_sleep_seconds < 0:
        raise ValueError("max_sleep_seconds must be a finite number >= 0.")

    t0 = time.monotonic()
    events_sent = 0
    batches_sent = 0
    failed_events = 0
    bytes_sent = 0
    errors: list[str] = []
    batch: list[SecurityEvent] = []
    last_ts: datetime | None = None

    def _flush() -> None:
        nonlocal events_sent, batches_sent, failed_events, bytes_sent
        if not batch:
            return
        b_bytes, b_failed, b_errors = sink.send_batch(batch)
        bytes_sent += b_bytes
        failed_events += b_failed
        events_sent += max(0, len(batch) - b_failed)
        batches_sent += 1
        for err in b_errors:
            if len(errors) < 20:
                errors.append(err)
        batch.clear()

    try:
        for ev in events:
            if speed > 0 and last_ts is not None and ev.timestamp > last_ts:
                _flush()
                delta_sec = max(0.0, (ev.timestamp - last_ts).total_seconds())
                sleep_sec = min(max_sleep_seconds, delta_sec / speed)
                if sleep_sec > 0:
                    sleep_fn(sleep_sec)
            if last_ts is None or ev.timestamp > last_ts:
                last_ts = ev.timestamp
            batch.append(ev)
            if len(batch) >= batch_size:
                _flush()
        _flush()
    finally:
        close_events = getattr(events, "close", None)
        if callable(close_events):
            close_events()
        sink.close()

    elapsed = round(time.monotonic() - t0, 4)
    return SinkDeliveryReport(
        sink_type=sink.sink_type,
        target=sink.target,
        events_sent=events_sent,
        batches_sent=batches_sent,
        failed_events=failed_events,
        bytes_sent=bytes_sent,
        elapsed_seconds=elapsed,
        errors=errors,
    )
