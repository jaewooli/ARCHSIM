"""Native Wazuh 4.x Virtual Agent protocol & fleet sink (1515/tcp authd + 1514/tcp|udp remoted).

Allows ArchSim virtual hosts to enroll as real Active Agents inside Wazuh Manager's
``Endpoints`` tab, maintain OS-authentic keep-alives, and deliver AES-256-CBC encrypted
telemetry directly into ``ossec-analysisd`` with zero agent containers or VMs.

Wire protocol verified against ``wazuh/wazuh v4.9.2``:
- ``src/os_auth/auth.c`` (``w_auth_parse_data``)
- ``src/os_crypto/shared/keys.c`` (``OS_AddKey``)
- ``src/os_crypto/aes/aes_op.c`` (``OS_AES_Str`` / ``EVP_aes_256_cbc``)
- ``src/os_crypto/shared/msgs.c`` (``CreateSecMSG`` / ``ReadSecMSG``)
- ``src/os_net/os_net.c`` (``OS_SendSecureTCP`` / ``wnet_order``)
- ``src/headers/rc.h`` & ``src/client-agent/notify.c``
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
import select
import socket
import ssl
import struct
import threading
import time
import zlib
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import timezone
from pathlib import Path
from typing import Any, Literal

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from archsim.exporters.siem_native import (
    to_firewall_line,
    to_nginx_line,
    to_windows_event_record,
)
from archsim.guardrails import (
    sanitize_actor_category,
    sanitize_actor_identity,
    sanitize_correlation_id,
    sanitize_event_details,
)
from archsim.models import LogSourceType, SecurityEvent
from archsim.sinks import SinkError, TelemetrySink

WAZUH_AES_IV = b"FEDCBA0987654321"
_CONTROL_HEADER = b"#!-"
_MONTH_ABBR = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_VALID_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ENROLL_RESP_RE = re.compile(r"OSSEC K:'([^']+)'")


def derive_wazuh_aes_key(raw_key: str) -> bytes:
    """Derive the 32-byte AES-256-CBC key used by Wazuh ``OS_AddKey`` / ``EVP_aes_256_cbc``.

    ``OS_AddKey`` builds ``filesum2(md5(raw_key), 32 ASCII hex bytes) + filesum1[:15]``,
    and ``EVP_aes_256_cbc`` consumes the first 32 bytes directly.
    """
    return hashlib.md5(raw_key.encode("utf-8")).hexdigest().encode("ascii")


def sanitize_wazuh_agent_name(raw: str) -> str:
    """Normalize an arbitrary hostname/instance ID into a valid Wazuh agent name (2..128 chars)."""
    cleaned = _VALID_NAME_RE.sub("-", raw.strip()).strip("._-")
    if len(cleaned) < 2:
        cleaned = f"archsim-{cleaned or 'host'}"
    return cleaned[:128]


@dataclass
class WazuhAgentCredentials:
    """Enrolled Wazuh agent identity, symmetric key, and monotonic RIDS counters."""

    agent_id: str
    name: str
    ip: str
    raw_key: str
    os_profile: str = "linux"
    virtual_ip: str = "10.30.0.10"
    global_count: int = 0
    local_count: int = 0


def _is_dynamic_agent_ip(ip: str) -> bool:
    norm = ip.strip().lower()
    return norm in ("any", "0.0.0.0/0", "::/0") or "/" in norm


def create_sec_msg(
    creds: WazuhAgentCredentials,
    msg: bytes | str,
    global_count: int,
    local_count: int,
    *,
    rand1: int | None = None,
    is_dynamic_ip: bool | None = None,
) -> bytes:
    """Build a Wazuh 4.x ``CreateSecMSG`` AES-256-CBC packet ready for UDP or framed TCP."""
    msg_bytes = msg.encode() if isinstance(msg, str) else msg
    if not msg_bytes:
        raise ValueError("Wazuh secure message payload must not be empty.")
    if len(msg_bytes) > 60_000:
        msg_bytes = msg_bytes[:60_000].decode("utf-8", errors="ignore").encode()

    r_val = random.randint(0, 65535) if rand1 is None else (rand1 & 0xFFFF)
    inner = f"{r_val:05d}{global_count:010d}:{local_count:04d}:".encode("ascii") + msg_bytes
    md5_hex = hashlib.md5(inner).hexdigest().encode("ascii")
    comp = zlib.compress(md5_hex + inner, level=9)

    cmp_size = len(comp) + 1
    bfsize = (8 - (cmp_size % 8)) % 8
    plain = (b"!" * (bfsize + 1)) + comp

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plain) + padder.finalize()
    cipher = Cipher(algorithms.AES(derive_wazuh_aes_key(creds.raw_key)), modes.CBC(WAZUH_AES_IV))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    use_dynamic = _is_dynamic_agent_ip(creds.ip) if is_dynamic_ip is None else is_dynamic_ip
    prefix = f"!{creds.agent_id}!#AES:".encode("ascii") if use_dynamic else b"#AES:"
    return prefix + ciphertext


def read_sec_msg(creds: WazuhAgentCredentials, packet: bytes) -> tuple[int, int, bytes]:
    """Inverse of ``create_sec_msg`` for protocol verification and mock ``remoted`` testing."""
    data = packet
    if data.startswith(b"!"):
        end_idx = data.find(b"!", 1)
        if end_idx == -1:
            raise ValueError("Malformed dynamic agent ID header.")
        data = data[end_idx + 1 :]
    if not data.startswith(b"#AES:"):
        raise ValueError("Unsupported cipher header (expected '#AES:').")
    ciphertext = data[5:]

    cipher = Cipher(algorithms.AES(derive_wazuh_aes_key(creds.raw_key)), modes.CBC(WAZUH_AES_IV))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    plain = unpadder.update(padded) + unpadder.finalize()

    if not plain.startswith(b"!"):
        raise ValueError("Missing leading '!' compression marker.")
    stripped = plain.lstrip(b"!")
    decompressed = zlib.decompress(stripped)
    if len(decompressed) < 32 + 21:
        raise ValueError("Decompressed Wazuh payload too short.")

    recvd_md5 = decompressed[:32].decode("ascii")
    inner = decompressed[32:]
    calc_md5 = hashlib.md5(inner).hexdigest()
    if calc_md5 != recvd_md5:
        raise ValueError("Wazuh message MD5 checksum mismatch.")

    # Header: <rand5><global10>:<local4>:
    global_count = int(inner[5:15].decode("ascii"))
    if inner[15:16] != b":":
        raise ValueError("Missing ':' separator after global counter.")
    local_count = int(inner[16:20].decode("ascii"))
    if inner[20:21] != b":":
        raise ValueError("Missing ':' separator after local counter.")
    return global_count, local_count, inner[21:]


def frame_secure_tcp(payload: bytes) -> bytes:
    """Prefix a Wazuh secure packet with its 4-byte little-endian length header (``wnet_order``)."""
    return struct.pack("<I", len(payload)) + payload


def parse_client_keys_text(text: str) -> list[WazuhAgentCredentials]:
    """Parse Wazuh ``client.keys`` lines into ``WazuhAgentCredentials`` entries."""
    out: list[WazuhAgentCredentials] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        out.append(
            WazuhAgentCredentials(
                agent_id=parts[0],
                name=parts[1],
                ip=parts[2],
                raw_key=parts[3],
            )
        )
    return out


def enroll_wazuh_agent(
    host: str,
    auth_port: int = 1515,
    *,
    agent_name: str,
    password: str | None = None,
    groups: str | None = None,
    agent_version: str = "v4.7.0",
    verify_tls: bool = False,
    timeout: float = 10.0,
) -> WazuhAgentCredentials:
    """Enroll a virtual agent against ``wazuh-authd`` (1515/tcp TLS) and return its key."""
    clean_name = sanitize_wazuh_agent_name(agent_name)
    parts: list[str] = []
    if password:
        parts.append(f"OSSEC PASS: {password} ")
    parts.append(f"OSSEC A:'{clean_name}'")
    if agent_version:
        parts.append(f" V:'{agent_version}'")
    if groups and groups.strip():
        parts.append(f" G:'{groups.strip()}'")
    request_line = ("".join(parts) + "\n").encode("utf-8")

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((host, auth_port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                tls_sock.settimeout(timeout)
                tls_sock.sendall(request_line)
                chunks: list[bytes] = []
                while True:
                    chunk = tls_sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    acc_text = b"".join(chunks).decode("utf-8", errors="replace")
                    if _ENROLL_RESP_RE.search(acc_text):
                        break
                    if acc_text.startswith("ERROR:") and "\n" in acc_text:
                        break
                response = b"".join(chunks).decode("utf-8", errors="replace").strip()
    except (OSError, ssl.SSLError) as exc:
        raise SinkError(f"Wazuh authd enrollment failed ({host}:{auth_port}): {exc}") from exc

    if response.startswith("ERROR:") or not response:
        raise SinkError(f"Wazuh authd rejected agent '{clean_name}': {response or 'empty response'}")

    match = _ENROLL_RESP_RE.search(response)
    if not match:
        raise SinkError(f"Unexpected Wazuh authd response for '{clean_name}': {response[:200]}")
    fields = match.group(1).split()
    if len(fields) < 4:
        raise SinkError(f"Incomplete Wazuh authd key payload for '{clean_name}': {match.group(1)[:120]}")

    return WazuhAgentCredentials(
        agent_id=fields[0],
        name=fields[1],
        ip=fields[2],
        raw_key=fields[3],
        global_count=int(time.time()),
        local_count=0,
    )


class WazuhKeyStore:
    """Disk-backed per-manager virtual agent keystore (0600 permissions)."""

    def __init__(self, manager_host: str, auth_port: int = 1515, base_dir: Path | None = None) -> None:
        if base_dir is None:
            env_dir = os.environ.get("ARCHSIM_WAZUH_KEYSTORE_DIR", "").strip()
            base_dir = Path(env_dir) if env_dir else (Path.home() / ".archsim" / "wazuh_agents")
        self.base_dir = base_dir
        safe_host = re.sub(r"[^A-Za-z0-9._-]+", "_", manager_host.strip()) or "manager"
        self.path = self.base_dir / f"{safe_host}_{auth_port}.json"
        self._lock = threading.RLock()
        self._entries: dict[str, WazuhAgentCredentials] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            if not self.path.is_file():
                self._entries = {}
                return
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                self._entries = {}
                return
            loaded: dict[str, WazuhAgentCredentials] = {}
            now_epoch = int(time.time())
            if isinstance(raw, dict):
                for name, data in raw.items():
                    if not isinstance(data, dict) or not {"agent_id", "name", "ip", "raw_key"} <= set(data):
                        continue
                    prev_g = int(data.get("global_count") or 0)
                    loaded[name] = WazuhAgentCredentials(
                        agent_id=str(data["agent_id"]),
                        name=str(data["name"]),
                        ip=str(data["ip"]),
                        raw_key=str(data["raw_key"]),
                        os_profile=str(data.get("os_profile") or "linux"),
                        virtual_ip=str(data.get("virtual_ip") or "10.30.0.10"),
                        global_count=max(prev_g + 1, now_epoch),
                        local_count=0,
                    )
            self._entries = loaded

    def get(self, name: str) -> WazuhAgentCredentials | None:
        with self._lock:
            return self._entries.get(name)

    def put(self, creds: WazuhAgentCredentials) -> None:
        with self._lock:
            self._entries[creds.name] = creds

    def save(self) -> None:
        with self._lock:
            try:
                self.base_dir.mkdir(parents=True, exist_ok=True)
                payload = {name: asdict(creds) for name, creds in self._entries.items()}
                tmp_path = self.path.with_suffix(".tmp")
                tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
                os.chmod(tmp_path, 0o600)
                tmp_path.replace(self.path)
            except OSError:
                pass


def build_agent_startup_msg(agent_version: str = "v4.7.0") -> bytes:
    """Build Wazuh ``#!-agent startup`` control message."""
    return f'#!-agent startup {{"version":"{agent_version}"}}'.encode()


def build_agent_shutdown_msg() -> bytes:
    """Build Wazuh ``#!-agent shutdown`` control message."""
    return b"#!-agent shutdown "


def build_agent_keepalive_msg(creds: WazuhAgentCredentials, agent_version: str = "v4.7.0") -> bytes:
    """Build an OS-authentic Wazuh keep-alive message matching ``parse_uname_string`` and ``_agent_ip``."""
    os_low = creds.os_profile.lower()
    if "win" in os_low:
        uname = f"Microsoft Windows 11 Pro [Ver: 10.0.22631] - Wazuh {agent_version}"
    elif "mac" in os_low or "darwin" in os_low:
        uname = (
            f"Darwin |{creds.name} |23.5.0 |Darwin Kernel Version 23.5.0 |arm64 "
            f"[macOS|darwin: 14.5 (Sonoma)] - Wazuh {agent_version}"
        )
    else:
        uname = (
            f"Linux |{creds.name} |5.15.0-112-generic |#122-Ubuntu SMP |x86_64 "
            f"[Ubuntu|ubuntu: 22.04.4 LTS (Jammy Jellyfish)] - Wazuh {agent_version}"
        )
    body = f"{uname}\nx merged.mg\n#\"_agent_ip\":{creds.virtual_ip}\n".encode()
    return _CONTROL_HEADER + body


def probe_wazuh_connection(
    host: str,
    port: int = 1514,
    auth_port: int = 1515,
    *,
    verify_tls: bool = False,
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Probe reachability of Wazuh ``authd`` (1515/tcp TLS) and ``remoted`` (1514/tcp)."""
    cleaned = host.strip()
    if not cleaned:
        return {
            "ok": False,
            "host": "",
            "port": port,
            "auth_port": auth_port,
            "authd_ok": False,
            "authd_error": "Host must not be empty.",
            "remoted_ok": False,
            "remoted_error": "Host must not be empty.",
        }

    authd_ok = False
    authd_error: str | None = None
    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((cleaned, auth_port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=cleaned):
                authd_ok = True
    except (OSError, ssl.SSLError) as exc:
        authd_error = str(exc)

    remoted_ok = False
    remoted_error: str | None = None
    try:
        with socket.create_connection((cleaned, port), timeout=timeout):
            remoted_ok = True
    except OSError as exc:
        remoted_error = str(exc)

    return {
        "ok": authd_ok and remoted_ok,
        "host": cleaned,
        "port": port,
        "auth_port": auth_port,
        "authd_ok": authd_ok,
        "authd_error": authd_error,
        "remoted_ok": remoted_ok,
        "remoted_error": remoted_error,
    }


def _extract_execd_srcip(payload: str) -> str | None:
    """Extract attacker srcip from a Wazuh ``#!-execd`` active-response payload."""
    brace = payload.find("{")
    if brace != -1:
        try:
            obj = json.loads(payload[brace:])
            if isinstance(obj, dict):
                alert = obj.get("parameters", {}).get("alert", {}) if isinstance(obj.get("parameters"), dict) else {}
                data = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}
                for cand in (data.get("srcip"), data.get("src_ip"), alert.get("srcip"), obj.get("srcip")):
                    if isinstance(cand, str) and cand.strip():
                        return cand.strip()
        except json.JSONDecodeError:
            pass
    m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", payload)
    return m.group(0) if m else None


def _infer_os_profile(host_meta: dict[str, str]) -> str:
    htype = (host_meta.get("type") or "").lower()
    name = (host_meta.get("instance_id") or "").lower()
    if "windows" in htype or "win" in name or htype in ("active_directory",):
        return "windows"
    if "macos" in htype or "darwin" in htype or "mac" in name:
        return "macos"
    return "linux"


def format_event_for_wazuh_agent(event: SecurityEvent, strip_labels: bool = True) -> bytes:
    """Format a SecurityEvent into a Wazuh agent queue message (``1:<location>:<log>``)."""
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_actor_id, _ = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_cat = sanitize_actor_category(event.actor_category.value, strip_labels)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)

    if event.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        return f"1:/var/log/nginx/access.log:{to_nginx_line(event, strip_labels=strip_labels)}".encode()
    if event.log_source == LogSourceType.FIREWALL:
        return f"1:/var/log/paloalto.log:{to_firewall_line(event, strip_labels=strip_labels)}".encode()
    if event.log_source == LogSourceType.SSH_AUTH:
        dt = event.timestamp if event.timestamp.tzinfo else event.timestamp.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        bsd_ts = f"{_MONTH_ABBR[dt.month - 1]} {dt.day:2d} {dt.strftime('%H:%M:%S')}"
        host = (event.hostname or event.dst_component or "srv-01").replace(" ", "_")
        pid = 10000 + (int(hashlib.sha256(event.event_id.encode()).hexdigest()[:4], 16) % 50000)
        port = 40000 + (pid % 20000)
        method = str(safe_details.get("auth_method") or "publickey")
        verb = "Failed" if event.outcome in ("failure", "blocked") else "Accepted"
        return (
            f"1:/var/log/auth.log:{bsd_ts} {host} sshd[{pid}]: "
            f"{verb} {method} for {safe_user} from {event.src_ip} port {port} ssh2"
        ).encode()
    if str(safe_details.get("os_type") or "").lower() == "windows" or event.vendor == "microsoft_ad":
        win_json = json.dumps(to_windows_event_record(event, strip_labels=strip_labels), ensure_ascii=False)
        return f"1:/var/log/archsim-win.json:{win_json}".encode()

    payload: dict[str, Any] = {
        "srcip": event.src_ip,
        "dstip": event.dst_ip,
        "srcuser": safe_user,
        "actor_id": safe_actor_id,
        "actor_category": safe_cat,
        "dst_component": event.dst_component,
        "hostname": event.hostname or event.dst_component,
        "log_source": event.log_source.value,
        "vendor": event.vendor,
        "event_type": event.event_type,
        "action": event.action,
        "outcome": event.outcome,
        "severity": event.severity.value,
        **{k: v for k, v in safe_details.items() if v is not None},
    }
    if safe_corr:
        payload["correlation_id"] = safe_corr
    if not strip_labels and event.labels:
        payload["archsim_ground_truth"] = dict(event.labels)
    return f"1:/var/log/archsim.json:{json.dumps(payload, ensure_ascii=False)}".encode()


class VirtualWazuhAgent:
    """Single virtual Wazuh 4.x agent holding its own encrypted remoted socket and counters."""

    def __init__(
        self,
        creds: WazuhAgentCredentials,
        manager_host: str,
        port: int = 1514,
        *,
        protocol: Literal["tcp", "udp"] = "tcp",
        agent_version: str = "v4.7.0",
        timeout_seconds: float = 5.0,
        on_active_response: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self.creds = creds
        self.manager_host = manager_host
        self.port = port
        self.protocol = protocol
        self.agent_version = agent_version
        self.timeout_seconds = timeout_seconds
        self.on_active_response = on_active_response
        self._lock = threading.RLock()
        self._sock: socket.socket | None = None
        self._recv_buf = bytearray()
        self.active = False

    def _next_counters(self) -> tuple[int, int]:
        if self.creds.local_count >= 9997:
            self.creds.local_count = 0
            self.creds.global_count += 1
        self.creds.local_count += 1
        return self.creds.global_count, self.creds.local_count

    def _ensure_socket(self) -> socket.socket:
        if self._sock is not None:
            return self._sock
        if self.protocol == "udp":
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.timeout_seconds)
            self._sock = sock
            return sock
        sock = socket.create_connection((self.manager_host, self.port), timeout=self.timeout_seconds)
        sock.settimeout(self.timeout_seconds)
        self._sock = sock
        return sock

    def _send_raw(self, msg: bytes, *, is_control: bool = False) -> int:
        with self._lock:
            for attempt in range(2):
                try:
                    sock = self._ensure_socket()
                    if attempt == 1 and self.protocol == "tcp" and not is_control:
                        for ctrl_msg in (
                            build_agent_startup_msg(self.agent_version),
                            build_agent_keepalive_msg(self.creds, self.agent_version),
                        ):
                            cg, cl = self._next_counters()
                            c_wire = frame_secure_tcp(create_sec_msg(self.creds, ctrl_msg, cg, cl))
                            sock.sendall(c_wire)
                    g_cnt, l_cnt = self._next_counters()
                    enc = create_sec_msg(self.creds, msg, g_cnt, l_cnt)
                    wire = frame_secure_tcp(enc) if self.protocol == "tcp" else enc
                    if self.protocol == "udp":
                        sock.sendto(wire, (self.manager_host, self.port))
                    else:
                        sock.sendall(wire)
                    self.active = True
                    return len(wire)
                except OSError as exc:
                    self._close_socket_unlocked()
                    if attempt == 1:
                        self.active = False
                        raise SinkError(
                            f"Wazuh agent '{self.creds.name}' send failed ({self.manager_host}:{self.port}): {exc}"
                        ) from exc
            return 0

    def _drain_incoming(self, wait_seconds: float = 0.0, *, raise_on_err: bool = False) -> None:
        if self.protocol != "tcp" or self._sock is None:
            return
        sock = self._sock
        deadline = time.monotonic() + max(0.0, wait_seconds)
        while True:
            rem = max(0.0, deadline - time.monotonic())
            try:
                ready, _, _ = select.select([sock], [], [], rem)
            except (OSError, ValueError):
                return
            if not ready:
                return
            try:
                chunk = sock.recv(8192)
            except (BlockingIOError, TimeoutError):
                return
            except OSError:
                return
            if not chunk:
                return
            self._recv_buf.extend(chunk)
            while len(self._recv_buf) >= 4:
                msg_len = struct.unpack("<I", bytes(self._recv_buf[:4]))[0]
                if msg_len > 65536 or len(self._recv_buf) < 4 + msg_len:
                    if msg_len > 65536:
                        self._recv_buf.clear()
                    break
                packet = bytes(self._recv_buf[4 : 4 + msg_len])
                del self._recv_buf[: 4 + msg_len]
                try:
                    _, _, body = read_sec_msg(self.creds, packet)
                except Exception:
                    continue
                if body.startswith(b"#!-err ") and raise_on_err:
                    err_text = body[7:].decode("utf-8", errors="replace").strip()
                    raise SinkError(f"Wazuh manager rejected agent '{self.creds.name}': {err_text}")
                if body.startswith(b"#!-execd ") and self.on_active_response is not None:
                    src_ip = _extract_execd_srcip(body[9:].decode("utf-8", errors="replace"))
                    if src_ip:
                        try:
                            self.on_active_response(
                                "block_ip",
                                src_ip,
                                "Wazuh Native Active Response (#!-execd)",
                            )
                        except Exception:
                            pass
            # After processing first response burst, keep draining non-blockingly only
            deadline = time.monotonic()

    def connect_and_startup(self) -> int:
        sent = self._send_raw(build_agent_startup_msg(self.agent_version), is_control=True)
        with self._lock:
            self._drain_incoming(wait_seconds=0.15, raise_on_err=True)
        return sent

    def send_keepalive(self) -> int:
        sent = self._send_raw(build_agent_keepalive_msg(self.creds, self.agent_version), is_control=True)
        with self._lock:
            self._drain_incoming(wait_seconds=0.0, raise_on_err=False)
        return sent

    def drain_incoming(self) -> None:
        """Non-blockingly drain any inbound manager frames (e.g. ``#!-execd`` Active Response)."""
        with self._lock:
            self._drain_incoming(wait_seconds=0.0, raise_on_err=False)

    def send_log_message(self, msg_bytes: bytes) -> int:
        sent = self._send_raw(msg_bytes)
        with self._lock:
            self._drain_incoming(wait_seconds=0.0, raise_on_err=False)
        return sent

    def shutdown(self) -> None:
        with self._lock:
            if self._sock is not None:
                try:
                    g_cnt, l_cnt = self._next_counters()
                    enc = create_sec_msg(self.creds, build_agent_shutdown_msg(), g_cnt, l_cnt)
                    wire = frame_secure_tcp(enc) if self.protocol == "tcp" else enc
                    if self.protocol == "udp":
                        self._sock.sendto(wire, (self.manager_host, self.port))
                    else:
                        self._sock.sendall(wire)
                except OSError:
                    pass
            self._close_socket_unlocked()
            self.active = False

    def _close_socket_unlocked(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        self._recv_buf.clear()


class WazuhAgentFleetSink(TelemetrySink):
    """TelemetrySink emulating a fleet of enrolled Active Wazuh 4.x Agents."""

    def __init__(
        self,
        manager_host: str,
        port: int = 1514,
        *,
        auth_port: int = 1515,
        protocol: Literal["tcp", "udp"] = "tcp",
        enrollment_password: str | None = None,
        agent_groups: str | None = "archsim",
        agent_version: str = "v4.7.0",
        max_agents: int = 30,
        keepalive_interval: float = 20.0,
        strip_labels: bool = True,
        verify_tls: bool = False,
        timeout_seconds: float = 5.0,
        enrollment_sync_delay: float = 3.5,
        keystore_dir: Path | None = None,
        on_active_response: Callable[[str, str, str], None] | None = None,
    ) -> None:
        if not manager_host or not manager_host.strip():
            raise ValueError("Wazuh manager host must not be empty.")
        self.sink_type = "wazuh-agent"
        self.manager_host = manager_host.strip()
        self.port = port
        self.auth_port = auth_port
        self.protocol: Literal["tcp", "udp"] = protocol
        self.target = f"{self.manager_host}:{self.port}"
        self.enrollment_password = enrollment_password
        self.agent_groups = agent_groups
        self.agent_version = agent_version
        self.max_agents = max(1, min(200, max_agents))
        self.keepalive_interval = max(1.0, keepalive_interval)
        self.strip_labels = strip_labels
        self.verify_tls = verify_tls
        self.timeout_seconds = timeout_seconds
        self.enrollment_sync_delay = max(0.0, enrollment_sync_delay)
        self._on_active_response = on_active_response

        self._keystore = WazuhKeyStore(self.manager_host, self.auth_port, base_dir=keystore_dir)
        self._lock = threading.RLock()
        self._agents: list[VirtualWazuhAgent] = []
        self._by_key: dict[str, VirtualWazuhAgent] = {}
        self._stop_event = threading.Event()
        self._ka_thread: threading.Thread | None = None

    def set_active_response_callback(self, callback: Callable[[str, str, str], None] | None) -> None:
        """Attach a callback invoked when Wazuh Manager sends native ``#!-execd`` commands."""
        with self._lock:
            self._on_active_response = callback
            for agent in self._agents:
                agent.on_active_response = callback

    def provision_hosts(self, virtual_hosts: list[dict[str, str]]) -> int:
        """Enroll (or reload from keystore) virtual hosts, send startup/keepalive, and start keepalive thread."""
        selected = virtual_hosts[: self.max_agents]
        if not selected:
            selected = [{"component_id": "archsim-host", "instance_id": "archsim-host-01", "ip": "10.30.0.10", "fqdn": "archsim-host-01", "type": "vm_server"}]

        provisioned: list[VirtualWazuhAgent] = []
        by_key: dict[str, VirtualWazuhAgent] = {}
        prepared: list[tuple[dict[str, str], str, str, WazuhAgentCredentials]] = []
        enrolled_new = False

        try:
            # Phase 1: enroll any uncached hosts via authd (1515/tcp TLS)
            for host_meta in selected:
                raw_name = host_meta.get("instance_id") or host_meta.get("fqdn") or host_meta.get("component_id") or "archsim-host"
                clean_name = sanitize_wazuh_agent_name(raw_name)
                os_prof = _infer_os_profile(host_meta)
                vip = host_meta.get("ip") or "10.30.0.10"

                creds = self._keystore.get(clean_name)
                if creds is None:
                    creds = enroll_wazuh_agent(
                        self.manager_host,
                        self.auth_port,
                        agent_name=clean_name,
                        password=self.enrollment_password,
                        groups=self.agent_groups,
                        agent_version=self.agent_version,
                        verify_tls=self.verify_tls,
                        timeout=self.timeout_seconds,
                    )
                    enrolled_new = True
                creds.os_profile = os_prof
                creds.virtual_ip = vip
                self._keystore.put(creds)
                prepared.append((host_meta, raw_name, clean_name, creds))

            # Give real wazuh-remoted time to reload client.keys once after enrolling new agents
            if enrolled_new and self.enrollment_sync_delay > 0.0:
                self._keystore.save()
                time.sleep(self.enrollment_sync_delay)

            # Phase 2: connect all agents to remoted (1514) and send startup + keepalive
            for host_meta, raw_name, clean_name, creds in prepared:
                agent = VirtualWazuhAgent(
                    creds,
                    self.manager_host,
                    self.port,
                    protocol=self.protocol,
                    agent_version=self.agent_version,
                    timeout_seconds=self.timeout_seconds,
                    on_active_response=self._on_active_response,
                )
                agent.connect_and_startup()
                agent.send_keepalive()
                provisioned.append(agent)

                for alias in (
                    raw_name,
                    clean_name,
                    host_meta.get("instance_id") or "",
                    host_meta.get("fqdn") or "",
                    host_meta.get("component_id") or "",
                ):
                    if alias and alias not in by_key:
                        by_key[alias] = agent
        except Exception:
            for ag in provisioned:
                try:
                    ag.shutdown()
                except Exception:
                    pass
            self._keystore.save()
            raise

        self._keystore.save()
        with self._lock:
            self._agents = provisioned
            self._by_key = by_key
            self._stop_event = threading.Event()
            if self._ka_thread is None or not self._ka_thread.is_alive():
                self._ka_thread = threading.Thread(
                    target=self._keepalive_loop,
                    args=(self._stop_event,),
                    name="archsim-wazuh-keepalive",
                    daemon=True,
                )
                self._ka_thread.start()
        return len(provisioned)

    def _keepalive_loop(self, stop_ev: threading.Event) -> None:
        while not stop_ev.wait(timeout=self.keepalive_interval):
            with self._lock:
                agents = list(self._agents)
            for agent in agents:
                if stop_ev.is_set():
                    return
                try:
                    agent.send_keepalive()
                except SinkError:
                    pass
            self._keystore.save()

    def _route_event(self, ev: SecurityEvent) -> VirtualWazuhAgent | None:
        with self._lock:
            if not self._agents:
                return None
            for cand in (
                ev.hostname or "",
                str(ev.details.get("dst_instance") or ""),
                ev.dst_component,
            ):
                if cand and cand in self._by_key:
                    return self._by_key[cand]
            idx = int(hashlib.sha256((ev.hostname or ev.dst_component or ev.event_id).encode("utf-8")).hexdigest()[:6], 16) % len(self._agents)
            return self._agents[idx]

    def send_batch(self, events: list[SecurityEvent]) -> tuple[int, int, list[str]]:
        if not events:
            return 0, 0, []
        total_bytes = 0
        failed = 0
        errors: list[str] = []
        for ev in events:
            agent = self._route_event(ev)
            if agent is None:
                failed += 1
                if len(errors) < 5:
                    errors.append("No Wazuh virtual agents provisioned.")
                continue
            try:
                msg = format_event_for_wazuh_agent(ev, strip_labels=self.strip_labels)
                total_bytes += agent.send_log_message(msg)
            except SinkError as exc:
                failed += 1
                if len(errors) < 5:
                    errors.append(str(exc))
        with self._lock:
            active_agents = list(self._agents)
        for ag in active_agents:
            ag.drain_incoming()
        return total_bytes, failed, errors

    def agent_summary(self) -> dict[str, Any]:
        with self._lock:
            agents = list(self._agents)
        return {
            "enrolled_count": len(agents),
            "active_count": sum(1 for a in agents if a.active),
            "max_agents": self.max_agents,
            "manager_host": self.manager_host,
            "port": self.port,
            "auth_port": self.auth_port,
            "agents": [
                {
                    "id": a.creds.agent_id,
                    "name": a.creds.name,
                    "ip": a.creds.virtual_ip,
                    "os": a.creds.os_profile,
                    "active": a.active,
                }
                for a in agents[:60]
            ],
        }

    def close(self) -> None:
        with self._lock:
            stop_ev = self._stop_event
            ka_thread = self._ka_thread
            agents = list(self._agents)
            self._ka_thread = None
            stop_ev.set()
        if ka_thread is not None and ka_thread.is_alive() and ka_thread is not threading.current_thread():
            ka_thread.join(timeout=2.0)
        for agent in agents:
            agent.shutdown()
        self._keystore.save()
