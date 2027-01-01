from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import random
import re
import select
import selectors
import socket
import ssl
import struct
import threading
import time
import zlib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from datetime import timezone
from pathlib import Path
from typing import Any, Literal

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from archsim.exporters.ids_native import (
    to_linux_auditd_line,
    to_linux_pam_line,
    to_linux_sudo_line,
    to_suricata_eve_record,
    to_windows_eventchannel_wire,
    to_zeek_record,
)
from archsim.exporters.native import to_cloudtrail_record
from archsim.exporters.siem_native import (
    to_firewall_line,
    to_nginx_line,
    to_windows_event_record,
)
from archsim.llm.guardrails import (
    sanitize_actor_category,
    sanitize_actor_identity,
    sanitize_correlation_id,
    sanitize_event_details,
)
from archsim.models import LogSourceType, SecurityEvent, Severity
from archsim.siem.sinks import SinkError, TelemetrySink
from archsim.siem.wazuh_modules import (
    build_fim_event_from_security_event,
    build_fim_scan_messages,
    build_sca_messages,
    build_syscollector_delta_from_security_event,
    build_syscollector_messages,
    build_vulnerability_baseline_events,
)

WAZUH_AES_IV = b"FEDCBA0987654321"
_CONTROL_HEADER = b"#!-"
_MONTH_ABBR = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_VALID_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_ENROLL_RESP_RE = re.compile(r"OSSEC K:'([^']+)'")

WazuhCollectionRole = Literal["siem_manager", "wazuh_agent", "agentless_collector"]
WazuhAgentScope = Literal["os_hosts", "all_assets"]

SIEM_MANAGER_TYPES: frozenset[str] = frozenset({"siem"})
WAZUH_AGENT_OS_TYPES: frozenset[str] = frozenset(
    {
        "workstation",
        "vm_server",
        "web_app",
        "microservice",
        "kubernetes",
        "bastion",
        "active_directory",
        "database",
        "data_warehouse",
        "cache",
        "cicd",
    }
)
MANAGED_AGENTLESS_VENDORS: frozenset[str] = frozenset(
    {
        "aws_rds",
        "rds",
        "gcp_cloudsql",
        "azure_sql",
        "aws_dynamodb",
        "dynamodb",
        "snowflake",
        "gcp_bigquery",
        "bigquery",
        "aws_redshift",
        "redshift",
        "aws_elasticache",
        "github_actions",
        "circleci",
        "aws_lambda",
        "gcp_cloud_functions",
        "azure_functions",
        "aws_fargate",
    }
)
COLLECTOR_AGENT_NAME = "archsim-log-collector"
MAX_WAZUH_VIRTUAL_AGENTS = 500


def classify_wazuh_collection_role(asset_type: str, vendor: str | None = None) -> WazuhCollectionRole:
    """Classify how a real-world Wazuh deployment collects telemetry from an asset type/vendor."""
    low = (asset_type or "").strip().lower()
    if low.startswith("endpoint:"):
        return "wazuh_agent"
    if low in SIEM_MANAGER_TYPES:
        return "siem_manager"
    v_low = (vendor or "").strip().lower()
    if v_low and v_low in MANAGED_AGENTLESS_VENDORS:
        return "agentless_collector"
    if low in WAZUH_AGENT_OS_TYPES:
        return "wazuh_agent"
    return "agentless_collector"


def derive_wazuh_aes_key(raw_key: str) -> bytes:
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
    comp = zlib.compress(md5_hex + inner, level=1)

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


_METADATA_HOSTS = frozenset({"169.254.169.254", "169.254.170.2", "fd00:ec2::254", "metadata.google.internal"})


def _validate_manager_host(host: str) -> str:
    cleaned = (host or "").strip()
    if not cleaned:
        raise SinkError("Wazuh manager host must not be empty.")
    if any(ch.isspace() or ch in "/?#@\\'" for ch in cleaned) or "://" in cleaned:
        raise SinkError(f"Invalid Wazuh manager host '{cleaned}'. Expected a bare hostname or IP address.")
    bare = cleaned.strip("[]").lower().rstrip(".")
    if bare in _METADATA_HOSTS:
        raise SinkError(f"Disallowed Wazuh manager host '{cleaned}' (cloud metadata endpoint).")
    try:
        ip = ipaddress.ip_address(bare)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if str(ip) in _METADATA_HOSTS:
            raise SinkError(f"Disallowed Wazuh manager host '{cleaned}' (cloud metadata endpoint).")
    except ValueError:
        pass
    return cleaned


def _clean_authd_token(value: str) -> str:
    return re.sub(r"[\r\n'\x00-\x1f\x7f]+", "", value).strip()


def enroll_wazuh_agent(
    host: str,
    auth_port: int = 1515,
    *,
    agent_name: str,
    password: str | None = None,
    groups: str | None = None,
    agent_version: str = "v4.9.2",
    verify_tls: bool = False,
    timeout: float = 10.0,
) -> WazuhAgentCredentials:
    """Enroll a virtual agent against ``wazuh-authd`` (1515/tcp TLS) and return its key."""
    cleaned_host = _validate_manager_host(host)
    clean_name = sanitize_wazuh_agent_name(agent_name)
    parts: list[str] = []
    if password:
        clean_pw = _clean_authd_token(password)
        if clean_pw:
            parts.append(f"OSSEC PASS: {clean_pw} ")
    parts.append(f"OSSEC A:'{clean_name}'")
    if agent_version:
        clean_ver = _clean_authd_token(agent_version)
        if clean_ver:
            parts.append(f" V:'{clean_ver}'")
    if groups and groups.strip():
        clean_grp = _clean_authd_token(groups)
        if clean_grp:
            parts.append(f" G:'{clean_grp}'")
    request_line = ("".join(parts) + "\n").encode("utf-8")

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((cleaned_host, auth_port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=cleaned_host) as tls_sock:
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
        cleaned_err = " / ".join(line.strip() for line in response.splitlines() if line.strip())
        if not cleaned_err:
            cleaned_err = "empty response"
        elif "Duplicate agent name" in cleaned_err:
            cleaned_err += " (enable reset_before_start or clear duplicate agents in Wazuh Manager)"
        raise SinkError(f"Wazuh authd rejected agent '{clean_name}': {cleaned_err}")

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

    def clear(self) -> bool:
        """Clear cached agent keys in memory and delete the disk keystore file."""
        with self._lock:
            self._entries.clear()
            existed = self.path.is_file()
            try:
                if existed:
                    self.path.unlink()
            except OSError:
                return False
            return existed


def build_agent_startup_msg(agent_version: str = "v4.9.2") -> bytes:
    """Build Wazuh ``#!-agent startup`` control message."""
    return f'#!-agent startup {{"version":"{agent_version}"}}'.encode()


def build_agent_shutdown_msg() -> bytes:
    """Build Wazuh ``#!-agent shutdown`` control message."""
    return b"#!-agent shutdown "


def build_agent_keepalive_msg(creds: WazuhAgentCredentials, agent_version: str = "v4.9.2") -> bytes:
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


from archsim.siem.wazuh_admin import (  # noqa: E402
    _default_keystore_dir as _default_keystore_dir,
)
from archsim.siem.wazuh_admin import (  # noqa: E402
    _local_keystore_usage as _local_keystore_usage,
)
from archsim.siem.wazuh_admin import (  # noqa: E402
    get_wazuh_storage_stats as get_wazuh_storage_stats,
)
from archsim.siem.wazuh_admin import (  # noqa: E402
    probe_wazuh_connection as probe_wazuh_connection,
)
from archsim.siem.wazuh_admin import (  # noqa: E402
    purge_wazuh_logs as purge_wazuh_logs,
)
from archsim.siem.wazuh_admin import (  # noqa: E402
    reset_wazuh_manager_agents as reset_wazuh_manager_agents,
)


def _extract_execd_command_and_ip(payload: str) -> tuple[str, str | None]:
    brace = payload.find("{")
    if brace != -1:
        try:
            obj = json.loads(payload[brace:])
            if isinstance(obj, dict):
                cmd = str(obj.get("command") or "add").strip().lower()
                alert = obj.get("parameters", {}).get("alert", {}) if isinstance(obj.get("parameters"), dict) else {}
                data = alert.get("data", {}) if isinstance(alert.get("data"), dict) else {}
                for cand in (data.get("srcip"), data.get("src_ip"), alert.get("srcip"), obj.get("srcip")):
                    if isinstance(cand, str) and cand.strip():
                        try:
                            ip_str = str(ipaddress.ip_address(cand.strip()))
                            return cmd, ip_str
                        except ValueError:
                            continue
                return cmd, None
        except json.JSONDecodeError:
            pass
    m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", payload)
    if m:
        try:
            return "add", str(ipaddress.ip_address(m.group(0)))
        except ValueError:
            return "add", None
    return "add", None


def _infer_os_profile(host_meta: dict[str, str]) -> str:
    htype = (host_meta.get("type") or "").lower()
    name = (host_meta.get("instance_id") or "").lower()
    if "windows" in htype or "win" in name or htype in ("active_directory",):
        return "windows"
    if "macos" in htype or "darwin" in htype or "mac" in name:
        return "macos"
    return "linux"


def _sanitize_collector_device(raw: str) -> str:
    cleaned = _VALID_NAME_RE.sub("-", (raw or "device").strip()).strip("._-")
    return (cleaned or "device")[:48]


_IDS_LOG_SOURCES = frozenset(
    {
        LogSourceType.WAF,
        LogSourceType.HTTP_ACCESS,
        LogSourceType.FIREWALL,
        LogSourceType.DNS_QUERY,
        LogSourceType.EDR_DNS,
        LogSourceType.EDR_NETWORK,
        LogSourceType.SSH_AUTH,
    }
)
_ZEEK_LOG_SOURCES = frozenset(
    {
        LogSourceType.DNS_QUERY,
        LogSourceType.EDR_DNS,
        LogSourceType.EDR_NETWORK,
        LogSourceType.SSH_AUTH,
    }
)


def format_ids_messages_for_event(event: SecurityEvent, strip_labels: bool = True) -> list[bytes]:
    if event.log_source not in _IDS_LOG_SOURCES:
        return []
    msgs: list[bytes] = []
    eve_json = json.dumps(to_suricata_eve_record(event, strip_labels=strip_labels), ensure_ascii=False)
    msgs.append(f"1:/var/log/suricata/eve.json:{eve_json}".encode())
    is_notable = (
        event.severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL)
        or event.outcome in ("blocked", "failure", "alert")
        or bool(event.labels.get("is_malicious"))
    )
    emit_zeek = is_notable or (
        event.log_source in _ZEEK_LOG_SOURCES
        and int(hashlib.sha256(event.event_id.encode("utf-8")).hexdigest()[:2], 16) < 26
    )
    if emit_zeek:
        zeek_json = json.dumps(to_zeek_record(event, strip_labels=strip_labels), ensure_ascii=False)
        msgs.append(f"1:/var/log/zeek/current.json:{zeek_json}".encode())
    return msgs


def format_event_for_wazuh_agent(
    event: SecurityEvent,
    strip_labels: bool = True,
    *,
    collector_device: str | None = None,
    agent_os_profile: str | None = None,
    native_eventchannel: bool = False,
    native_linux_audit: bool = False,
) -> bytes:
    """Format a SecurityEvent into a Wazuh agent queue message (``1:<location>:<log>``)."""
    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_actor_id, _ = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_cat = sanitize_actor_category(event.actor_category.value, strip_labels)
    safe_corr = sanitize_correlation_id(event.correlation_id, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)

    if collector_device:
        dev = _sanitize_collector_device(collector_device)
        loc_prefix = f"/var/log/collector/{dev}"
        nginx_loc = f"{loc_prefix}/nginx-access.log"
        fw_loc = f"{loc_prefix}/paloalto.log"
        auth_loc = f"{loc_prefix}/auth.log"
        win_loc = f"{loc_prefix}/archsim-win.json"
        json_loc = f"{loc_prefix}/archsim.json"
    else:
        nginx_loc = "/var/log/nginx/access.log"
        fw_loc = "/var/log/paloalto.log"
        auth_loc = "/var/log/auth.log"
        win_loc = "/var/log/archsim-win.json"
        json_loc = "/var/log/archsim.json"

    os_raw = str(safe_details.get("os_type") or agent_os_profile or "").strip().lower()
    is_windows = "win" in os_raw or event.vendor == "microsoft_ad"
    is_macos = ("mac" in os_raw or "darwin" in os_raw) and not is_windows

    if event.log_source in (LogSourceType.HTTP_ACCESS, LogSourceType.WAF):
        return f"1:{nginx_loc}:{to_nginx_line(event, strip_labels=strip_labels)}".encode()
    if event.log_source == LogSourceType.FIREWALL:
        return f"1:{fw_loc}:{to_firewall_line(event, strip_labels=strip_labels)}".encode()
    if event.log_source == LogSourceType.SSH_AUTH:
        if native_linux_audit and not collector_device and not is_windows and not is_macos:
            if event.outcome in ("failure", "blocked") or (
                int(hashlib.sha256(event.event_id.encode("utf-8")).hexdigest()[:2], 16) < 77
            ):
                return f"1:{auth_loc}:{to_linux_pam_line(event, strip_labels=strip_labels)}".encode()
        dt = event.timestamp if event.timestamp.tzinfo else event.timestamp.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(timezone.utc)
        bsd_ts = f"{_MONTH_ABBR[dt.month - 1]} {dt.day:2d} {dt.strftime('%H:%M:%S')}"
        host = (event.hostname or event.dst_component or "srv-01").replace(" ", "_")
        pid = 10000 + (int(hashlib.sha256(event.event_id.encode()).hexdigest()[:4], 16) % 50000)
        port = 40000 + (pid % 20000)
        method = str(safe_details.get("auth_method") or "publickey")
        verb = "Failed" if event.outcome in ("failure", "blocked") else "Accepted"
        return (
            f"1:{auth_loc}:{bsd_ts} {host} sshd[{pid}]: "
            f"{verb} {method} for {safe_user} from {event.src_ip} port {port} ssh2"
        ).encode()
    if is_windows:
        if native_eventchannel and not collector_device:
            return f"f:EventChannel:{to_windows_eventchannel_wire(event, strip_labels=strip_labels)}".encode()
        win_json = json.dumps(to_windows_event_record(event, strip_labels=strip_labels), ensure_ascii=False)
        return f"1:{win_loc}:{win_json}".encode()
    if native_linux_audit and not collector_device and not is_windows and not is_macos and event.log_source == LogSourceType.EDR_PROCESS:
        cmd_low = str(safe_details.get("command_line") or "").lower()
        act_low = event.action.lower()
        if "sudo" in cmd_low or "privesc" in act_low or "privilege" in act_low:
            return f"1:{auth_loc}:{to_linux_sudo_line(event, strip_labels=strip_labels)}".encode()
        return f"1:/var/log/audit/audit.log:{to_linux_auditd_line(event, strip_labels=strip_labels)}".encode()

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
    if event.log_source in (
        LogSourceType.CLOUD_AUDIT,
        LogSourceType.IAM_AUDIT,
        LogSourceType.STORAGE_ACCESS,
    ) and str(event.vendor or "").lower().startswith("aws"):
        payload["integration"] = "aws"
        payload["aws"] = to_cloudtrail_record(event, strip_labels=strip_labels)
    if safe_corr:
        payload["correlation_id"] = safe_corr
    if not strip_labels and event.labels:
        payload["archsim_ground_truth"] = dict(event.labels)
    return f"1:{json_loc}:{json.dumps(payload, ensure_ascii=False)}".encode()


class VirtualWazuhAgent:
    """Single virtual Wazuh 4.x agent holding its own encrypted remoted socket and counters."""

    def __init__(
        self,
        creds: WazuhAgentCredentials,
        manager_host: str,
        port: int = 1514,
        *,
        protocol: Literal["tcp", "udp"] = "tcp",
        agent_version: str = "v4.9.2",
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
        self._needs_startup: bool = True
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

    def _send_raw(self, msg: bytes, *, is_control: bool = False, is_startup: bool = False) -> int:
        with self._lock:
            for attempt in range(2):
                try:
                    sock = self._ensure_socket()
                    if self.protocol == "tcp" and not is_startup and self._needs_startup:
                        sg, sl = self._next_counters()
                        s_wire = frame_secure_tcp(
                            create_sec_msg(self.creds, build_agent_startup_msg(self.agent_version), sg, sl)
                        )
                        sock.sendall(s_wire)
                        self._needs_startup = False
                        if attempt == 1 and not is_control:
                            kg, kl = self._next_counters()
                            k_wire = frame_secure_tcp(
                                create_sec_msg(
                                    self.creds,
                                    build_agent_keepalive_msg(self.creds, self.agent_version),
                                    kg,
                                    kl,
                                )
                            )
                            sock.sendall(k_wire)
                    g_cnt, l_cnt = self._next_counters()
                    enc = create_sec_msg(self.creds, msg, g_cnt, l_cnt)
                    wire = frame_secure_tcp(enc) if self.protocol == "tcp" else enc
                    if self.protocol == "udp":
                        sock.sendto(wire, (self.manager_host, self.port))
                    else:
                        sock.sendall(wire)
                    if is_startup:
                        self._needs_startup = False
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
                self._close_socket_unlocked()
                self.active = False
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
                    cmd, src_ip = _extract_execd_command_and_ip(body[9:].decode("utf-8", errors="replace"))
                    if src_ip:
                        try:
                            action_name = "revoke:block_ip" if cmd == "delete" else "block_ip"
                            self.on_active_response(
                                action_name,
                                src_ip,
                                "Wazuh Native Active Response (#!-execd)",
                            )
                        except Exception:
                            pass
            deadline = time.monotonic()

    def connect_and_startup(self) -> int:
        sent = self._send_raw(build_agent_startup_msg(self.agent_version), is_control=True, is_startup=True)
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

    def send_messages_batch(self, msgs: list[bytes]) -> int:
        """Encrypt and transmit multiple messages for this agent, coalescing TCP frames into one sendall."""
        if not msgs:
            return 0
        if len(msgs) == 1 or self.protocol != "tcp":
            total = 0
            for m in msgs:
                total += self._send_raw(m)
            return total
        with self._lock:
            for attempt in range(2):
                try:
                    sock = self._ensure_socket()
                    frames: list[bytes] = []
                    if self._needs_startup:
                        sg, sl = self._next_counters()
                        frames.append(
                            frame_secure_tcp(
                                create_sec_msg(self.creds, build_agent_startup_msg(self.agent_version), sg, sl)
                            )
                        )
                        self._needs_startup = False
                        if attempt == 1:
                            kg, kl = self._next_counters()
                            frames.append(
                                frame_secure_tcp(
                                    create_sec_msg(
                                        self.creds,
                                        build_agent_keepalive_msg(self.creds, self.agent_version),
                                        kg,
                                        kl,
                                    )
                                )
                            )
                    for msg in msgs:
                        g_cnt, l_cnt = self._next_counters()
                        frames.append(frame_secure_tcp(create_sec_msg(self.creds, msg, g_cnt, l_cnt)))
                    payload = b"".join(frames)
                    sock.sendall(payload)
                    self.active = True
                    return len(payload)
                except OSError as exc:
                    self._close_socket_unlocked()
                    if attempt == 1:
                        self.active = False
                        raise SinkError(
                            f"Wazuh agent '{self.creds.name}' batch send failed ({self.manager_host}:{self.port}): {exc}"
                        ) from exc
            return 0

    def send_module_message(self, msg_bytes: bytes) -> int:
        """Send an agent module message (``d:syscollector``, ``p:sca``, ``8:syscheck``)."""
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
        self._needs_startup = True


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
        agent_version: str = "v4.9.2",
        max_agents: int = 150,
        agent_scope: WazuhAgentScope = "os_hosts",
        keepalive_interval: float = 20.0,
        strip_labels: bool = True,
        verify_tls: bool = False,
        timeout_seconds: float = 5.0,
        enrollment_sync_delay: float = 3.5,
        enable_agent_modules: bool = True,
        enable_native_formats: bool = True,
        enable_ids_sensor: bool = True,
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
        if max_agents <= 0:
            self.max_agents = 0
        else:
            self.max_agents = min(MAX_WAZUH_VIRTUAL_AGENTS, max_agents)
        self.agent_scope: WazuhAgentScope = agent_scope
        self.keepalive_interval = max(1.0, keepalive_interval)
        self.strip_labels = strip_labels
        self.verify_tls = verify_tls
        self.timeout_seconds = timeout_seconds
        self.enrollment_sync_delay = max(0.0, enrollment_sync_delay)
        self.enable_agent_modules = enable_agent_modules
        self.enable_native_formats = enable_native_formats
        self.enable_ids_sensor = enable_ids_sensor
        self._on_active_response = on_active_response

        self._keystore = WazuhKeyStore(self.manager_host, self.auth_port, base_dir=keystore_dir)
        self._lock = threading.RLock()
        self._agents: list[VirtualWazuhAgent] = []
        self._by_key: dict[str, VirtualWazuhAgent] = {}
        self._agent_roles: dict[str, str] = {}
        self._agent_meta: dict[str, dict[str, str]] = {}
        self._siem_managers: list[dict[str, Any]] = []
        self._agentless_sources: list[dict[str, Any]] = []
        self._collector_agent_name: str | None = None
        self._total_os_hosts_available: int = 0
        self._os_host_count: int = 0
        self._syscollector_synced_agents: int = 0
        self._syscollector_deltas_sent: int = 0
        self._sca_synced_agents: int = 0
        self._vuln_alerts_sent: int = 0
        self._fim_events_sent: int = 0
        self._native_eventchannel_sent: int = 0
        self._linux_audit_sent: int = 0
        self._ids_events_sent: int = 0
        self._stop_event = threading.Event()
        self._ka_thread: threading.Thread | None = None

    def set_active_response_callback(self, callback: Callable[[str, str, str], None] | None) -> None:
        """Attach a callback invoked when Wazuh Manager sends native ``#!-execd`` commands."""
        with self._lock:
            self._on_active_response = callback
            for agent in self._agents:
                agent.on_active_response = callback

    def provision_hosts(self, virtual_hosts: list[dict[str, Any]]) -> int:
        """Enroll (or reload from keystore) virtual hosts, send startup/keepalive, and start keepalive thread."""
        siem_managers: list[dict[str, Any]] = []
        os_hosts: list[dict[str, Any]] = []
        agentless_hosts: list[dict[str, Any]] = []

        for host_meta in virtual_hosts:
            role = classify_wazuh_collection_role(str(host_meta.get("type") or ""), host_meta.get("vendor"))
            if role == "siem_manager":
                siem_managers.append(host_meta)
            elif role == "wazuh_agent":
                os_hosts.append(host_meta)
            else:
                agentless_hosts.append(host_meta)

        cap = MAX_WAZUH_VIRTUAL_AGENTS if self.max_agents <= 0 else self.max_agents
        collector_meta: dict[str, Any] | None = None
        collector_groups: str | None = None

        if self.agent_scope == "all_assets":
            selected: list[dict[str, Any]] = (os_hosts + agentless_hosts)[:cap]
            enrolled_agentless: list[dict[str, Any]] = []
        else:
            needs_collector = bool(agentless_hosts)
            os_budget = max(0, cap - 1) if (needs_collector and cap > 1) else cap
            if len(os_hosts) > os_budget:
                servers = [h for h in os_hosts if not str(h.get("type") or "").lower().startswith("endpoint:")]
                endpoints = [h for h in os_hosts if str(h.get("type") or "").lower().startswith("endpoint:")]
                selected = list(servers[:os_budget])
                rem = max(0, os_budget - len(selected))
                if rem > 0 and endpoints:
                    buckets: dict[str, list[dict[str, Any]]] = {}
                    for ep_m in endpoints:
                        bkey = str(ep_m.get("department") or ep_m.get("actor_category") or "General")
                        buckets.setdefault(bkey, []).append(ep_m)
                    ordered_keys = sorted(buckets.keys())
                    round_idx = 0
                    while len(selected) < os_budget:
                        added_any = False
                        for bkey in ordered_keys:
                            if round_idx < len(buckets[bkey]):
                                selected.append(buckets[bkey][round_idx])
                                added_any = True
                                if len(selected) >= os_budget:
                                    break
                        if not added_any:
                            break
                        round_idx += 1
            else:
                selected = list(os_hosts[:os_budget])
            if needs_collector and (len(selected) < cap or not selected):
                collector_meta = {
                    "component_id": "archsim_collector",
                    "instance_id": COLLECTOR_AGENT_NAME,
                    "ip": "10.30.250.10",
                    "fqdn": f"{COLLECTOR_AGENT_NAME}.internal",
                    "type": "vm_server",
                    "collection_role": "collector",
                }
                base_grp = (self.agent_groups or "").strip()
                collector_groups = base_grp or None
                selected.append(collector_meta)
            enrolled_agentless = agentless_hosts

        if not selected:
            selected = [
                {
                    "component_id": "archsim-host",
                    "instance_id": "archsim-host-01",
                    "ip": "10.30.0.10",
                    "fqdn": "archsim-host-01",
                    "type": "vm_server",
                }
            ]

        provisioned: list[VirtualWazuhAgent] = []
        by_key: dict[str, VirtualWazuhAgent] = {}
        agent_roles: dict[str, str] = {}
        agent_meta_map: dict[str, dict[str, str]] = {}
        prepared: list[tuple[dict[str, Any], str, str, WazuhAgentCredentials, str]] = []
        to_enroll: list[tuple[int, str, str | None]] = []
        seen_names: set[str] = set()
        enrolled_new = False

        try:
            for host_meta in selected:
                raw_name = (
                    host_meta.get("instance_id")
                    or host_meta.get("fqdn")
                    or host_meta.get("component_id")
                    or "archsim-host"
                )
                clean_name = sanitize_wazuh_agent_name(raw_name)
                if clean_name in seen_names:
                    continue
                seen_names.add(clean_name)

                os_prof = _infer_os_profile(host_meta)
                vip = host_meta.get("ip") or "10.30.0.10"
                is_collector = collector_meta is not None and clean_name == COLLECTOR_AGENT_NAME
                role_label = (
                    "collector"
                    if is_collector
                    else classify_wazuh_collection_role(host_meta.get("type") or "", host_meta.get("vendor"))
                )
                groups = collector_groups if is_collector else self.agent_groups

                creds = self._keystore.get(clean_name)
                idx = len(prepared)
                if creds is not None:
                    creds.os_profile = os_prof
                    creds.virtual_ip = vip
                    self._keystore.put(creds)
                    prepared.append((host_meta, raw_name, clean_name, creds, role_label))
                else:
                    placeholder = WazuhAgentCredentials(
                        agent_id="",
                        name=clean_name,
                        ip="any",
                        raw_key="",
                        os_profile=os_prof,
                        virtual_ip=vip,
                    )
                    prepared.append((host_meta, raw_name, clean_name, placeholder, role_label))
                    to_enroll.append((idx, clean_name, groups))

            if to_enroll:
                workers = min(12, len(to_enroll))
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    fut_map = {
                        pool.submit(
                            enroll_wazuh_agent,
                            self.manager_host,
                            self.auth_port,
                            agent_name=clean_name,
                            password=self.enrollment_password,
                            groups=groups,
                            agent_version=self.agent_version,
                            verify_tls=self.verify_tls,
                            timeout=self.timeout_seconds,
                        ): (idx, clean_name)
                        for idx, clean_name, groups in to_enroll
                    }
                    for fut in as_completed(fut_map):
                        idx, _clean_name = fut_map[fut]
                        creds = fut.result()
                        host_meta, raw_name, c_name, old_ph, old_role = prepared[idx]
                        creds.os_profile = old_ph.os_profile
                        creds.virtual_ip = old_ph.virtual_ip
                        self._keystore.put(creds)
                        prepared[idx] = (host_meta, raw_name, c_name, creds, old_role)
                enrolled_new = True

            if enrolled_new and self.enrollment_sync_delay > 0.0:
                self._keystore.save()
                time.sleep(self.enrollment_sync_delay)

            def _connect_one(
                item: tuple[dict[str, Any], str, str, WazuhAgentCredentials, str],
            ) -> tuple[dict[str, Any], str, str, str, VirtualWazuhAgent, bool, bool, int]:
                host_meta, raw_name, clean_name, creds, role_label = item
                agent = VirtualWazuhAgent(
                    creds,
                    self.manager_host,
                    self.port,
                    protocol=self.protocol,
                    agent_version=self.agent_version,
                    timeout_seconds=self.timeout_seconds,
                    on_active_response=self._on_active_response,
                )
                sc_ok = False
                sca_ok = False
                vuln_sent = 0
                try:
                    agent.connect_and_startup()
                    if enrolled_new and self.protocol == "tcp":
                        for _ in range(3):
                            if agent._sock is not None:
                                break
                            time.sleep(2.5)
                            agent.connect_and_startup()
                    agent.send_keepalive()
                    if self.enable_agent_modules and role_label == "wazuh_agent":
                        try:
                            for sc_msg in build_syscollector_messages(
                                host_meta,
                                creds.os_profile,
                                creds.virtual_ip,
                                creds.name,
                            ):
                                agent.send_module_message(sc_msg)
                            sc_ok = True
                        except Exception:
                            sc_ok = False
                        try:
                            for sca_msg in build_sca_messages(
                                host_meta,
                                creds.os_profile,
                                creds.name,
                            ):
                                agent.send_module_message(sca_msg)
                            sca_ok = True
                        except Exception:
                            sca_ok = False
                        try:
                            for fim_msg in build_fim_scan_messages():
                                agent.send_module_message(fim_msg)
                        except Exception:
                            pass
                        try:
                            for v_msg in build_vulnerability_baseline_events(
                                host_meta,
                                creds.os_profile,
                                creds.virtual_ip,
                                creds.name,
                            ):
                                agent.send_module_message(v_msg)
                                vuln_sent += 1
                        except Exception:
                            pass
                except Exception:
                    agent.shutdown()
                    raise
                return host_meta, raw_name, clean_name, role_label, agent, sc_ok, sca_ok, vuln_sent

            connected_results: list[
                tuple[dict[str, Any], str, str, str, VirtualWazuhAgent, bool, bool, int] | None
            ] = [None] * len(prepared)
            if prepared:
                workers2 = min(12, len(prepared))
                with ThreadPoolExecutor(max_workers=workers2) as pool:
                    fut_map2 = {pool.submit(_connect_one, item): i for i, item in enumerate(prepared)}
                    try:
                        for fut2 in as_completed(fut_map2):
                            pos = fut_map2[fut2]
                            conn_res = fut2.result()
                            connected_results[pos] = conn_res
                            provisioned.append(conn_res[4])
                    except Exception:
                        for f in fut_map2:
                            f.cancel()
                        for f in fut_map2:
                            if f.done() and not f.cancelled():
                                try:
                                    res = f.result()
                                    if res[4] not in provisioned:
                                        provisioned.append(res[4])
                                except Exception:
                                    pass
                        raise

            collector_agent: VirtualWazuhAgent | None = None
            os_enrolled_count = 0
            sc_synced_count = 0
            sca_synced_count = 0
            vuln_sent_count = 0
            ordered_agents: list[VirtualWazuhAgent] = []
            for conn_item in connected_results:
                if conn_item is None:
                    continue
                host_meta, raw_name, clean_name, item_role, agent, sc_ok, sca_ok, v_sent = conn_item
                if sc_ok:
                    sc_synced_count += 1
                if sca_ok:
                    sca_synced_count += 1
                vuln_sent_count += v_sent
                ordered_agents.append(agent)
                agent_roles[clean_name] = item_role
                ip_parts = (agent.creds.virtual_ip or "").split(".")
                sn_default = (
                    f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
                    if len(ip_parts) == 4 and all(p.isdigit() for p in ip_parts)
                    else ""
                )
                agent_meta_map[clean_name] = {
                    "department": str(host_meta.get("department") or ""),
                    "subnet": str(host_meta.get("subnet_cidr") or sn_default),
                    "component_id": str(host_meta.get("component_id") or ""),
                    "type": str(host_meta.get("type") or ""),
                }
                if item_role == "collector":
                    collector_agent = agent
                elif item_role == "wazuh_agent":
                    os_enrolled_count += 1

                for alias in (
                    raw_name,
                    clean_name,
                    str(host_meta.get("instance_id") or ""),
                    str(host_meta.get("fqdn") or ""),
                    str(host_meta.get("component_id") or ""),
                ):
                    if alias and alias not in by_key:
                        by_key[alias] = agent

            provisioned = ordered_agents
            if collector_agent is not None:
                for al_meta in enrolled_agentless:
                    for alias in (
                        str(al_meta.get("instance_id") or ""),
                        str(al_meta.get("fqdn") or ""),
                        str(al_meta.get("component_id") or ""),
                    ):
                        if alias and alias not in by_key:
                            by_key[alias] = collector_agent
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
            old_agents = list(self._agents)
            old_stop = self._stop_event
            old_ka = self._ka_thread
            self._agents = provisioned
            self._by_key = by_key
            self._agent_roles = agent_roles
            self._agent_meta = agent_meta_map
            self._siem_managers = list(siem_managers)
            self._agentless_sources = list(enrolled_agentless)
            self._collector_agent_name = str(collector_meta["instance_id"]) if collector_meta is not None else None
            self._total_os_hosts_available = len(os_hosts)
            self._os_host_count = os_enrolled_count
            self._syscollector_synced_agents = sc_synced_count
            self._syscollector_deltas_sent = 0
            self._sca_synced_agents = sca_synced_count
            self._vuln_alerts_sent = vuln_sent_count
            self._fim_events_sent = 0
            self._native_eventchannel_sent = 0
            self._linux_audit_sent = 0
            self._ids_events_sent = 0
            self._stop_event = threading.Event()
            self._ka_thread = threading.Thread(
                target=self._keepalive_loop,
                args=(self._stop_event,),
                name="archsim-wazuh-keepalive",
                daemon=True,
            )
            self._ka_thread.start()
        if old_agents or (old_ka is not None and old_ka.is_alive()):
            old_stop.set()
            if old_ka is not None and old_ka.is_alive() and old_ka is not threading.current_thread():
                old_ka.join(timeout=1.5)
            for old_ag in old_agents:
                try:
                    old_ag.shutdown()
                except Exception:
                    pass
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
            is_endpoint_ev = (
                ev.log_source in (LogSourceType.EDR_PROCESS, LogSourceType.EDR_FILE, LogSourceType.EDR_DNS, LogSourceType.EDR_NETWORK)
                or ev.dst_component in ("endpoint", "corporate_workstations")
                or bool(ev.details.get("os_type"))
            )
            seed_idx = int(hashlib.sha256((ev.hostname or ev.dst_component or ev.event_id).encode("utf-8")).hexdigest()[:6], 16)
            if is_endpoint_ev:
                desired_os = str(ev.details.get("os_type") or "").strip().lower()
                ep_agents = [
                    a for a in self._agents
                    if (self._agent_meta.get(a.creds.name, {}).get("type") or "").lower().startswith("endpoint:")
                ]
                if desired_os:
                    os_matches = [
                        a for a in (ep_agents or self._agents)
                        if desired_os in a.creds.os_profile.lower()
                    ]
                    if os_matches:
                        return os_matches[seed_idx % len(os_matches)]
                if ep_agents:
                    return ep_agents[seed_idx % len(ep_agents)]
            return self._agents[seed_idx % len(self._agents)]

    def send_batch(self, events: list[SecurityEvent]) -> tuple[int, int, list[str]]:
        if not events:
            return 0, 0, []
        total_bytes = 0
        failed = 0
        errors: list[str] = []
        grouped: dict[int, tuple[VirtualWazuhAgent, list[bytes], int, int, int, int, int, int]] = {}
        with self._lock:
            roles_snap = dict(self._agent_roles)
            col_agent = self._by_key.get(self._collector_agent_name) if self._collector_agent_name else None
            fallback_ids_agent = col_agent or (self._agents[0] if self._agents else None)

        for ev in events:
            agent = self._route_event(ev)
            if agent is None:
                failed += 1
                if len(errors) < 5:
                    errors.append("No Wazuh virtual agents provisioned.")
                continue
            is_col = roles_snap.get(agent.creds.name) == "collector"
            col_dev = (ev.hostname or ev.dst_component) if is_col else None
            msg = format_event_for_wazuh_agent(
                ev,
                strip_labels=self.strip_labels,
                collector_device=col_dev,
                agent_os_profile=agent.creds.os_profile,
                native_eventchannel=self.enable_native_formats,
                native_linux_audit=self.enable_native_formats,
            )
            key = id(agent)
            if key not in grouped:
                grouped[key] = (agent, [], 0, 0, 0, 0, 0, 0)
            ag_ref, msgs_list, ev_cnt, fim_cnt, sc_d_cnt, ec_cnt, aud_cnt, ids_cnt = grouped[key]
            msgs_list.append(msg)
            ev_cnt += 1
            if msg.startswith(b"f:EventChannel:"):
                ec_cnt += 1
            elif self.enable_native_formats and not is_col and (
                msg.startswith(b"1:/var/log/audit/audit.log:")
                or (msg.startswith(b"1:/var/log/auth.log:") and (b" sudo:" in msg or b"pam_unix(" in msg))
            ):
                aud_cnt += 1
            if self.enable_agent_modules and not is_col:
                fim_msg = build_fim_event_from_security_event(
                    ev,
                    os_profile=agent.creds.os_profile,
                    strip_labels=self.strip_labels,
                )
                if fim_msg is not None:
                    msgs_list.append(fim_msg)
                    fim_cnt += 1
                sc_deltas_batch = build_syscollector_delta_from_security_event(
                    ev,
                    os_profile=agent.creds.os_profile,
                    virtual_ip=agent.creds.virtual_ip,
                    agent_name=agent.creds.name,
                    strip_labels=self.strip_labels,
                )
                if sc_deltas_batch:
                    msgs_list.extend(sc_deltas_batch)
                    sc_d_cnt += len(sc_deltas_batch)
            grouped[key] = (ag_ref, msgs_list, ev_cnt, fim_cnt, sc_d_cnt, ec_cnt, aud_cnt, ids_cnt)

            if self.enable_ids_sensor and fallback_ids_agent is not None:
                ids_msgs = format_ids_messages_for_event(ev, strip_labels=self.strip_labels)
                if ids_msgs:
                    ikey = id(fallback_ids_agent)
                    if ikey not in grouped:
                        grouped[ikey] = (fallback_ids_agent, [], 0, 0, 0, 0, 0, 0)
                    i_ag, i_msgs, i_ev, i_fim, i_scd, i_ec, i_aud, i_ids = grouped[ikey]
                    i_msgs.extend(ids_msgs)
                    i_ids += len(ids_msgs)
                    grouped[ikey] = (i_ag, i_msgs, i_ev, i_fim, i_scd, i_ec, i_aud, i_ids)

        fim_sent_delta = 0
        sc_delta_sent = 0
        ec_sent_delta = 0
        aud_sent_delta = 0
        ids_sent_delta = 0
        for agent, msgs_list, ev_cnt, fim_cnt, sc_d_cnt, ec_cnt, aud_cnt, ids_cnt in grouped.values():
            try:
                total_bytes += agent.send_messages_batch(msgs_list)
                fim_sent_delta += fim_cnt
                sc_delta_sent += sc_d_cnt
                ec_sent_delta += ec_cnt
                aud_sent_delta += aud_cnt
                ids_sent_delta += ids_cnt
            except SinkError as exc:
                failed += ev_cnt
                if len(errors) < 5:
                    errors.append(str(exc))

        if fim_sent_delta or sc_delta_sent or ec_sent_delta or aud_sent_delta or ids_sent_delta:
            with self._lock:
                self._fim_events_sent += fim_sent_delta
                self._syscollector_deltas_sent += sc_delta_sent
                self._native_eventchannel_sent += ec_sent_delta
                self._linux_audit_sent += aud_sent_delta
                self._ids_events_sent += ids_sent_delta

        with self._lock:
            active_agents = list(self._agents)
        if active_agents:
            sel = selectors.DefaultSelector()
            try:
                for ag in active_agents:
                    if ag.protocol != "tcp":
                        continue
                    with ag._lock:
                        sock = ag._sock
                    if sock is None:
                        continue
                    try:
                        sel.register(sock, selectors.EVENT_READ, data=ag)
                    except (OSError, ValueError, KeyError):
                        continue
                if sel.get_map():
                    try:
                        events_ready = sel.select(timeout=0.0)
                    except (OSError, ValueError):
                        events_ready = []
                    for sel_key, _ in events_ready:
                        target_ag = sel_key.data
                        if isinstance(target_ag, VirtualWazuhAgent):
                            target_ag.drain_incoming()
            finally:
                sel.close()
        return total_bytes, failed, errors

    def agent_summary(self) -> dict[str, Any]:
        with self._lock:
            agents = list(self._agents)
            agent_roles = dict(self._agent_roles)
            agent_meta_map = dict(self._agent_meta)
            siem_managers = list(self._siem_managers)
            agentless_sources = list(self._agentless_sources)
            collector_name = self._collector_agent_name
            total_os_avail = self._total_os_hosts_available
            os_count = self._os_host_count
            sc_synced = self._syscollector_synced_agents
            sc_deltas = self._syscollector_deltas_sent
            sca_synced = self._sca_synced_agents
            vuln_sent = self._vuln_alerts_sent
            fim_sent = self._fim_events_sent
            ec_sent = self._native_eventchannel_sent
            aud_sent = self._linux_audit_sent
            ids_sent = self._ids_events_sent
        collector_info: dict[str, Any] | None = None
        if collector_name:
            col_ag = next((a for a in agents if a.creds.name == collector_name), None)
            if col_ag is not None:
                collector_info = {
                    "id": col_ag.creds.agent_id,
                    "name": col_ag.creds.name,
                    "ip": col_ag.creds.virtual_ip,
                    "active": col_ag.active,
                }
        return {
            "enrolled_count": len(agents),
            "active_count": sum(1 for a in agents if a.active),
            "max_agents": self.max_agents,
            "effective_max_agents": MAX_WAZUH_VIRTUAL_AGENTS if self.max_agents <= 0 else self.max_agents,
            "agent_scope": self.agent_scope,
            "manager_host": self.manager_host,
            "port": self.port,
            "auth_port": self.auth_port,
            "siem_managers": siem_managers,
            "collector_agent": collector_info,
            "agentless_count": len(agentless_sources),
            "agentless_sources": agentless_sources[:80],
            "os_host_count": os_count,
            "total_os_hosts_available": total_os_avail,
            "agent_modules_enabled": self.enable_agent_modules,
            "syscollector_synced_agents": sc_synced,
            "syscollector_deltas_sent": sc_deltas,
            "sca_synced_agents": sca_synced,
            "vuln_alerts_sent": vuln_sent,
            "fim_events_sent": fim_sent,
            "native_formats_enabled": self.enable_native_formats,
            "ids_sensor_enabled": self.enable_ids_sensor,
            "native_eventchannel_sent": ec_sent,
            "linux_audit_sent": aud_sent,
            "ids_events_sent": ids_sent,
            "agents": [
                {
                    "id": a.creds.agent_id,
                    "name": a.creds.name,
                    "ip": a.creds.virtual_ip,
                    "os": a.creds.os_profile,
                    "active": a.active,
                    "role": agent_roles.get(a.creds.name, "wazuh_agent"),
                    "department": agent_meta_map.get(a.creds.name, {}).get("department", ""),
                    "subnet": agent_meta_map.get(a.creds.name, {}).get("subnet", ""),
                }
                for a in agents[:200]
            ],
        }

    def close(self) -> None:
        with self._lock:
            stop_ev = self._stop_event
            ka_thread = self._ka_thread
            agents = list(self._agents)
            self._agents = []
            self._by_key = {}
            self._ka_thread = None
            stop_ev.set()
        if ka_thread is not None and ka_thread.is_alive() and ka_thread is not threading.current_thread():
            ka_thread.join(timeout=2.0)
        if len(agents) > 1:
            with ThreadPoolExecutor(max_workers=min(16, len(agents))) as pool:
                list(pool.map(lambda ag: ag.shutdown(), agents))
        elif agents:
            agents[0].shutdown()
        self._keystore.save()
