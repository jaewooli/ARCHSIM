from __future__ import annotations

import datetime as dt
import hashlib
import importlib
import json
import socket
import ssl
import struct
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

from archsim.llm.guardrails import has_leak_marker
from archsim.models import ActorCategory, LogSourceType, SecurityEvent, Severity
from archsim.siem.sinks import SinkError
from archsim.siem.wazuh_agent import (
    WazuhAgentCredentials,
    WazuhAgentFleetSink,
    WazuhKeyStore,
    build_agent_keepalive_msg,
    build_agent_shutdown_msg,
    build_agent_startup_msg,
    create_sec_msg,
    derive_wazuh_aes_key,
    enroll_wazuh_agent,
    format_event_for_wazuh_agent,
    frame_secure_tcp,
    parse_client_keys_text,
    probe_wazuh_connection,
    read_sec_msg,
    sanitize_wazuh_agent_name,
)

app_mod = importlib.import_module("archsim.api.app")
EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _write_self_signed_cert(tmp_path: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "manager.crt"
    key_path = tmp_path / "manager.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


class _MockWazuhManager:

    def __init__(self, cert_path: Path, key_path: Path, password: str | None = None) -> None:
        self.password = password
        self.enrolled: dict[str, WazuhAgentCredentials] = {}
        self.received: list[tuple[str, int, int, bytes]] = []
        self.auth_requests: list[str] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()

        self.auth_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.auth_sock.bind(("127.0.0.1", 0))
        self.auth_sock.listen(32)
        self.auth_sock.settimeout(0.2)
        self.auth_port: int = self.auth_sock.getsockname()[1]

        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_ctx.load_cert_chain(str(cert_path), str(key_path))

        self.remoted_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.remoted_sock.bind(("127.0.0.1", 0))
        self.remoted_sock.listen(32)
        self.remoted_sock.settimeout(0.2)
        self.remoted_port: int = self.remoted_sock.getsockname()[1]

        self._t_auth = threading.Thread(target=self._run_authd, daemon=True)
        self._t_rem = threading.Thread(target=self._run_remoted, daemon=True)
        self._t_auth.start()
        self._t_rem.start()

    def _run_authd(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.auth_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            try:
                with self.ssl_ctx.wrap_socket(conn, server_side=True) as tls:
                    raw = tls.recv(4096).decode("utf-8", errors="replace").strip()
                    with self._lock:
                        self.auth_requests.append(raw)
                    rest = raw
                    if self.password:
                        prefix = f"OSSEC PASS: {self.password} "
                        if not rest.startswith(prefix):
                            tls.sendall(b"ERROR: Invalid password\n")
                            continue
                        rest = rest[len(prefix) :]
                    if not rest.startswith("OSSEC A:'"):
                        tls.sendall(b"ERROR: Invalid request for new agent\n")
                        continue
                    end_q = rest.find("'", 9)
                    name = rest[9:end_q]
                    with self._lock:
                        if name in self.enrolled:
                            creds = self.enrolled[name]
                        else:
                            aid = f"{len(self.enrolled) + 1:03d}"
                            rkey = hashlib.sha256(f"key:{name}:{aid}".encode()).hexdigest()
                            creds = WazuhAgentCredentials(agent_id=aid, name=name, ip="any", raw_key=rkey)
                            self.enrolled[name] = creds
                    tls.sendall(f"OSSEC K:'{creds.agent_id} {creds.name} {creds.ip} {creds.raw_key}'\n".encode())
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _handle_remoted_client(self, conn: socket.socket) -> None:
        conn.settimeout(0.3)
        buf = bytearray()
        try:
            while not self._stop.is_set():
                try:
                    chunk = conn.recv(8192)
                except TimeoutError:
                    continue
                if not chunk:
                    break
                buf.extend(chunk)
                while len(buf) >= 4:
                    msg_len = struct.unpack("<I", bytes(buf[:4]))[0]
                    if len(buf) < 4 + msg_len:
                        break
                    packet = bytes(buf[4 : 4 + msg_len])
                    del buf[: 4 + msg_len]
                    if packet.startswith(b"!"):
                        end_i = packet.find(b"!", 1)
                        aid = packet[1:end_i].decode("ascii")
                        with self._lock:
                            creds = next((c for c in self.enrolled.values() if c.agent_id == aid), None)
                        if creds is not None:
                            g_cnt, l_cnt, body = read_sec_msg(creds, packet)
                            with self._lock:
                                self.received.append((aid, g_cnt, l_cnt, body))
                            if body.startswith(b"#!-agent startup "):
                                ack = create_sec_msg(creds, b'#!-agent ack {"version":"v4.9.2"}', g_cnt + 1, 1)
                                conn.sendall(frame_secure_tcp(ack))
                            elif body.startswith(b"1:/var/log/nginx/access.log:"):
                                cmd = (
                                    b'#!-execd {"version":1,"origin":{"name":"node01"},'
                                    b'"command":"add","parameters":{"alert":{"data":{"srcip":"185.36.25.99"}}}}'
                                )
                                execd_pkt = create_sec_msg(creds, cmd, g_cnt + 1, 2)
                                conn.sendall(frame_secure_tcp(execd_pkt))
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _run_remoted(self) -> None:
        workers: list[threading.Thread] = []
        while not self._stop.is_set():
            try:
                conn, _ = self.remoted_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_remoted_client, args=(conn,), daemon=True)
            t.start()
            workers.append(t)
        for t in workers:
            t.join(timeout=1.0)

    def stop(self) -> None:
        self._stop.set()
        for s in (self.auth_sock, self.remoted_sock):
            try:
                s.close()
            except OSError:
                pass
        self._t_auth.join(timeout=2.0)
        self._t_rem.join(timeout=2.0)


def test_wazuh_crypto_framing_and_helpers() -> None:
    creds = WazuhAgentCredentials(
        agent_id="007",
        name="web-app-01",
        ip="any",
        raw_key="a" * 64,
        os_profile="linux",
        virtual_ip="10.30.1.7",
    )
    assert len(derive_wazuh_aes_key(creds.raw_key)) == 32
    assert sanitize_wazuh_agent_name("ws / win #1!!") == "ws-win-1"
    assert sanitize_wazuh_agent_name("x") == "archsim-x"

    pkt = create_sec_msg(creds, b"1:/var/log/test.log:hello world", 1700000001, 42, rand1=1234)
    assert pkt.startswith(b"!007!#AES:")
    framed = frame_secure_tcp(pkt)
    assert struct.unpack("<I", framed[:4])[0] == len(pkt)
    g, loc, body = read_sec_msg(creds, pkt)
    assert (g, loc, body) == (1700000001, 42, b"1:/var/log/test.log:hello world")

    single_creds = WazuhAgentCredentials(agent_id="001", name="srv", ip="10.0.0.5", raw_key="b" * 64)
    pkt_single = create_sec_msg(single_creds, "ping", 10, 1)
    assert pkt_single.startswith(b"#AES:")
    assert read_sec_msg(single_creds, pkt_single) == (10, 1, b"ping")

    wrong = WazuhAgentCredentials(agent_id="007", name="web-app-01", ip="any", raw_key="c" * 64)
    with pytest.raises((ValueError, OSError)):
        read_sec_msg(wrong, pkt)

    parsed_keys = parse_client_keys_text("# comment\n001 web-01 any " + "d" * 64 + "\ninvalid\n")
    assert len(parsed_keys) == 1 and parsed_keys[0].agent_id == "001"

    assert build_agent_startup_msg("v4.9.0").startswith(b"#!-agent startup ")
    assert build_agent_shutdown_msg() == b"#!-agent shutdown "
    ka_lin = build_agent_keepalive_msg(creds, "v4.9.0")
    assert b"#!-Linux" in ka_lin and b"[Ubuntu|ubuntu: 22.04.4 LTS (Jammy Jellyfish)]" in ka_lin and b'#"_agent_ip":10.30.1.7' in ka_lin
    win_creds = WazuhAgentCredentials(agent_id="008", name="ws-01", ip="any", raw_key="e" * 64, os_profile="windows", virtual_ip="10.20.1.8")
    assert b"#!-Microsoft Windows" in build_agent_keepalive_msg(win_creds)
    mac_creds = WazuhAgentCredentials(agent_id="009", name="mac-01", ip="any", raw_key="f" * 64, os_profile="macos", virtual_ip="10.20.1.9")
    assert b"#!-Darwin" in build_agent_keepalive_msg(mac_creds) and b"[macOS|darwin: 14.5 (Sonoma)]" in build_agent_keepalive_msg(mac_creds)


def test_wazuh_event_formatting_and_strip_labels() -> None:
    ts = dt.datetime(2026, 12, 28, 12, 0, 0, tzinfo=dt.timezone.utc)
    http_ev = SecurityEvent(
        event_id="e1", timestamp=ts, log_source=LogSourceType.HTTP_ACCESS, vendor="nginx",
        event_type="http_request", action="get", outcome="blocked", severity=Severity.HIGH,
        actor_id="external_attacker_0001", actor_category=ActorCategory.EXTERNAL_ATTACKER,
        username="anonymous", src_ip="185.36.25.99", dst_ip="10.10.0.5", dst_component="web_01",
        hostname="web-01", details={"uri_path": "/admin", "status_code": 403},
        labels={"is_malicious": True},
    )
    nginx_msg = format_event_for_wazuh_agent(http_ev, strip_labels=True).decode("utf-8")
    assert nginx_msg.startswith("1:/var/log/nginx/access.log:") and not has_leak_marker(nginx_msg)

    ssh_ev = http_ev.model_copy(update={"log_source": LogSourceType.SSH_AUTH, "vendor": "linux_ssh", "outcome": "failure"})
    assert format_event_for_wazuh_agent(ssh_ev).startswith(b"1:/var/log/auth.log:")

    fw_ev = http_ev.model_copy(update={"log_source": LogSourceType.FIREWALL, "vendor": "palo_alto"})
    assert format_event_for_wazuh_agent(fw_ev).startswith(b"1:/var/log/paloalto.log:")

    win_ev = http_ev.model_copy(update={"log_source": LogSourceType.EDR_PROCESS, "vendor": "microsoft_ad", "details": {"os_type": "windows"}})
    assert format_event_for_wazuh_agent(win_ev).startswith(b"1:/var/log/archsim-win.json:")

    json_ev = http_ev.model_copy(update={"log_source": LogSourceType.DB_AUDIT, "vendor": "postgresql", "details": {"sql_statement": "SELECT 1"}})
    json_msg = format_event_for_wazuh_agent(json_ev, strip_labels=True).decode("utf-8")
    assert json_msg.startswith("1:/var/log/archsim.json:") and not has_leak_marker(json_msg)


def test_mock_wazuh_manager_enrollment_keystore_and_fleet_sink(tmp_path: Path) -> None:
    cert_path, key_path = _write_self_signed_cert(tmp_path)
    mgr = _MockWazuhManager(cert_path, key_path, password="lab-secret")
    try:
        with pytest.raises(SinkError, match="rejected"):
            enroll_wazuh_agent("127.0.0.1", mgr.auth_port, agent_name="bad-pw", password="wrong")

        creds = enroll_wazuh_agent(
            "127.0.0.1", mgr.auth_port, agent_name="test-host-01",
            password="lab-secret", groups="archsim,lab", agent_version="v4.9.0",
        )
        assert creds.agent_id == "001"
        assert "OSSEC PASS: lab-secret OSSEC A:'test-host-01' V:'v4.9.0' G:'archsim,lab'" in mgr.auth_requests[-1]

        ar_hits: list[tuple[str, str, str]] = []
        ks_dir = tmp_path / "ks"
        sink = WazuhAgentFleetSink(
            "127.0.0.1",
            port=mgr.remoted_port,
            auth_port=mgr.auth_port,
            enrollment_password="lab-secret",
            agent_groups="archsim",
            max_agents=10,
            keepalive_interval=30.0,
            keystore_dir=ks_dir,
            on_active_response=lambda act, tgt, rsn: ar_hits.append((act, tgt, rsn)),
        )
        hosts = [
            {"component_id": "web", "instance_id": "web-01", "ip": "10.10.1.10", "fqdn": "web-01.corp.local", "type": "web_app"},
            {"component_id": "ws", "instance_id": "WS-WIN-01", "ip": "10.20.1.11", "fqdn": "WS-WIN-01", "type": "endpoint:windows"},
            {"component_id": "mac", "instance_id": "MAC-DEV-01", "ip": "10.20.1.12", "fqdn": "MAC-DEV-01", "type": "endpoint:macos"},
        ]
        assert sink.provision_hosts(hosts) == 3
        summary = sink.agent_summary()
        assert summary["enrolled_count"] == 3 and summary["active_count"] == 3

        ts = dt.datetime(2026, 12, 28, 12, 0, 0, tzinfo=dt.timezone.utc)
        events = [
            SecurityEvent(
                event_id="ev-web", timestamp=ts, log_source=LogSourceType.HTTP_ACCESS, vendor="nginx",
                event_type="http_request", action="get", outcome="success", severity=Severity.INFO,
                actor_id="cust_1", actor_category=ActorCategory.EXTERNAL_CUSTOMER,
                username="anonymous", src_ip="203.0.113.5", dst_ip="10.10.1.10",
                dst_component="web", hostname="web-01",
            ),
            SecurityEvent(
                event_id="ev-win", timestamp=ts, log_source=LogSourceType.EDR_PROCESS, vendor="crowdstrike",
                event_type="proc_create", action="exec", outcome="alert", severity=Severity.HIGH,
                actor_id="emp_1", actor_category=ActorCategory.INTERNAL_EMPLOYEE,
                username="j.kim", src_ip="10.20.1.11", dst_ip="10.20.1.11",
                dst_component="ws", hostname="WS-WIN-01", details={"os_type": "windows"},
            ),
        ]
        sent_bytes, failed, errs = sink.send_batch(events)
        assert sent_bytes > 0 and failed == 0 and errs == []
        time.sleep(0.25)
        sink.send_batch(events[:1])
        time.sleep(0.15)
        for ag in sink._agents:
            with ag._lock:
                ag._drain_incoming(wait_seconds=0.1)
        assert any(act == "block_ip" and tgt == "185.36.25.99" for act, tgt, _ in ar_hits)
        sink.close()

        with mgr._lock:
            bodies = [(aid, body.decode("utf-8", errors="replace")) for aid, _, _, body in mgr.received]
        assert any("#!-agent startup" in b for _, b in bodies)
        assert any("#!-Linux" in b and '#"_agent_ip":10.10.1.10' in b for _, b in bodies)
        assert any("#!-Microsoft Windows" in b and '#"_agent_ip":10.20.1.11' in b for _, b in bodies)
        assert any("#!-Darwin" in b and '#"_agent_ip":10.20.1.12' in b for _, b in bodies)
        assert any("1:/var/log/nginx/access.log:" in b for _, b in bodies)
        assert any("f:EventChannel:" in b for _, b in bodies)
        assert any("1:/var/log/suricata/eve.json:" in b for _, b in bodies)
        assert any("#!-agent shutdown" in b for _, b in bodies)

        auth_count_before = len(mgr.auth_requests)
        reloaded = WazuhKeyStore("127.0.0.1", mgr.auth_port, base_dir=ks_dir)
        web_creds = reloaded.get("web-01")
        assert web_creds is not None and web_creds.global_count > 0 and web_creds.local_count == 0
        sink2 = WazuhAgentFleetSink(
            "127.0.0.1", port=mgr.remoted_port, auth_port=mgr.auth_port,
            enrollment_password="lab-secret", keystore_dir=ks_dir,
        )
        assert sink2.provision_hosts(hosts[:1]) == 1
        assert len(mgr.auth_requests) == auth_count_before
        sink2.close()
    finally:
        mgr.stop()


def test_live_api_wazuh_agent_sink_e2e(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cert_path, key_path = _write_self_signed_cert(tmp_path)
    mgr = _MockWazuhManager(cert_path, key_path)
    monkeypatch.setenv("ARCHSIM_WAZUH_KEYSTORE_DIR", str(tmp_path / "ks"))
    client = TestClient(app_mod.app)
    arch_yaml = (EXAMPLES / "enterprise_saas.yaml").read_text(encoding="utf-8")
    try:
        probe_ok = probe_wazuh_connection("127.0.0.1", port=mgr.remoted_port, auth_port=mgr.auth_port, verify_tls=False)
        assert probe_ok["ok"] is True and probe_ok["authd_ok"] is True and probe_ok["remoted_ok"] is True
        probe_empty = probe_wazuh_connection("")
        assert probe_empty["ok"] is False

        r_probe = client.post(
            "/api/v1/live/wazuh/test",
            json={"host": "127.0.0.1", "port": mgr.remoted_port, "auth_port": mgr.auth_port, "verify_tls": False},
        )
        assert r_probe.status_code == 200 and r_probe.json()["ok"] is True

        r_bad = client.post("/api/v1/live/start", json={"content": arch_yaml, "sink_type": "wazuh-agent", "host": ""})
        assert r_bad.status_code == 422

        r_start = client.post(
            "/api/v1/live/start",
            json={
                "content": arch_yaml,
                "format": "topology",
                "sink_type": "wazuh-agent",
                "host": "127.0.0.1",
                "port": mgr.remoted_port,
                "auth_port": mgr.auth_port,
                "max_agents": 4,
                "agent_groups": "archsim",
                "verify_tls": False,
                "tick_seconds": 0.25,
                "scale": {"preset": "tiny", "volume_profile": "compact", "seed": 5},
            },
        )
        assert r_start.status_code == 200, r_start.text
        va: dict[str, Any] = r_start.json()["virtual_agents"]
        assert va["enrolled_count"] == 4 and va["active_count"] == 4
        time.sleep(0.5)
        r_st = client.get("/api/v1/live/status")
        assert r_st.status_code == 200
        assert r_st.json()["events_sent"] >= 1
    finally:
        client.post("/api/v1/live/stop")
        mgr.stop()


def test_wazuh_chaos_split_tls_reconnect_partial_cleanup_udp_stress_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner

    from archsim.cli import app as cli_app
    from archsim.siem.wazuh_agent import VirtualWazuhAgent

    cert_path, key_path = _write_self_signed_cert(tmp_path)
    monkeypatch.setenv("ARCHSIM_WAZUH_KEYSTORE_DIR", str(tmp_path / "cli_ks"))

    split_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    split_sock.bind(("127.0.0.1", 0))
    split_sock.listen(4)
    split_port = split_sock.getsockname()[1]
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(str(cert_path), str(key_path))

    def _split_authd() -> None:
        conn, _ = split_sock.accept()
        try:
            with sctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(4096)
                tls.sendall(b"OSSEC K:'")
                time.sleep(0.03)
                tls.sendall(b"001 split-agent any ")
                time.sleep(0.03)
                tls.sendall(("a" * 64 + "'\n").encode())
        finally:
            conn.close()
            split_sock.close()

    t_split = threading.Thread(target=_split_authd, daemon=True)
    t_split.start()
    creds_split = enroll_wazuh_agent("127.0.0.1", split_port, agent_name="split-agent")
    t_split.join(timeout=2.0)
    assert creds_split.agent_id == "001" and creds_split.raw_key == "a" * 64

    drop_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    drop_sock.bind(("127.0.0.1", 0))
    drop_sock.listen(4)
    drop_port = drop_sock.getsockname()[1]
    drop_creds = WazuhAgentCredentials(agent_id="010", name="drop-01", ip="any", raw_key="f" * 64)
    drop_msgs: list[str] = []

    def _drop_remoted() -> None:
        c1, _ = drop_sock.accept()
        buf = bytearray()
        try:
            while True:
                data = c1.recv(4096)
                if not data:
                    break
                buf.extend(data)
                while len(buf) >= 4:
                    mlen = struct.unpack("<I", bytes(buf[:4]))[0]
                    if len(buf) < 4 + mlen:
                        break
                    pkt = bytes(buf[4 : 4 + mlen])
                    del buf[: 4 + mlen]
                    _, _, body = read_sec_msg(drop_creds, pkt)
                    drop_msgs.append(body.decode("utf-8", errors="replace"))
                    if body.startswith(b"1:"):
                        c1.close()
                        break
                else:
                    continue
                break
        finally:
            try:
                c1.close()
            except OSError:
                pass
        c2, _ = drop_sock.accept()
        buf2 = bytearray()
        c2.settimeout(1.0)
        try:
            while len(drop_msgs) < 5:
                data = c2.recv(4096)
                if not data:
                    break
                buf2.extend(data)
                while len(buf2) >= 4:
                    mlen = struct.unpack("<I", bytes(buf2[:4]))[0]
                    if len(buf2) < 4 + mlen:
                        break
                    pkt = bytes(buf2[4 : 4 + mlen])
                    del buf2[: 4 + mlen]
                    _, _, body = read_sec_msg(drop_creds, pkt)
                    drop_msgs.append(body.decode("utf-8", errors="replace"))
        except (TimeoutError, OSError):
            pass
        finally:
            c2.close()
            drop_sock.close()

    t_drop = threading.Thread(target=_drop_remoted, daemon=True)
    t_drop.start()
    ag = VirtualWazuhAgent(drop_creds, "127.0.0.1", drop_port, protocol="tcp")
    ag.connect_and_startup()
    ag.send_log_message(b"1:/var/log/test.log:msg1")
    time.sleep(0.05)
    try:
        ag.send_log_message(b"1:/var/log/test.log:msg2")
    except SinkError:
        pass
    t_drop.join(timeout=3.0)
    ag.shutdown()
    assert any("msg1" in m for m in drop_msgs)

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind(("127.0.0.1", 0))
    udp_sock.settimeout(2.0)
    udp_port = udp_sock.getsockname()[1]
    udp_creds = WazuhAgentCredentials(agent_id="020", name="udp-01", ip="any", raw_key="9" * 64)
    udp_ag = VirtualWazuhAgent(udp_creds, "127.0.0.1", udp_port, protocol="udp")
    try:
        udp_ag.connect_and_startup()
        udp_ag.send_keepalive()
        udp_ag.send_log_message(b"1:/var/log/udp.log:hello-udp")
        got = [read_sec_msg(udp_creds, udp_sock.recvfrom(65535)[0])[2] for _ in range(3)]
        assert any(b"startup" in g for g in got)
        assert any(b"hello-udp" in g for g in got)
    finally:
        udp_ag.shutdown()
        udp_sock.close()

    mgr = _MockWazuhManager(cert_path, key_path)
    try:
        stress_sink = WazuhAgentFleetSink(
            "127.0.0.1",
            port=mgr.remoted_port,
            auth_port=mgr.auth_port,
            max_agents=20,
            keepalive_interval=60.0,
            keystore_dir=tmp_path / "stress_ks",
        )
        hosts = [
            {"component_id": f"srv{i}", "instance_id": f"srv-{i:02d}", "ip": f"10.30.1.{i + 1}", "fqdn": f"srv-{i:02d}.local", "type": "vm_server"}
            for i in range(20)
        ]
        assert stress_sink.provision_hosts(hosts) == 20
        ts = dt.datetime(2026, 12, 28, 12, 0, 0, tzinfo=dt.timezone.utc)
        evs = [
            SecurityEvent(
                event_id=f"s-{i}", timestamp=ts, log_source=LogSourceType.HTTP_ACCESS, vendor="nginx",
                event_type="req", action="get", outcome="success", severity=Severity.INFO,
                actor_id="cust_1", actor_category=ActorCategory.EXTERNAL_CUSTOMER,
                username="anonymous", src_ip="203.0.113.10", dst_ip=f"10.30.1.{(i % 20) + 1}",
                dst_component=f"srv{i % 20}", hostname=f"srv-{i % 20:02d}",
            )
            for i in range(120)
        ]
        sent_b, failed, errs = stress_sink.send_batch(evs)
        assert sent_b > 0 and failed == 0 and errs == []
        stress_sink.close()

        part_sink = WazuhAgentFleetSink(
            "127.0.0.1",
            port=mgr.remoted_port,
            auth_port=mgr.auth_port,
            enrollment_password="wrong-now-for-partial-test",
            keystore_dir=tmp_path / "partial_ks",
        )
        mgr.password = None
        part_creds = enroll_wazuh_agent("127.0.0.1", mgr.auth_port, agent_name="ok-host-1")
        part_sink._keystore.put(part_creds)
        mgr.password = "required-secret"
        with pytest.raises(SinkError):
            part_sink.provision_hosts([
                {"component_id": "ok1", "instance_id": "ok-host-1", "ip": "10.30.2.1", "type": "vm_server"},
                {"component_id": "bad2", "instance_id": "bad-host-2", "ip": "10.30.2.2", "type": "vm_server"},
            ])
        mgr.password = None

        runner = CliRunner()
        res_fail = runner.invoke(
            cli_app,
            [
                "live",
                str(EXAMPLES / "enterprise_saas.yaml"),
                "--no-llm",
                "--sink",
                "wazuh-agent",
                "--target",
                f"127.0.0.1:{mgr.remoted_port}",
                "--auth-port",
                str(mgr.auth_port),
                "--max-agents",
                "2",
            ],
        )
        assert res_fail.exit_code == 1 and "Sink Error:" in res_fail.output

        res = runner.invoke(
            cli_app,
            [
                "live",
                str(EXAMPLES / "enterprise_saas.yaml"),
                "--no-llm",
                "--sink",
                "wazuh-agent",
                "--insecure",
                "--target",
                f"127.0.0.1:{mgr.remoted_port}",
                "--auth-port",
                str(mgr.auth_port),
                "--max-agents",
                "3",
                "--duration-seconds",
                "1.2",
                "--tick-seconds",
                "0.3",
                "--scale",
                "tiny",
                "--volume",
                "compact",
            ],
        )
        assert res.exit_code == 0, res.output
        assert "sink=wazuh-agent" in res.output
        assert "Live session stopped!" in res.output
    finally:
        mgr.stop()


def test_realistic_wazuh_collection_roles_collector_and_all_assets_mode(tmp_path: Path) -> None:
    from archsim.siem.wazuh_agent import COLLECTOR_AGENT_NAME, classify_wazuh_collection_role

    assert classify_wazuh_collection_role("siem") == "siem_manager"
    assert classify_wazuh_collection_role("endpoint:windows") == "wazuh_agent"
    assert classify_wazuh_collection_role("endpoint:macos") == "wazuh_agent"
    assert classify_wazuh_collection_role("web_app") == "wazuh_agent"
    assert classify_wazuh_collection_role("database") == "wazuh_agent"
    assert classify_wazuh_collection_role("waf") == "agentless_collector"
    assert classify_wazuh_collection_role("object_storage") == "agentless_collector"
    assert classify_wazuh_collection_role("idp_sso") == "agentless_collector"
    assert classify_wazuh_collection_role("firewall") == "agentless_collector"

    cert_path, key_path = _write_self_signed_cert(tmp_path)
    mgr = _MockWazuhManager(cert_path, key_path)
    try:
        hosts = [
            {"component_id": "secops_siem", "instance_id": "secops_siem-01", "ip": "10.30.90.5", "fqdn": "siem.corp.local", "type": "siem"},
            {"component_id": "edge_waf", "instance_id": "edge_waf-01", "ip": "203.0.113.1", "fqdn": "waf.corp.local", "type": "waf"},
            {"component_id": "prod_s3", "instance_id": "prod_s3-01", "ip": "10.40.0.10", "fqdn": "s3.corp.local", "type": "object_storage"},
            {"component_id": "web_01", "instance_id": "web_01-01", "ip": "10.10.1.10", "fqdn": "web-01.corp.local", "type": "web_app"},
            {"component_id": "db_01", "instance_id": "db_01-01", "ip": "10.30.2.10", "fqdn": "db-01.corp.local", "type": "database"},
        ] + [
            {"component_id": "endpoint", "instance_id": f"WS-EMP-{i:03d}", "ip": f"10.20.1.{i}", "fqdn": f"WS-EMP-{i:03d}", "type": "endpoint:windows"}
            for i in range(1, 26)
        ]

        sink_os = WazuhAgentFleetSink(
            "127.0.0.1",
            port=mgr.remoted_port,
            auth_port=mgr.auth_port,
            max_agents=0,
            agent_scope="os_hosts",
            agent_groups="archsim",
            enrollment_sync_delay=0.0,
            keystore_dir=tmp_path / "ks_os",
        )
        enrolled_cnt = sink_os.provision_hosts(hosts)
        assert enrolled_cnt == 28
        summary = sink_os.agent_summary()
        agent_names = {a["name"] for a in summary["agents"]}
        assert "secops_siem-01" not in agent_names
        assert "edge_waf-01" not in agent_names
        assert "prod_s3-01" not in agent_names
        assert COLLECTOR_AGENT_NAME in agent_names
        assert "WS-EMP-025" in agent_names
        assert len(summary["siem_managers"]) == 1 and summary["siem_managers"][0]["instance_id"] == "secops_siem-01"
        assert summary["agentless_count"] == 2
        assert summary["collector_agent"] is not None and summary["collector_agent"]["name"] == COLLECTOR_AGENT_NAME
        assert summary["os_host_count"] == 27
        assert any(f"OSSEC A:'{COLLECTOR_AGENT_NAME}'" in r and "G:'archsim'" in r for r in mgr.auth_requests)

        ts = dt.datetime(2026, 12, 28, 12, 0, 0, tzinfo=dt.timezone.utc)
        waf_ev = SecurityEvent(
            event_id="ev-waf", timestamp=ts, log_source=LogSourceType.WAF, vendor="cloudflare",
            event_type="waf_block", action="block", outcome="blocked", severity=Severity.MEDIUM,
            actor_id="ext_1", actor_category=ActorCategory.EXTERNAL_ATTACKER,
            username="anonymous", src_ip="198.51.100.77", dst_ip="203.0.113.1",
            dst_component="edge_waf", hostname="edge_waf-01",
        )
        col_id = summary["collector_agent"]["id"]
        sent_b, failed, errs = sink_os.send_batch([waf_ev])
        assert sent_b > 0 and failed == 0 and errs == []
        deadline = time.monotonic() + 2.0
        matched = False
        while time.monotonic() < deadline:
            with mgr._lock:
                if any(aid == col_id and b"1:/var/log/collector/edge_waf-01/nginx-access.log:" in body for aid, _, _, body in mgr.received):
                    matched = True
                    break
            time.sleep(0.05)
        assert matched, f"Expected WAF event routed via collector {col_id} with device-preserving location"
        sink_os.close()

        sink_all = WazuhAgentFleetSink(
            "127.0.0.1",
            port=mgr.remoted_port,
            auth_port=mgr.auth_port,
            max_agents=0,
            agent_scope="all_assets",
            enrollment_sync_delay=0.0,
            keystore_dir=tmp_path / "ks_all",
        )
        assert sink_all.provision_hosts(hosts) == 29
        all_names = {a["name"] for a in sink_all.agent_summary()["agents"]}
        assert "edge_waf-01" in all_names and "prod_s3-01" in all_names
        assert "secops_siem-01" not in all_names
        assert COLLECTOR_AGENT_NAME not in all_names
        sink_all.close()

        strat_hosts = [
            {"component_id": "edge_waf", "instance_id": "edge_waf-01", "ip": "203.0.113.1", "type": "waf"},
            {"component_id": "web_01", "instance_id": "web_01-01", "ip": "10.10.1.10", "type": "web_app"},
            {"component_id": "endpoint", "instance_id": "WKSTN-FIN-01", "ip": "10.20.30.11", "type": "endpoint:windows", "department": "Finance"},
            {"component_id": "endpoint", "instance_id": "WKSTN-FIN-02", "ip": "10.20.30.12", "type": "endpoint:windows", "department": "Finance"},
            {"component_id": "endpoint", "instance_id": "WKSTN-FIN-03", "ip": "10.20.30.13", "type": "endpoint:windows", "department": "Finance"},
            {"component_id": "endpoint", "instance_id": "MBP-DEV-01", "ip": "10.20.20.11", "type": "endpoint:macos", "department": "BackendEng"},
            {"component_id": "endpoint", "instance_id": "MBP-DEV-02", "ip": "10.20.20.12", "type": "endpoint:macos", "department": "BackendEng"},
            {"component_id": "endpoint", "instance_id": "LNX-OPS-01", "ip": "10.20.40.11", "type": "endpoint:linux", "department": "Operations"},
        ]
        sink_strat = WazuhAgentFleetSink(
            "127.0.0.1",
            port=mgr.remoted_port,
            auth_port=mgr.auth_port,
            max_agents=5,
            agent_scope="os_hosts",
            enrollment_sync_delay=0.0,
            keystore_dir=tmp_path / "ks_strat",
        )
        assert sink_strat.provision_hosts(strat_hosts) == 5
        st_sum = sink_strat.agent_summary()
        st_depts = {a["department"] for a in st_sum["agents"] if a["department"]}
        assert st_depts == {"Finance", "BackendEng", "Operations"}
        assert all(a["subnet"] for a in st_sum["agents"] if a["department"])

        unseen_mac_ev = SecurityEvent(
            event_id="ev-mac-fb", timestamp=ts, log_source=LogSourceType.EDR_PROCESS, vendor="crowdstrike",
            event_type="proc_create", action="exec", outcome="success", severity=Severity.INFO,
            actor_id="dev_x", actor_category=ActorCategory.INTERNAL_DEVELOPER,
            username="dev.x", src_ip="10.20.20.99", dst_ip="10.20.20.99",
            dst_component="endpoint", hostname="MBP-UNSEEN-999", details={"os_type": "macos"},
        )
        routed = sink_strat._route_event(unseen_mac_ev)
        assert routed is not None and routed.creds.os_profile == "macos"
        sink_strat.close()
    finally:
        mgr.stop()


def test_managed_paas_agentless_and_wazuh_reset_storage_purge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import httpx

    from archsim.siem.wazuh_agent import (
        classify_wazuh_collection_role,
        get_wazuh_storage_stats,
        purge_wazuh_logs,
        reset_wazuh_manager_agents,
    )

    assert classify_wazuh_collection_role("database", "aws_rds") == "agentless_collector"
    assert classify_wazuh_collection_role("database", "postgresql") == "wazuh_agent"
    assert classify_wazuh_collection_role("cicd", "github_actions") == "agentless_collector"
    assert classify_wazuh_collection_role("cicd", "jenkins") == "wazuh_agent"
    assert classify_wazuh_collection_role("data_warehouse", "snowflake") == "agentless_collector"
    assert classify_wazuh_collection_role("cache", "aws_elasticache") == "agentless_collector"

    ks_dir = tmp_path / "ks_clean"
    ks = WazuhKeyStore("127.0.0.1", 1515, base_dir=ks_dir)
    ks.put(WazuhAgentCredentials(agent_id="196", name="prod_eks-01", ip="any", raw_key="a" * 64))
    ks.save()
    assert ks.path.is_file()

    calls: list[tuple[str, str]] = []

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        path = request.url.path
        if path == "/security/user/authenticate":
            return httpx.Response(200, text="mock-jwt-token")
        if path == "/agents" and request.method == "DELETE":
            return httpx.Response(200, json={"data": {"affected_items": ["196", "197"]}})
        if path == "/manager/restart" and request.method == "PUT":
            return httpx.Response(200, json={"data": {"affected_items": ["manager"]}})
        if path.startswith("/_cat/indices/wazuh-"):
            return httpx.Response(
                200,
                json=[
                    {"index": "wazuh-alerts-4.x-2026.12.28", "docs.count": "1000", "store.size": "10485760", "health": "green"},
                    {"index": "wazuh-monitoring-2026.53w", "docs.count": "200", "store.size": "1048576", "health": "green"},
                ],
            )
        if request.method == "DELETE" and path.startswith("/wazuh-"):
            return httpx.Response(200, json={"acknowledged": True})
        return httpx.Response(404)

    real_client_cls = httpx.Client
    transport = httpx.MockTransport(_mock_handler)
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda *args, **kwargs: real_client_cls(transport=transport, **{k: v for k, v in kwargs.items() if k != "transport"}),
    )

    stats = get_wazuh_storage_stats("127.0.0.1", indexer_password="secret", keystore_dir=ks_dir)
    assert stats["alerts_docs"] == 1000
    assert stats["monitoring_docs"] == 200
    assert stats["total_wazuh_mb"] == 11.0
    assert stats["local_keystore_files"] == 1

    purged = purge_wazuh_logs("127.0.0.1", indexer_password="secret", purge_alerts=True, purge_monitoring=True, purge_archives=True, keystore_dir=ks_dir)
    assert "wazuh-alerts-*" in purged["deleted_patterns"]
    assert "wazuh-monitoring-*" in purged["deleted_patterns"]
    assert purged["freed_mb_estimate"] == 11.0
    assert not any(".kibana" in url or ".opendistro_security" in url for _, url in calls)

    reset_res = reset_wazuh_manager_agents(
        "127.0.0.1",
        api_password="api-secret",
        restart_manager=True,
        wait_ready_seconds=0.0,
        keystore_dir=ks_dir,
    )
    assert reset_res["deleted_agents"] == 2
    assert reset_res["cleared_keystore"] is True
    assert reset_res["restarted_manager"] is True
    assert not ks.path.is_file()

    client = TestClient(app_mod.app)
    r_st = client.post("/api/v1/live/wazuh/storage", json={"host": "127.0.0.1", "indexer_password": "secret"})
    assert r_st.status_code == 200 and r_st.json()["alerts_docs"] == 1000
    r_cl = client.post(
        "/api/v1/live/wazuh/cleanup",
        json={
            "host": "127.0.0.1",
            "indexer_password": "secret",
            "api_password": "api-secret",
            "purge_alerts": True,
            "purge_monitoring": True,
            "reset_agents": True,
            "restart_manager": False,
        },
    )
    assert r_cl.status_code == 200 and r_cl.json()["logs"]["freed_mb_estimate"] == 11.0 and r_cl.json()["agents"]["deleted_agents"] == 2


def test_wazuh_modules_syscollector_sca_fim_schemas() -> None:
    from archsim.siem.wazuh_modules import (
        build_fim_event_from_security_event,
        build_fim_scan_messages,
        build_sca_messages,
        build_syscollector_messages,
    )

    host_meta = {
        "component_id": "web_01",
        "instance_id": "web_01-01",
        "type": "web_app",
        "ip": "10.10.1.5",
        "exposure": "public",
        "ports": [8443, 443],
        "vulnerabilities": ["CVE-2021-44228", "CVE-2024-6387"],
        "metadata": {"imds_v1": True, "mfa_enforced": False, "ssh_password_auth": True},
    }

    sc_msgs = build_syscollector_messages(host_meta, "linux", "10.10.1.5", "web_01-01", now_epoch=1700000000)
    assert sc_msgs
    tables: set[str] = set()
    pkg_versions: dict[str, str] = {}
    ports_seen: set[int] = set()
    for raw in sc_msgs:
        txt = raw.decode("utf-8")
        assert txt.startswith("d:syscollector:")
        obj = json.loads(txt[len("d:syscollector:") :])
        assert obj["operation"] == "INSERTED"
        assert obj["type"].startswith("dbsync_")
        tables.add(obj["type"])
        data = obj["data"]
        assert isinstance(data.get("checksum"), str) and len(data["checksum"]) == 40
        if obj["type"] == "dbsync_packages":
            pkg_versions[data["name"]] = data["version"]
            assert data["format"] == "deb"
            assert len(data["item_id"]) == 40
        elif obj["type"] == "dbsync_ports":
            ports_seen.add(int(data["local_port"]))
        elif obj["type"] == "dbsync_network_address":
            assert data["proto"] == 0 and data["address"] == "10.10.1.5"

    assert tables == {
        "dbsync_osinfo",
        "dbsync_hwinfo",
        "dbsync_network_iface",
        "dbsync_network_address",
        "dbsync_ports",
        "dbsync_packages",
        "dbsync_processes",
    }
    assert pkg_versions.get("log4j-core") == "2.14.1"
    assert pkg_versions.get("openssh-server") == "1:8.9p1-3ubuntu0.6"
    assert 8443 in ports_seen and 443 in ports_seen

    sca_vuln = build_sca_messages(host_meta, "linux", "web_01-01", now_epoch=1700000000)
    sca_hard = build_sca_messages(
        {"component_id": "app_ok", "instance_id": "app_ok-01", "type": "web_app", "exposure": "internal", "vulnerabilities": [], "metadata": {}},
        "windows",
        "app_ok-01",
        now_epoch=1700000000,
    )
    assert len(sca_vuln) == 7
    checks_v = [json.loads(m.decode()[6:]) for m in sca_vuln[:-1]]
    sum_v = json.loads(sca_vuln[-1].decode()[6:])
    sum_h = json.loads(sca_hard[-1].decode()[6:])
    assert sum_v["type"] == "summary" and sum_v["scan_id"] > 0
    assert all(c["type"] == "check" and c["id"] > 0 and c["check"]["id"] > 0 for c in checks_v)
    assert sum_v["failed"] >= 4
    assert sum_v["score"] < sum_h["score"]
    assert sum_h["policy_id"] == "cis_win11_enterprise" and sum_h["score"] == 100

    scan_msgs = build_fim_scan_messages(now_epoch=1700000000)
    assert len(scan_msgs) == 2
    assert json.loads(scan_msgs[0].decode()[len("8:syscheck:") :])["type"] == "scan_start"
    assert json.loads(scan_msgs[1].decode()[len("8:syscheck:") :])["type"] == "scan_end"

    ts = dt.datetime(2026, 12, 29, 10, 0, tzinfo=dt.timezone.utc)
    rw_ev = SecurityEvent(
        event_id="ev-fim-rw",
        timestamp=ts,
        log_source=LogSourceType.EDR_FILE,
        vendor="crowdstrike",
        event_type="ransomware_mass_encrypt",
        action="file_modify",
        outcome="alert",
        severity=Severity.CRITICAL,
        actor_id="insider_threat_alice",
        actor_category=ActorCategory.INSIDER_THREAT,
        username="insider_threat_alice",
        src_ip="10.20.1.5",
        dst_ip="10.20.1.5",
        dst_component="endpoint",
        hostname="WS-FIN-01",
        details={"file_path": "C:\\Shared\\q4.xlsx.locked"},
    )
    fim_raw = build_fim_event_from_security_event(rw_ev, os_profile="windows", strip_labels=True)
    assert fim_raw is not None
    fim_txt = fim_raw.decode("utf-8")
    assert fim_txt.startswith("8:syscheck:")
    fim_obj = json.loads(fim_txt[len("8:syscheck:") :])
    assert fim_obj["type"] == "event"
    fdata = fim_obj["data"]
    assert fdata["path"] == "C:\\Shared\\q4.xlsx.locked"
    assert fdata["mode"] == "realtime" and fdata["type"] == "modified"
    assert "hash_md5" in fdata["attributes"] and "hash_sha1" in fdata["attributes"] and "hash_sha256" in fdata["attributes"]
    assert "old_attributes" in fdata and "changed_attributes" in fdata
    assert not has_leak_marker(fdata["attributes"]["user_name"])

    webshell_ev = rw_ev.model_copy(
        update={
            "event_id": "ev-fim-ws",
            "log_source": LogSourceType.HTTP_ACCESS,
            "event_type": "webshell_upload",
            "action": "create",
            "details": {},
        }
    )
    ws_raw = build_fim_event_from_security_event(webshell_ev, os_profile="linux", strip_labels=True)
    assert ws_raw is not None
    ws_data = json.loads(ws_raw.decode()[len("8:syscheck:") :])["data"]
    assert ws_data["type"] == "added" and ws_data["path"].endswith("shell.php")

    benign_http_ev = rw_ev.model_copy(
        update={
            "event_id": "ev-http-ok",
            "log_source": LogSourceType.HTTP_ACCESS,
            "event_type": "http_request",
            "action": "GET",
            "details": {"uri": "/healthz"},
        }
    )
    assert build_fim_event_from_security_event(benign_http_ev, os_profile="linux") is None

    passive_fim_scan = rw_ev.model_copy(
        update={
            "event_id": "ev-fim-passive-scan",
            "log_source": LogSourceType.EDR_FILE,
            "event_type": "fim_syscheck_scan",
            "action": "file_read",
            "outcome": "success",
            "severity": Severity.INFO,
            "details": {"file_path": "/etc/passwd"},
        }
    )
    assert build_fim_event_from_security_event(passive_fim_scan, os_profile="linux") is None

    benign_doc_edit = rw_ev.model_copy(
        update={
            "event_id": "ev-fim-benign-doc",
            "log_source": LogSourceType.EDR_FILE,
            "event_type": "file_modify",
            "action": "write",
            "outcome": "success",
            "severity": Severity.INFO,
            "details": {"file_path": r"C:\Users\k.novak4\Documents\Patient_Schedule.xlsx"},
            "labels": {},
        }
    )
    assert build_fim_event_from_security_event(benign_doc_edit, os_profile="windows") is None

    etc_passwd_edit = rw_ev.model_copy(
        update={
            "event_id": "ev-fim-etc-passwd",
            "log_source": LogSourceType.EDR_FILE,
            "event_type": "file_modify",
            "action": "write",
            "outcome": "success",
            "severity": Severity.INFO,
            "details": {"file_path": "/etc/passwd"},
            "labels": {},
        }
    )
    assert build_fim_event_from_security_event(etc_passwd_edit, os_profile="linux") is not None


def test_wazuh_fleet_sink_deep_modules_on_and_off(tmp_path: Path) -> None:
    cert_path, key_path = _write_self_signed_cert(tmp_path)
    mgr = _MockWazuhManager(cert_path, key_path)
    hosts = [
        {
            "component_id": "web_01",
            "instance_id": "web_01-01",
            "ip": "10.10.1.10",
            "fqdn": "web_01-01.internal",
            "type": "web_app",
            "vulnerabilities": ["CVE-2021-44228"],
            "ports": [443, 8443],
            "metadata": {"imds_v1": True},
        },
        {
            "component_id": "edge_waf",
            "instance_id": "edge_waf-01",
            "ip": "10.0.0.5",
            "fqdn": "waf.internal",
            "type": "waf",
        },
    ]
    ts = dt.datetime(2026, 12, 29, 10, 5, tzinfo=dt.timezone.utc)
    fim_ev = SecurityEvent(
        event_id="ev-mod-fim-1",
        timestamp=ts,
        log_source=LogSourceType.EDR_FILE,
        vendor="crowdstrike",
        event_type="ransomware_file_encrypt",
        action="file_modify",
        outcome="alert",
        severity=Severity.CRITICAL,
        actor_id="ext_1",
        actor_category=ActorCategory.COMPROMISED_ENDPOINT,
        username="bob",
        src_ip="10.10.1.10",
        dst_ip="10.10.1.10",
        dst_component="web_01",
        hostname="web_01-01",
        details={"file_path": "/etc/passwd"},
    )
    try:
        sink_on = WazuhAgentFleetSink(
            manager_host="127.0.0.1",
            port=mgr.remoted_port,
            auth_port=mgr.auth_port,
            agent_scope="os_hosts",
            enrollment_sync_delay=0.0,
            keepalive_interval=60.0,
            enable_agent_modules=True,
            keystore_dir=tmp_path / "ks_mod_on",
        )
        assert sink_on.provision_hosts(hosts) == 2
        on_summary = sink_on.agent_summary()
        col_id = on_summary["collector_agent"]["id"]
        os_id = next(a["id"] for a in on_summary["agents"] if a["name"] == "web_01-01")
        assert on_summary["agent_modules_enabled"] is True
        assert on_summary["syscollector_synced_agents"] == 1
        assert on_summary["sca_synced_agents"] == 1

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            with mgr._lock:
                os_msgs = [b for aid, _, _, b in mgr.received if aid == os_id]
            if any(b.startswith(b"d:syscollector:") for b in os_msgs) and any(b.startswith(b"p:sca:") for b in os_msgs) and any(b.startswith(b"8:syscheck:") for b in os_msgs):
                break
            time.sleep(0.05)

        _, failed, errs = sink_on.send_batch([fim_ev])
        assert failed == 0 and not errs
        assert sink_on.agent_summary()["fim_events_sent"] == 1

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            with mgr._lock:
                os_msgs = [b for aid, _, _, b in mgr.received if aid == os_id]
                col_msgs = [b for aid, _, _, b in mgr.received if aid == col_id]
            if any(b.startswith(b'8:syscheck:{"type": "event"') for b in os_msgs):
                break
            time.sleep(0.05)

        assert any(b.startswith(b"d:syscollector:") for b in os_msgs)
        assert any(b.startswith(b"p:sca:") for b in os_msgs)
        assert any(b.startswith(b'8:syscheck:{"type": "event"') for b in os_msgs)
        assert not any(b.startswith((b"d:syscollector:", b"p:sca:", b"8:syscheck:")) for b in col_msgs)
        sink_on.close()

        with mgr._lock:
            mgr.received.clear()
        sink_off = WazuhAgentFleetSink(
            manager_host="127.0.0.1",
            port=mgr.remoted_port,
            auth_port=mgr.auth_port,
            agent_scope="os_hosts",
            enrollment_sync_delay=0.0,
            keepalive_interval=60.0,
            enable_agent_modules=False,
            keystore_dir=tmp_path / "ks_mod_off",
        )
        assert sink_off.provision_hosts(hosts) == 2
        _, failed2, _ = sink_off.send_batch([fim_ev])
        assert failed2 == 0
        off_summary = sink_off.agent_summary()
        assert off_summary["agent_modules_enabled"] is False
        assert off_summary["syscollector_synced_agents"] == 0
        assert off_summary["sca_synced_agents"] == 0
        assert off_summary["fim_events_sent"] == 0
        time.sleep(0.2)
        with mgr._lock:
            all_off_msgs = [b for _, _, _, b in mgr.received]
        assert not any(b.startswith((b"d:syscollector:", b"p:sca:", b"8:syscheck:")) for b in all_off_msgs)
        sink_off.close()
    finally:
        mgr.stop()


def test_wazuh_fleet_sink_coalesced_tcp_batch_order(tmp_path: Path) -> None:
    cert_path, key_path = _write_self_signed_cert(tmp_path)
    mgr = _MockWazuhManager(cert_path, key_path)
    try:
        sink = WazuhAgentFleetSink(
            manager_host="127.0.0.1",
            port=mgr.remoted_port,
            auth_port=mgr.auth_port,
            agent_scope="os_hosts",
            enrollment_sync_delay=0.0,
            keepalive_interval=60.0,
            enable_agent_modules=False,
            keystore_dir=tmp_path / "ks_batch",
        )
        hosts = [
            {
                "component_id": "web_01",
                "instance_id": "web_01-01",
                "ip": "10.10.1.10",
                "fqdn": "web_01-01.internal",
                "type": "web_app",
            }
        ]
        assert sink.provision_hosts(hosts) == 1
        ts = dt.datetime(2026, 12, 29, 10, 10, tzinfo=dt.timezone.utc)
        events = [
            SecurityEvent(
                event_id=f"ev-batch-{i}",
                timestamp=ts,
                log_source=LogSourceType.HTTP_ACCESS,
                vendor="nginx",
                event_type="http_request",
                action="GET",
                outcome="success",
                severity=Severity.INFO,
                actor_id="cust_1",
                actor_category=ActorCategory.EXTERNAL_CUSTOMER,
                username="anonymous",
                src_ip="203.0.113.10",
                dst_ip="10.10.1.10",
                dst_component="web_01",
                hostname="web_01-01",
                details={"uri_path": f"/items/{i}", "status_code": 200, "http_method": "GET"},
            )
            for i in range(50)
        ]
        sent_bytes, failed, errs = sink.send_batch(events)
        assert sent_bytes > 0 and failed == 0 and not errs

        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            with mgr._lock:
                http_msgs = [
                    (g, loc, b)
                    for _, g, loc, b in mgr.received
                    if b.startswith(b"1:/var/log/nginx/access.log:") and b"/items/" in b
                ]
            if len(http_msgs) >= 50:
                break
            time.sleep(0.05)

        assert len(http_msgs) == 50
        with mgr._lock:
            ids_msgs = [b for _, _, _, b in mgr.received if b.startswith(b"1:/var/log/suricata/eve.json:")]
        assert len(ids_msgs) == 50
        counters = [(g, loc) for g, loc, _ in http_msgs]
        assert counters == sorted(counters)
        assert len(set(counters)) == 50
        sink.close()
    finally:
        mgr.stop()


def test_enroll_agent_authd_formats_duplicate_error_cleanly(tmp_path: Path) -> None:
    cert_path, key_path = _write_self_signed_cert(tmp_path)
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.listen(1)
    auth_port = srv_sock.getsockname()[1]

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert_path), str(key_path))

    def _serve() -> None:
        conn, _ = srv_sock.accept()
        with ctx.wrap_socket(conn, server_side=True) as tls:
            tls.recv(4096)
            tls.sendall(b"ERROR: Duplicate agent name: prod_eks-01\nERROR: Unable to add agent\n")

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        with pytest.raises(SinkError) as exc_info:
            enroll_wazuh_agent("127.0.0.1", auth_port, agent_name="prod_eks-01", verify_tls=False, timeout=5.0)
        msg = str(exc_info.value)
        assert "ERROR: Duplicate agent name: prod_eks-01 / ERROR: Unable to add agent" in msg
        assert "reset_before_start" in msg
    finally:
        srv_sock.close()
        t.join(timeout=2.0)


def test_wazuh_gap5_os_profiles_deltas_vuln_baseline_and_rule_100518() -> None:
    import xml.etree.ElementTree as ET

    from archsim.siem.wazuh_modules import (
        CVE_PACKAGE_MAP,
        build_sca_messages,
        build_syscollector_delta_from_security_event,
        build_syscollector_messages,
        build_vulnerability_baseline_events,
    )

    assert len(CVE_PACKAGE_MAP) >= 24

    # 1. OS-accurate macOS & Linux workstation profiles (no Windows paths!)
    mac_msgs = build_syscollector_messages(
        {"component_id": "ws_mac", "type": "endpoint:macos", "vulnerabilities": []},
        "macos",
        "10.20.1.8",
        "MBP-01",
        now_epoch=1700000000,
    )
    mac_text = b"\n".join(mac_msgs).decode("utf-8")
    assert "explorer.exe" not in mac_text and "C:\\" not in mac_text
    assert "launchd" in mac_text and "Safari" in mac_text

    lin_msgs = build_syscollector_messages(
        {"component_id": "ws_lin", "type": "endpoint:linux", "vulnerabilities": []},
        "linux",
        "10.20.1.9",
        "UBU-01",
        now_epoch=1700000000,
    )
    lin_text = b"\n".join(lin_msgs).decode("utf-8")
    assert "explorer.exe" not in lin_text and "C:\\" not in lin_text
    assert "falcon-sensor" in lin_text and "firefox" in lin_text

    # 2. Dedicated firewall, bastion, and cache profiles + role-specific SCA check 10007
    for role, expected_proc in (("firewall", "charon"), ("bastion", "fail2ban-server"), ("cache", "redis-server")):
        msgs = build_syscollector_messages(
            {"component_id": f"c_{role}", "type": role, "exposure": "internal", "vulnerabilities": []},
            "linux",
            "10.30.0.5",
            f"host-{role}",
            now_epoch=1700000000,
        )
        assert expected_proc in b"\n".join(msgs).decode("utf-8")
        sca_msgs = build_sca_messages(
            {"component_id": f"c_{role}", "type": role, "exposure": "public" if role == "cache" else "internal", "vulnerabilities": ["imds_v1", "mfa_disabled", "ssh_password_auth"]},
            "linux",
            f"host-{role}",
            now_epoch=1700000000,
        )
        checks = [json.loads(m.decode("utf-8")[6:]) for m in sca_msgs[:-1]]
        check_ids = {c["check"]["id"]: c["check"]["result"] for c in checks}
        assert 10007 in check_ids
        assert check_ids[10001] == "failed"
        assert check_ids[10002] == "failed"
        assert check_ids[10003] == "failed"

    # 3. Live Syscollector deltas: emit on malicious/high, skip benign low, strip leaks
    ts = dt.datetime(2026, 12, 31, 12, 0, tzinfo=dt.timezone.utc)
    benign_ev = SecurityEvent(
        event_id="ev-sc-ok",
        timestamp=ts,
        log_source=LogSourceType.EDR_PROCESS,
        vendor="crowdstrike",
        event_type="normal_cmd",
        action="exec",
        outcome="success",
        severity=Severity.LOW,
        actor_id="emp_1",
        actor_category=ActorCategory.INTERNAL_EMPLOYEE,
        username="j.kim",
        src_ip="10.20.1.5",
        dst_ip="10.20.1.5",
        dst_component="ws",
        details={"process_name": "notepad.exe"},
    )
    assert build_syscollector_delta_from_security_event(benign_ev) == []

    atk_proc = benign_ev.model_copy(
        update={
            "event_id": "ev-sc-atk",
            "event_type": "c2_reverse_shell",
            "severity": Severity.CRITICAL,
            "actor_id": "threat_actor_99",
            "username": "attacker_root",
            "log_source": LogSourceType.EDR_PROCESS,
            "dst_ip": "198.51.100.77",
            "details": {"process_name": "powershell.exe", "command_line": "powershell -enc AAA", "parent_pid": 888, "dst_port": 4444},
            "labels": {"is_malicious": True},
        }
    )
    deltas = build_syscollector_delta_from_security_event(atk_proc, os_profile="windows", virtual_ip="10.20.1.5", agent_name="WS-01", strip_labels=True)
    assert len(deltas) == 2
    delta_txt = b"\n".join(deltas).decode("utf-8")
    assert "dbsync_processes" in delta_txt and "dbsync_ports" in delta_txt
    assert '"ppid": 888' in delta_txt and '"remote_port": 4444' in delta_txt
    assert not has_leak_marker(delta_txt)

    # 4. Vulnerability baseline JSON frames & rule 100518 XML check
    vuln_frames = build_vulnerability_baseline_events(
        {"component_id": "edge_fw", "vulnerabilities": ["CVE-2024-3400", "CVE-2023-27997"], "ip": "10.0.0.2"},
        "linux",
        "10.0.0.2",
        "edge_fw-01",
        now_epoch=1700000000,
    )
    assert len(vuln_frames) == 2
    v0 = json.loads(vuln_frames[0].decode("utf-8").split("vuln_scan.json:", 1)[1])
    assert v0["log_source"] == "vuln_scan" and v0["severity"] == "critical" and v0["cve"] == "CVE-2023-27997"

    rules_xml = Path(__file__).resolve().parent.parent / "labs" / "wazuh" / "archsim_rules.xml"
    root = ET.fromstring(rules_xml.read_text(encoding="utf-8"))
    r100518 = root.find("rule[@id='100518']")
    assert r100518 is not None and r100518.attrib["level"] == "10"
    assert (r100518.find("field[@name='log_source']") is not None)
