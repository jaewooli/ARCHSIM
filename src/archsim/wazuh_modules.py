"""Wazuh 4.9.2 Agent Deep Modules: Syscollector (DBSync), SCA (CIS), and FIM (Syscheck).

Encodes exact wire formats verified against ``wazuh/wazuh v4.9.2``:
- ``src/headers/mq_op.h`` (``SYSCOLLECTOR_MQ='d'``, ``SYSCHECK_MQ='8'``, ``SCA_MQ='p'``)
- ``src/analysisd/decoders/syscollector.c`` (``decode_dbsync``)
- ``src/analysisd/decoders/syscheck.c`` (``decode_fim_event`` / ``fim_process_alert``)
- ``src/analysisd/decoders/security_configuration_assessment.c`` (``HandleCheckEvent`` / summary)
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from archsim.guardrails import sanitize_actor_identity, sanitize_event_details
from archsim.models import LogSourceType, SecurityEvent

# Common CVE -> vulnerable package tuple: (name, version, vendor, groups, description, location)
CVE_PACKAGE_MAP: dict[str, tuple[str, str, str, str, str, str]] = {
    "CVE-2021-44228": (
        "log4j-core",
        "2.14.1",
        "Apache Software Foundation",
        "java",
        "Apache Log4j2 Core Logging Library (vulnerable Log4Shell)",
        "/opt/app/lib/log4j-core-2.14.1.jar",
    ),
    "CVE-2024-6387": (
        "openssh-server",
        "1:8.9p1-3ubuntu0.6",
        "Ubuntu Developers",
        "net",
        "Secure shell (SSH) server (regreSSHion)",
        "/usr/sbin/sshd",
    ),
    "CVE-2023-44487": (
        "nginx",
        "1.18.0-6ubuntu14.3",
        "Ubuntu Developers",
        "httpd",
        "High performance HTTP and reverse proxy server (HTTP/2 Rapid Reset)",
        "/usr/sbin/nginx",
    ),
    "CVE-2023-38545": (
        "curl",
        "7.81.0-1ubuntu1.13",
        "Ubuntu Developers",
        "web",
        "Command line tool for transferring data with URL syntax",
        "/usr/bin/curl",
    ),
    "CVE-2024-3094": (
        "xz-utils",
        "5.6.0-1",
        "Debian",
        "utils",
        "XZ-format compression utilities (backdoor version)",
        "/usr/bin/xz",
    ),
    "CVE-2022-0778": (
        "openssl",
        "3.0.2-0ubuntu1",
        "Ubuntu Developers",
        "utils",
        "Secure Sockets Layer toolkit",
        "/usr/bin/openssl",
    ),
    "CVE-2021-41773": (
        "apache2",
        "2.4.49-1",
        "Apache Software Foundation",
        "httpd",
        "Apache HTTP Server (path traversal)",
        "/usr/sbin/apache2",
    ),
    "CVE-2024-21626": (
        "runc",
        "1.1.11-1",
        "Open Container Initiative",
        "admin",
        "CLI tool for spawning and running containers (leaky vessels)",
        "/usr/bin/runc",
    ),
    "CVE-2023-22515": (
        "confluence",
        "8.5.1",
        "Atlassian",
        "web",
        "Atlassian Confluence Data Center and Server",
        "/opt/atlassian/confluence",
    ),
}

_ROLE_PACKAGES: dict[str, tuple[tuple[str, str, str, str, str, str], ...]] = {
    "web_app": (
        ("nginx", "1.24.0-1ubuntu1", "Ubuntu Developers", "httpd", "HTTP and reverse proxy server", "/usr/sbin/nginx"),
        ("python3", "3.10.12-1~22.04.3", "Ubuntu Developers", "python", "Interactive high-level object-oriented language", "/usr/bin/python3"),
        ("openssl", "3.0.2-0ubuntu1.16", "Ubuntu Developers", "utils", "Secure Sockets Layer toolkit", "/usr/bin/openssl"),
    ),
    "microservice": (
        ("python3", "3.11.9-1", "Python Software Foundation", "python", "Python runtime", "/usr/bin/python3"),
        ("containerd", "1.7.15-1", "CNCF", "admin", "Container runtime daemon", "/usr/bin/containerd"),
        ("curl", "7.81.0-1ubuntu1.16", "Ubuntu Developers", "web", "URL transfer tool", "/usr/bin/curl"),
    ),
    "database": (
        ("postgresql-15", "15.7-1.pgdg22.04+1", "PostgreSQL Global Development Group", "database", "Object-relational SQL database", "/usr/lib/postgresql/15/bin/postgres"),
        ("openssl", "3.0.2-0ubuntu1.16", "Ubuntu Developers", "utils", "Secure Sockets Layer toolkit", "/usr/bin/openssl"),
    ),
    "data_warehouse": (
        ("postgresql-client", "15.7-1", "PostgreSQL Global Development Group", "database", "PostgreSQL client utilities", "/usr/bin/psql"),
        ("python3", "3.10.12-1~22.04.3", "Ubuntu Developers", "python", "Data pipeline runtime", "/usr/bin/python3"),
    ),
    "cache": (
        ("redis-server", "5:7.0.15-1", "Redis Ltd.", "database", "In-memory key-value data store", "/usr/bin/redis-server"),
        ("openssl", "3.0.2-0ubuntu1.16", "Ubuntu Developers", "utils", "Secure Sockets Layer toolkit", "/usr/bin/openssl"),
    ),
    "kubernetes": (
        ("kubelet", "1.29.4-1.1", "Kubernetes", "admin", "Kubernetes node agent", "/usr/bin/kubelet"),
        ("containerd", "1.7.15-1", "CNCF", "admin", "Container runtime daemon", "/usr/bin/containerd"),
        ("runc", "1.1.12-1", "Open Container Initiative", "admin", "OCI container runtime", "/usr/bin/runc"),
    ),
    "bastion": (
        ("openssh-server", "1:8.9p1-3ubuntu0.10", "Ubuntu Developers", "net", "Secure shell (SSH) server", "/usr/sbin/sshd"),
        ("fail2ban", "0.11.2-6", "Ubuntu Developers", "net", "Intrusion prevention framework", "/usr/bin/fail2ban-server"),
    ),
    "active_directory": (
        ("Windows-AD-DS", "10.0.20348.2461", "Microsoft Corporation", "directory", "Active Directory Domain Services", "C:\\Windows\\NTDS"),
        ("OpenSSL-Win64", "3.0.13", "OpenSSL Project", "utils", "TLS cryptographic library", "C:\\Program Files\\OpenSSL"),
        ("PowerShell", "7.4.2", "Microsoft Corporation", "shells", "Automation and scripting shell", "C:\\Program Files\\PowerShell\\7\\pwsh.exe"),
    ),
    "cicd": (
        ("jenkins", "2.452.1", "Jenkins Project", "devel", "CI/CD automation server", "/usr/share/java/jenkins.war"),
        ("git", "1:2.34.1-1ubuntu1.11", "Ubuntu Developers", "vcs", "Distributed version control system", "/usr/bin/git"),
        ("docker-ce", "5:26.1.3-1", "Docker Inc.", "admin", "Container engine", "/usr/bin/dockerd"),
    ),
    "workstation": (
        ("Google Chrome", "126.0.6478.127", "Google LLC", "browser", "Web browser", "C:\\Program Files\\Google\\Chrome\\Application"),
        ("Microsoft 365 Apps", "16.0.17726.20126", "Microsoft Corporation", "office", "Productivity suite", "C:\\Program Files\\Microsoft Office"),
        ("CrowdStrike Falcon Sensor", "7.14.18408", "CrowdStrike Inc.", "security", "EDR endpoint agent", "C:\\Program Files\\CrowdStrike"),
    ),
    "vm_server": (
        ("openssh-server", "1:8.9p1-3ubuntu0.10", "Ubuntu Developers", "net", "Secure shell (SSH) server", "/usr/sbin/sshd"),
        ("systemd", "249.11-0ubuntu3.12", "Ubuntu Developers", "admin", "System and service manager", "/lib/systemd/systemd"),
        ("openssl", "3.0.2-0ubuntu1.16", "Ubuntu Developers", "utils", "Secure Sockets Layer toolkit", "/usr/bin/openssl"),
    ),
}

_ROLE_DEFAULT_PORTS: dict[str, tuple[tuple[int, str, str, int], ...]] = {
    "web_app": ((443, "tcp", "nginx", 1040), (80, "tcp", "nginx", 1040), (22, "tcp", "sshd", 612)),
    "microservice": ((8080, "tcp", "python3", 1210), (22, "tcp", "sshd", 612)),
    "database": ((5432, "tcp", "postgres", 1120), (22, "tcp", "sshd", 612)),
    "data_warehouse": ((5432, "tcp", "postgres", 1120), (22, "tcp", "sshd", 612)),
    "cache": ((6379, "tcp", "redis-server", 1080), (22, "tcp", "sshd", 612)),
    "kubernetes": ((10250, "tcp", "kubelet", 1015), (6443, "tcp", "kube-apiserver", 1018), (22, "tcp", "sshd", 612)),
    "bastion": ((22, "tcp", "sshd", 612),),
    "active_directory": ((389, "tcp", "lsass.exe", 704), (636, "tcp", "lsass.exe", 704), (445, "tcp", "System", 4), (3389, "tcp", "svchost.exe", 1180)),
    "cicd": ((8080, "tcp", "java", 1410), (22, "tcp", "sshd", 612)),
    "workstation": ((445, "tcp", "System", 4), (135, "tcp", "svchost.exe", 844)),
    "vm_server": ((22, "tcp", "sshd", 612),),
}

_ROLE_DEFAULT_PROCS: dict[str, tuple[tuple[int, int, str, str, str], ...]] = {
    "web_app": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        (1040, 1, "nginx", "nginx: master process /usr/sbin/nginx", "www-data"),
    ),
    "microservice": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        (1210, 1, "python3", "/usr/bin/python3 -m uvicorn app:main", "app"),
    ),
    "database": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        (1120, 1, "postgres", "/usr/lib/postgresql/15/bin/postgres -D /var/lib/postgresql/data", "postgres"),
    ),
    "kubernetes": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (980, 1, "containerd", "/usr/bin/containerd", "root"),
        (1015, 1, "kubelet", "/usr/bin/kubelet --bootstrap-kubeconfig=/etc/kubernetes/bootstrap-kubelet.conf", "root"),
    ),
    "active_directory": (
        (4, 0, "System", "System", "SYSTEM"),
        (704, 580, "lsass.exe", "C:\\Windows\\System32\\lsass.exe", "SYSTEM"),
        (1180, 704, "svchost.exe", "C:\\Windows\\System32\\svchost.exe -k TermService", "NETWORK SERVICE"),
    ),
    "workstation": (
        (4, 0, "System", "System", "SYSTEM"),
        (1024, 900, "explorer.exe", "C:\\Windows\\explorer.exe", "DOMAIN\\user"),
        (2048, 700, "CSFalconService.exe", "C:\\Program Files\\CrowdStrike\\CSFalconService.exe", "SYSTEM"),
    ),
    "cicd": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        (1410, 1, "java", "/usr/bin/java -jar /usr/share/java/jenkins.war", "jenkins"),
    ),
}

_FIM_TRIGGER_KEYWORDS = (
    "ransomware",
    "mass_encrypt",
    ".locked",
    "webshell",
    "file_write",
    "file_modify",
    "file_delete",
    "file_create",
    "authorized_keys",
    "/etc/passwd",
    "/etc/shadow",
    "sudoers",
    "crontab",
    "persistence",
    "binary_tamper",
    "startup_script",
)


def _sha1_hex(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8")).hexdigest()


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _md5_hex(text: str) -> str:
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def _format_scan_time(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y/%m/%d %H:%M:%S")


def _normalize_role(host_meta: Mapping[str, Any]) -> str:
    raw = str(host_meta.get("type") or "vm_server").strip().lower()
    if raw.startswith("endpoint:"):
        return "workstation"
    if raw in _ROLE_PACKAGES:
        return raw
    return "vm_server"


def _derive_broadcast(ip: str) -> str:
    parts = ip.strip().split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return f"{parts[0]}.{parts[1]}.{parts[2]}.255"
    return "10.30.0.255"


def _derive_mac(seed_text: str) -> str:
    digest = hashlib.sha256(seed_text.encode("utf-8")).digest()
    return ":".join(f"{b:02x}" for b in (0x02, digest[0], digest[1], digest[2], digest[3], digest[4]))


def _stable_positive_int(seed_text: str, modulo: int = 2_000_000_000) -> int:
    val = int(hashlib.sha256(seed_text.encode("utf-8")).hexdigest()[:8], 16) % modulo
    return max(1, val)


def _dbsync_msg(table_name: str, data: dict[str, Any]) -> bytes:
    payload = {
        "type": f"dbsync_{table_name}",
        "operation": "INSERTED",
        "data": data,
    }
    return f"d:syscollector:{json.dumps(payload, ensure_ascii=False)}".encode()


def build_syscollector_messages(
    host_meta: Mapping[str, Any],
    os_profile: str,
    virtual_ip: str,
    agent_name: str,
    *,
    now_epoch: int | None = None,
) -> list[bytes]:
    """Build Wazuh 4.9.2 Syscollector ``d:syscollector:`` DBSync messages for all 7 tables."""
    ts = int(time.time()) if now_epoch is None else int(now_epoch)
    scan_time = _format_scan_time(ts)
    os_low = (os_profile or "linux").strip().lower()
    role = _normalize_role(host_meta)
    ip_addr = (virtual_ip or str(host_meta.get("ip") or "10.30.0.10")).strip()
    is_win = "win" in os_low
    is_mac = "mac" in os_low or "darwin" in os_low

    msgs: list[bytes] = []

    # 1. dbsync_osinfo
    if is_win:
        os_ver = str(host_meta.get("os_version") or "10.0.22631.3737")
        os_data = {
            "scan_time": scan_time,
            "hostname": agent_name,
            "architecture": "x86_64",
            "os_name": "Microsoft Windows 11 Pro",
            "os_version": os_ver,
            "os_codename": "",
            "os_major": "10",
            "os_minor": "0",
            "os_patch": "0",
            "os_build": "22631.3737",
            "os_platform": "windows",
            "sysname": "Windows",
            "release": "10.0.22631",
            "version": os_ver,
            "os_release": "23H2",
            "os_display_version": "23H2",
            "checksum": _sha1_hex(f"osinfo:{agent_name}:{os_ver}"),
        }
    elif is_mac:
        os_data = {
            "scan_time": scan_time,
            "hostname": agent_name,
            "architecture": "arm64",
            "os_name": "macOS",
            "os_version": "14.5",
            "os_codename": "Sonoma",
            "os_major": "14",
            "os_minor": "5",
            "os_patch": "0",
            "os_build": "23F79",
            "os_platform": "darwin",
            "sysname": "Darwin",
            "release": "23.5.0",
            "version": "Darwin Kernel Version 23.5.0",
            "os_release": "14.5",
            "os_display_version": "14.5",
            "checksum": _sha1_hex(f"osinfo:{agent_name}:macos-14.5"),
        }
    else:
        os_data = {
            "scan_time": scan_time,
            "hostname": agent_name,
            "architecture": "x86_64",
            "os_name": "Ubuntu",
            "os_version": "22.04.4 LTS (Jammy Jellyfish)",
            "os_codename": "jammy",
            "os_major": "22",
            "os_minor": "04",
            "os_patch": "4",
            "os_build": "",
            "os_platform": "ubuntu",
            "sysname": "Linux",
            "release": "5.15.0-112-generic",
            "version": "#122-Ubuntu SMP",
            "os_release": "22.04",
            "os_display_version": "22.04.4 LTS",
            "checksum": _sha1_hex(f"osinfo:{agent_name}:ubuntu-22.04.4"),
        }
    msgs.append(_dbsync_msg("osinfo", os_data))

    # 2. dbsync_hwinfo
    h_num = _stable_positive_int(agent_name, 64)
    cores = 2 if role == "workstation" else (4 if role in ("web_app", "microservice", "cache") else 8)
    ram_total = cores * 4 * 1024 * 1024
    ram_usage = 32 + (h_num % 40)
    ram_free = int(ram_total * (100 - ram_usage) / 100)
    hw_data = {
        "scan_time": scan_time,
        "board_serial": f"ARCHSIM-{_sha1_hex(agent_name)[:10].upper()}",
        "cpu_name": "Apple M3 Pro" if is_mac else "Intel(R) Xeon(R) Platinum 8375C CPU @ 2.90GHz",
        "cpu_cores": cores,
        "cpu_mhz": 2900.0,
        "ram_total": ram_total,
        "ram_free": ram_free,
        "ram_usage": ram_usage,
        "checksum": _sha1_hex(f"hwinfo:{agent_name}:{cores}:{ram_total}"),
    }
    msgs.append(_dbsync_msg("hwinfo", hw_data))

    # 3. dbsync_network_iface
    iface_name = "Ethernet0" if is_win else ("en0" if is_mac else "eth0")
    mac_addr = _derive_mac(agent_name)
    iface_item = _sha1_hex(f"iface:{agent_name}:{iface_name}")
    iface_data = {
        "scan_time": scan_time,
        "name": iface_name,
        "adapter": "Microsoft Hyper-V Network Adapter" if is_win else ("Apple Built-in Ethernet" if is_mac else "virtio_net"),
        "type": "ethernet",
        "state": "up",
        "mtu": 1500,
        "mac": mac_addr,
        "tx_packets": 12000 + h_num * 17,
        "rx_packets": 15000 + h_num * 23,
        "tx_bytes": 4_500_000 + h_num * 4096,
        "rx_bytes": 6_200_000 + h_num * 8192,
        "tx_errors": 0,
        "rx_errors": 0,
        "tx_dropped": 0,
        "rx_dropped": 0,
        "checksum": _sha1_hex(f"iface-cs:{agent_name}:{mac_addr}"),
        "item_id": iface_item,
    }
    msgs.append(_dbsync_msg("network_iface", iface_data))

    # 4. dbsync_network_address
    addr_item = _sha1_hex(f"addr:{agent_name}:{iface_name}:{ip_addr}")
    addr_data = {
        "iface": iface_name,
        "proto": 0,  # WDB_NETADDR_IPV4
        "address": ip_addr,
        "netmask": "255.255.255.0",
        "broadcast": _derive_broadcast(ip_addr),
        "checksum": _sha1_hex(f"addr-cs:{agent_name}:{ip_addr}"),
        "item_id": addr_item,
    }
    msgs.append(_dbsync_msg("network_address", addr_data))

    # 5. dbsync_ports (merge explicit topology edge ports with role defaults)
    port_entries: dict[int, tuple[str, str, int]] = {}
    for p_num, proto, proc, pid in _ROLE_DEFAULT_PORTS.get(role, _ROLE_DEFAULT_PORTS["vm_server"]):
        port_entries[int(p_num)] = (proto, proc, pid)
    raw_ports = host_meta.get("ports")
    if isinstance(raw_ports, (list, tuple, set)):
        for p_val in raw_ports:
            try:
                p_int = int(p_val)
            except (TypeError, ValueError):
                continue
            if 1 <= p_int <= 65535 and p_int not in port_entries:
                port_entries[p_int] = ("tcp", "service", 1500 + (p_int % 1000))

    for p_num in sorted(port_entries):
        proto, proc, pid = port_entries[p_num]
        item_id = _sha1_hex(f"port:{agent_name}:{proto}:{ip_addr}:{p_num}")
        port_data = {
            "scan_time": scan_time,
            "protocol": proto,
            "local_ip": ip_addr,
            "local_port": p_num,
            "remote_ip": "0.0.0.0",
            "remote_port": 0,
            "tx_queue": 0,
            "rx_queue": 0,
            "inode": 20000 + p_num,
            "state": "listening",
            "pid": pid,
            "process": proc,
            "checksum": _sha1_hex(f"port-cs:{agent_name}:{p_num}:{proc}"),
            "item_id": item_id,
        }
        msgs.append(_dbsync_msg("ports", port_data))

    # 6. dbsync_packages (role baseline + CVE-mapped vulnerable packages)
    pkg_fmt = "win" if is_win else ("pkg" if is_mac else "deb")
    pkg_arch = "arm64" if is_mac else "amd64"
    pkgs_by_name: dict[str, tuple[str, str, str, str, str, str]] = {}
    for entry in _ROLE_PACKAGES.get(role, _ROLE_PACKAGES["vm_server"]):
        pkgs_by_name[entry[0]] = entry

    raw_vulns = host_meta.get("vulnerabilities")
    if isinstance(raw_vulns, (list, tuple, set)):
        for raw_v in raw_vulns:
            v_key = str(raw_v).strip().upper()
            mapped = CVE_PACKAGE_MAP.get(v_key)
            if mapped is not None:
                # CVE-mapped vulnerable version overrides safe baseline version of the same package
                pkgs_by_name[mapped[0]] = mapped

    install_time = _format_scan_time(max(0, ts - 86400 * 30))
    for pkg_name in sorted(pkgs_by_name):
        name, ver, vendor, groups, desc, loc = pkgs_by_name[pkg_name]
        item_id = _sha1_hex(f"pkg:{agent_name}:{name}:{ver}")
        pkg_data = {
            "scan_time": scan_time,
            "format": pkg_fmt,
            "name": name,
            "priority": "optional",
            "groups": groups,
            "size": 1024 + (_stable_positive_int(name, 50000)),
            "vendor": vendor,
            "install_time": install_time,
            "version": ver,
            "architecture": pkg_arch,
            "multiarch": "same" if pkg_fmt == "deb" else "",
            "source": name,
            "description": desc,
            "location": loc,
            "checksum": _sha1_hex(f"pkg-cs:{agent_name}:{name}:{ver}"),
            "item_id": item_id,
        }
        msgs.append(_dbsync_msg("packages", pkg_data))

    # 7. dbsync_processes
    procs = _ROLE_DEFAULT_PROCS.get(role) or (
        (
            (4, 0, "System", "System", "SYSTEM"),
            (1024, 900, "explorer.exe", "C:\\Windows\\explorer.exe", "SYSTEM"),
        )
        if is_win
        else (
            (1, 0, "systemd", "/sbin/init", "root"),
            (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        )
    )
    for pid, ppid, pname, cmd, user in procs:
        proc_data = {
            "scan_time": scan_time,
            "pid": str(pid),
            "name": pname,
            "state": "S",
            "ppid": ppid,
            "utime": 120 + pid,
            "stime": 30 + (pid % 20),
            "cmd": cmd,
            "argvs": "",
            "euser": user,
            "ruser": user,
            "suser": user,
            "egroup": user,
            "rgroup": user,
            "sgroup": user,
            "fgroup": user,
            "priority": 20,
            "nice": 0,
            "size": 65536,
            "vm_size": 131072,
            "resident": 16384,
            "share": 4096,
            "start_time": max(0, ts - 3600),
            "pgrp": pid,
            "session": pid,
            "nlwp": 1,
            "tgid": pid,
            "tty": 0,
            "processor": 0,
            "checksum": _sha1_hex(f"proc-cs:{agent_name}:{pid}:{pname}"),
        }
        msgs.append(_dbsync_msg("processes", proc_data))

    return msgs


def build_sca_messages(
    host_meta: Mapping[str, Any],
    os_profile: str,
    agent_name: str,
    *,
    now_epoch: int | None = None,
) -> list[bytes]:
    """Build Wazuh 4.9.2 SCA ``p:sca:`` CIS check & summary messages reflecting host misconfigurations."""
    ts = int(time.time()) if now_epoch is None else int(now_epoch)
    os_low = (os_profile or "linux").strip().lower()
    if "win" in os_low:
        policy_id = "cis_win11_enterprise"
        policy_name = "CIS Microsoft Windows 11 Enterprise Benchmark v2.0.0"
        policy_file = "cis_win11_enterprise.yml"
    elif "mac" in os_low or "darwin" in os_low:
        policy_id = "cis_apple_macOS_14"
        policy_name = "CIS Apple macOS 14.0 Sonoma Benchmark v1.0.0"
        policy_file = "cis_apple_macOS_14.yml"
    else:
        policy_id = "cis_ubuntu22-04"
        policy_name = "CIS Ubuntu Linux 22.04 LTS Benchmark v1.0.0"
        policy_file = "cis_ubuntu22-04.yml"

    raw_metadata = host_meta.get("metadata")
    metadata: Mapping[str, Any] = raw_metadata if isinstance(raw_metadata, Mapping) else {}
    exposure = str(host_meta.get("exposure") or "internal").strip().lower()
    vulns = host_meta.get("vulnerabilities")
    has_vulns = bool(vulns) if isinstance(vulns, (list, tuple, set)) else False

    def _flag_true(key: str) -> bool:
        val = metadata.get(key)
        if isinstance(val, bool):
            return val
        if isinstance(val, str):
            return val.strip().lower() in ("true", "1", "yes", "enabled")
        return False

    def _flag_false(key: str) -> bool:
        if key not in metadata:
            return False
        val = metadata.get(key)
        if isinstance(val, bool):
            return not val
        if isinstance(val, str):
            return val.strip().lower() in ("false", "0", "no", "disabled")
        return False

    checks_spec: list[tuple[int, str, str, str, str, str, bool]] = [
        (
            10001,
            "Ensure IMDSv2 token-only metadata access is enforced",
            "Instance Metadata Service v1 must be disabled to prevent SSRF credential theft.",
            "IMDSv1 exposes IAM credentials to unauthenticated local HTTP requests.",
            "Set HttpTokens=required and disable IMDSv1 on workload launch templates.",
            "c:curl -sf http://169.254.169.254/latest/meta-data/ -> !r:ami-id",
            not _flag_true("imds_v1"),
        ),
        (
            10002,
            "Ensure Multi-Factor Authentication (MFA) is enforced for privileged access",
            "All administrative and interactive accounts must require MFA.",
            "Single-factor authentication significantly increases account takeover risk.",
            "Enable MFA enforcement policy for all privileged identities and sessions.",
            "c:auth-policy-check --require-mfa -> r:enforced",
            not _flag_false("mfa_enforced"),
        ),
        (
            10003,
            "Ensure SSH password authentication is disabled",
            "Disable PasswordAuthentication in SSH daemon configuration in favor of key-based auth.",
            "Password-based SSH allows brute-force and credential-stuffing attacks.",
            "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config and reload sshd.",
            "f:/etc/ssh/sshd_config -> r:^PasswordAuthentication\\s+no",
            not _flag_true("ssh_password_auth"),
        ),
        (
            10004,
            "Ensure workloads do not run with excessive host privileges",
            "Containers and services must not run in privileged mode or mount sensitive host paths.",
            "Privileged workloads allow trivial container escape to the underlying host.",
            "Drop privileged=true from pod/service specs and enforce Pod Security Standards.",
            "c:runtime-check --no-privileged -> r:ok",
            not _flag_true("privileged"),
        ),
        (
            10005,
            "Ensure data-at-rest encryption and endpoint protection are enabled",
            "Storage volumes must be encrypted and EDR sensors must remain active.",
            "Unencrypted data or disabled EDR increases breach impact and dwell time.",
            "Enable disk/volume encryption and verify EDR sensor service status.",
            "c:security-baseline-check -> r:compliant",
            not (_flag_true("unencrypted") or _flag_false("edr_enabled") or _flag_true("public_bucket")),
        ),
        (
            10006,
            "Ensure known high-severity package vulnerabilities are patched",
            "Hosts should not expose unpatched CVEs, especially when publicly reachable.",
            "Known CVEs on exposed hosts are actively targeted in automated exploitation.",
            "Apply vendor security patches and remove deprecated vulnerable libraries.",
            "c:vuln-baseline-check -> r:0_critical",
            not (has_vulns or (exposure == "public" and _flag_true("legacy_tls"))),
        ),
    ]

    scan_id = _stable_positive_int(f"sca:{agent_name}:{policy_id}:{ts // 60}")
    passed_cnt = 0
    failed_cnt = 0
    msgs: list[bytes] = []

    for cid, title, desc, rationale, remediation, rule_txt, is_pass in checks_spec:
        if is_pass:
            passed_cnt += 1
            result = "passed"
        else:
            failed_cnt += 1
            result = "failed"
        check_payload = {
            "type": "check",
            "id": scan_id,
            "policy": policy_name,
            "policy_id": policy_id,
            "check": {
                "id": cid,
                "title": title,
                "description": desc,
                "rationale": rationale,
                "remediation": remediation,
                "condition": "all",
                "result": result,
                "rules": [rule_txt],
            },
        }
        msgs.append(f"p:sca:{json.dumps(check_payload, ensure_ascii=False)}".encode())

    total = passed_cnt + failed_cnt
    score = int(round((passed_cnt / total) * 100)) if total > 0 else 100
    summary_payload = {
        "type": "summary",
        "name": policy_name,
        "policy_id": policy_id,
        "file": policy_file,
        "description": f"ArchSim automated CIS security assessment for {agent_name}.",
        "references": "https://www.cisecurity.org/cis-benchmarks",
        "scan_id": scan_id,
        "start_time": max(0, ts - 5),
        "end_time": ts,
        "passed": passed_cnt,
        "failed": failed_cnt,
        "invalid": 0,
        "total_checks": total,
        "score": score,
        "hash": _sha256_hex(f"sca-hash:{agent_name}:{policy_id}:{passed_cnt}:{failed_cnt}"),
        "hash_file": _sha256_hex(policy_file),
        "first_scan": 1,
        "force_alert": 1,
    }
    msgs.append(f"p:sca:{json.dumps(summary_payload, ensure_ascii=False)}".encode())
    return msgs


def build_fim_scan_messages(now_epoch: int | None = None) -> list[bytes]:
    """Build Wazuh 4.9.2 FIM ``8:syscheck:`` scan_start and scan_end messages."""
    ts = int(time.time()) if now_epoch is None else int(now_epoch)
    start_msg = {"type": "scan_start", "data": {"timestamp": max(0, ts - 3)}}
    end_msg = {"type": "scan_end", "data": {"timestamp": ts}}
    return [
        f"8:syscheck:{json.dumps(start_msg, ensure_ascii=False)}".encode(),
        f"8:syscheck:{json.dumps(end_msg, ensure_ascii=False)}".encode(),
    ]


def _extract_fim_path(event: SecurityEvent, safe_details: Mapping[str, Any], is_win: bool) -> str:
    for key in ("file_path", "path", "target_path", "target_file"):
        raw = safe_details.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    ev_low = f"{event.event_type} {event.action}".lower()
    if "webshell" in ev_low:
        return "C:\\inetpub\\wwwroot\\shell.aspx" if is_win else "/var/www/html/shell.php"
    if "ransomware" in ev_low or "mass_encrypt" in ev_low or ".locked" in ev_low:
        return "C:\\Users\\Shared\\Documents\\finance_q4.xlsx.locked" if is_win else "/srv/data/finance_q4.csv.locked"
    if "authorized_keys" in ev_low:
        return "/root/.ssh/authorized_keys"
    if "passwd" in ev_low or "shadow" in ev_low:
        return "/etc/passwd"
    if "sudoers" in ev_low:
        return "/etc/sudoers"
    if "crontab" in ev_low:
        return "/etc/crontab"
    return "C:\\Windows\\System32\\drivers\\etc\\hosts" if is_win else "/etc/app/runtime.conf"


def _extract_fim_operation(event: SecurityEvent) -> str:
    ev_low = f"{event.event_type} {event.action}".lower()
    if any(k in ev_low for k in ("delete", "remove", "unlink")):
        return "deleted"
    if any(k in ev_low for k in ("create", "add", "drop", "webshell", "write_new")):
        return "added"
    return "modified"


def build_fim_event_from_security_event(
    event: SecurityEvent,
    *,
    os_profile: str = "linux",
    strip_labels: bool = True,
) -> bytes | None:
    """Convert a file-related ``SecurityEvent`` into a Wazuh 4.9.2 ``8:syscheck:`` FIM event."""
    if (event.action or "").strip().lower() in ("file_read", "read", "scan", "stat", "list", "get") or (
        event.event_type or ""
    ).strip().lower() in ("fim_syscheck_scan", "dlp_policy_sync"):
        return None

    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)

    searchable = " ".join(
        [
            event.event_type,
            event.action,
            str(safe_details.get("file_path") or ""),
            str(safe_details.get("path") or ""),
            str(safe_details.get("command_line") or ""),
            str(safe_details.get("uri") or ""),
        ]
    ).lower()

    is_fim = event.log_source == LogSourceType.EDR_FILE or any(kw in searchable for kw in _FIM_TRIGGER_KEYWORDS)
    if not is_fim:
        return None

    is_win = "win" in (os_profile or "").lower()
    dt = event.timestamp if event.timestamp.tzinfo else event.timestamp.replace(tzinfo=timezone.utc)
    ts = int(dt.astimezone(timezone.utc).timestamp())
    file_path = _extract_fim_path(event, safe_details, is_win)
    fim_op = _extract_fim_operation(event)

    base_seed = f"{event.event_id}:{file_path}:{fim_op}"
    new_size = 2048 + _stable_positive_int(base_seed, 250_000)
    inode = 100_000 + _stable_positive_int(file_path, 900_000)
    perm = "rw-r--r--" if not is_win else "rw-rw-rw-"
    uid = "0"
    gid = "0"
    user_name = safe_user if safe_user and safe_user != "anonymous" else ("SYSTEM" if is_win else "root")
    group_name = "Administrators" if is_win else "root"

    attrs: dict[str, Any] = {
        "type": "file",
        "size": new_size,
        "perm": perm,
        "uid": uid,
        "gid": gid,
        "user_name": user_name,
        "group_name": group_name,
        "inode": inode,
        "mtime": ts,
        "hash_md5": _md5_hex(f"new:{base_seed}"),
        "hash_sha1": _sha1_hex(f"new:{base_seed}"),
        "hash_sha256": _sha256_hex(f"new:{base_seed}"),
        "checksum": _sha1_hex(f"cs:{base_seed}:{new_size}"),
    }

    data: dict[str, Any] = {
        "path": file_path,
        "mode": "realtime",
        "type": fim_op,
        "timestamp": ts,
        "attributes": attrs,
    }
    if fim_op == "modified":
        old_size = max(128, new_size - 512)
        old_seed = f"old:{file_path}"
        data["changed_attributes"] = ["size", "mtime", "md5", "sha1", "sha256"]
        data["old_attributes"] = {
            "type": "file",
            "size": old_size,
            "perm": perm,
            "uid": uid,
            "gid": gid,
            "user_name": "SYSTEM" if is_win else "root",
            "group_name": group_name,
            "inode": inode,
            "mtime": max(0, ts - 7200),
            "hash_md5": _md5_hex(old_seed),
            "hash_sha1": _sha1_hex(old_seed),
            "hash_sha256": _sha256_hex(old_seed),
            "checksum": _sha1_hex(f"cs:{old_seed}:{old_size}"),
        }

    payload = {"type": "event", "data": data}
    return f"8:syscheck:{json.dumps(payload, ensure_ascii=False)}".encode()
