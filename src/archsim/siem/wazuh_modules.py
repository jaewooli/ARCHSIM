from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any

from archsim.llm.guardrails import sanitize_actor_identity, sanitize_event_details
from archsim.models import LogSourceType, SecurityEvent, Severity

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
    "CVE-2024-3400": (
        "pan-os",
        "11.1.2-h1",
        "Palo Alto Networks",
        "net",
        "PAN-OS GlobalProtect command injection",
        "/opt/panos/bin/gpsvc",
    ),
    "CVE-2023-46805": (
        "ivanti-connect-secure",
        "22.5R2.2",
        "Ivanti",
        "net",
        "Ivanti Connect Secure authentication bypass",
        "/opt/ivanti/ics/bin/web",
    ),
    "CVE-2024-21887": (
        "ivanti-connect-secure",
        "22.5R2.2",
        "Ivanti",
        "net",
        "Ivanti Connect Secure command injection",
        "/opt/ivanti/ics/bin/web",
    ),
    "CVE-2023-27997": (
        "fortios",
        "7.2.4",
        "Fortinet",
        "net",
        "FortiOS SSL-VPN heap-based buffer overflow (XORtigate)",
        "/bin/sslvpnd",
    ),
    "CVE-2023-4966": (
        "citrix-netscaler",
        "13.1-48.47",
        "Citrix",
        "net",
        "NetScaler ADC/Gateway sensitive info disclosure (Citrix Bleed)",
        "/netscaler/nsppe",
    ),
    "CVE-2024-4577": (
        "php-cgi",
        "8.2.19",
        "The PHP Group",
        "web",
        "PHP CGI argument injection on Windows",
        "C:\\php\\php-cgi.exe",
    ),
    "CVE-2022-22965": (
        "spring-webmvc",
        "5.3.17",
        "VMware Spring",
        "java",
        "Spring Framework RCE via Data Binding (Spring4Shell)",
        "/opt/app/lib/spring-webmvc-5.3.17.jar",
    ),
    "CVE-2023-23397": (
        "microsoft-outlook",
        "16.0.16130.20218",
        "Microsoft Corporation",
        "office",
        "Microsoft Outlook NTLM relay elevation of privilege",
        "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
    ),
    "CVE-2024-1086": (
        "linux-image-5.15",
        "5.15.0-91-generic",
        "Canonical",
        "kernel",
        "Linux kernel nf_tables use-after-free privilege escalation",
        "/boot/vmlinuz-5.15.0-91-generic",
    ),
    "CVE-2023-34362": (
        "moveit-transfer",
        "2023.0.0",
        "Progress Software",
        "web",
        "MOVEit Transfer SQL injection vulnerability",
        "C:\\MOVEitTransfer\\MOVEitISAPI.dll",
    ),
    "CVE-2022-0847": (
        "linux-image-5.15",
        "5.15.0-22-generic",
        "Canonical",
        "kernel",
        "Linux kernel Dirty Pipe arbitrary file overwrite",
        "/boot/vmlinuz-5.15.0-22-generic",
    ),
    "CVE-2024-27198": (
        "teamcity-server",
        "2023.11.3",
        "JetBrains",
        "devel",
        "JetBrains TeamCity authentication bypass",
        "/opt/TeamCity/webapps/ROOT",
    ),
    "CVE-2023-36884": (
        "microsoft-office",
        "16.0.16529.20154",
        "Microsoft Corporation",
        "office",
        "Microsoft Office HTML/Windows RCE",
        "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
    ),
    "CVE-2021-34527": (
        "windows-print-spooler",
        "10.0.19041.1052",
        "Microsoft Corporation",
        "system",
        "Windows Print Spooler RCE (PrintNightmare)",
        "C:\\Windows\\System32\\spoolsv.exe",
    ),
    "CVE-2022-26134": (
        "confluence",
        "7.18.0",
        "Atlassian",
        "web",
        "Atlassian Confluence OGNL injection RCE",
        "/opt/atlassian/confluence",
    ),
}

_CRITICAL_CVES: frozenset[str] = frozenset(
    {
        "CVE-2021-44228",
        "CVE-2024-6387",
        "CVE-2024-3094",
        "CVE-2024-21626",
        "CVE-2023-22515",
        "CVE-2024-3400",
        "CVE-2023-46805",
        "CVE-2024-21887",
        "CVE-2023-27997",
        "CVE-2023-4966",
        "CVE-2024-4577",
        "CVE-2022-22965",
        "CVE-2023-34362",
        "CVE-2024-27198",
        "CVE-2021-34527",
        "CVE-2022-26134",
    }
)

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
    "firewall": (
        ("nftables", "1.0.2-1ubuntu3", "Netfilter Project", "net", "Stateful packet filtering framework", "/usr/sbin/nft"),
        ("strongswan", "5.9.5-2ubuntu2", "strongSwan Project", "net", "IPsec VPN & gateway daemon", "/usr/sbin/charon"),
        ("openssh-server", "1:8.9p1-3ubuntu0.10", "Ubuntu Developers", "net", "Secure shell (SSH) server", "/usr/sbin/sshd"),
    ),
    "dns": (
        ("bind9", "1:9.18.18-0ubuntu0.22.04.2", "ISC", "net", "DNS authoritative/recursive server", "/usr/sbin/named"),
        ("openssl", "3.0.2-0ubuntu1.16", "Ubuntu Developers", "utils", "Secure Sockets Layer toolkit", "/usr/bin/openssl"),
    ),
    "vpn": (
        ("openvpn", "2.5.9-0ubuntu0.22.04.2", "OpenVPN Inc.", "net", "TLS/SSL VPN gateway daemon", "/usr/sbin/openvpn"),
        ("strongswan", "5.9.5-2ubuntu2", "strongSwan Project", "net", "IPsec IKEv2 daemon", "/usr/sbin/charon"),
    ),
    "load_balancer": (
        ("haproxy", "2.4.24-0ubuntu0.22.04.1", "HAProxy Technologies", "net", "L4/L7 reverse proxy and load balancer", "/usr/sbin/haproxy"),
        ("openssl", "3.0.2-0ubuntu1.16", "Ubuntu Developers", "utils", "Secure Sockets Layer toolkit", "/usr/bin/openssl"),
    ),
    "waf": (
        ("libmodsecurity3", "3.0.6-1build1", "Trustwave SpiderLabs", "httpd", "ModSecurity WAF inspection engine", "/usr/lib/libmodsecurity.so"),
        ("nginx", "1.24.0-1ubuntu1", "Ubuntu Developers", "httpd", "HTTP reverse proxy with WAF module", "/usr/sbin/nginx"),
    ),
    "api_gateway": (
        ("kong", "3.6.1", "Kong Inc.", "web", "API Gateway & rate-limiting router", "/usr/local/bin/kong"),
        ("openssl", "3.0.2-0ubuntu1.16", "Ubuntu Developers", "utils", "Secure Sockets Layer toolkit", "/usr/bin/openssl"),
    ),
    "secrets_manager": (
        ("vault", "1.16.2", "HashiCorp", "security", "Secrets management & PKI engine", "/usr/bin/vault"),
        ("openssl", "3.0.2-0ubuntu1.16", "Ubuntu Developers", "utils", "Secure Sockets Layer toolkit", "/usr/bin/openssl"),
    ),
    "container_registry": (
        ("harbor-core", "2.10.2", "CNCF", "admin", "OCI container image registry", "/harbor/harbor_core"),
        ("nginx", "1.24.0-1ubuntu1", "Ubuntu Developers", "httpd", "Registry TLS proxy", "/usr/sbin/nginx"),
    ),
    "git_repo": (
        ("gitlab-ce", "16.11.2", "GitLab Inc.", "vcs", "Source code repository platform", "/opt/gitlab/bin/gitlab-ctl"),
        ("openssh-server", "1:8.9p1-3ubuntu0.10", "Ubuntu Developers", "net", "Git over SSH daemon", "/usr/sbin/sshd"),
    ),
    "siem": (
        ("wazuh-manager", "4.9.2-1", "Wazuh Inc.", "security", "Wazuh SIEM manager engine", "/var/ossec/bin/wazuh-analysisd"),
        ("wazuh-indexer", "4.9.2-1", "Wazuh Inc.", "database", "OpenSearch-based alert indexer", "/usr/share/wazuh-indexer"),
    ),
}

_WORKSTATION_PACKAGES_BY_OS: dict[str, tuple[tuple[str, str, str, str, str, str], ...]] = {
    "windows": _ROLE_PACKAGES["workstation"],
    "macos": (
        ("Safari", "17.5", "Apple Inc.", "browser", "Web browser", "/Applications/Safari.app"),
        ("Google Chrome", "126.0.6478.127", "Google LLC", "browser", "Web browser", "/Applications/Google Chrome.app"),
        ("CrowdStrike Falcon", "7.14.18408", "CrowdStrike Inc.", "security", "EDR endpoint agent", "/Applications/Falcon.app"),
    ),
    "linux": (
        ("firefox", "127.0-1", "Mozilla Foundation", "browser", "Web browser", "/usr/bin/firefox"),
        ("openssh-client", "1:8.9p1-3ubuntu0.10", "Ubuntu Developers", "net", "Secure shell (SSH) client", "/usr/bin/ssh"),
        ("falcon-sensor", "7.14.16703", "CrowdStrike Inc.", "security", "EDR endpoint agent", "/opt/CrowdStrike/falcon-sensor"),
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
    "firewall": ((443, "tcp", "charon", 640), (22, "tcp", "sshd", 612), (500, "udp", "charon", 640)),
    "dns": ((53, "udp", "named", 720), (53, "tcp", "named", 720), (22, "tcp", "sshd", 612)),
    "vpn": ((443, "tcp", "openvpn", 810), (1194, "udp", "openvpn", 810), (500, "udp", "charon", 812)),
    "load_balancer": ((443, "tcp", "haproxy", 910), (80, "tcp", "haproxy", 910), (22, "tcp", "sshd", 612)),
    "waf": ((443, "tcp", "nginx", 940), (80, "tcp", "nginx", 940), (22, "tcp", "sshd", 612)),
    "api_gateway": ((443, "tcp", "kong", 960), (8443, "tcp", "kong", 960), (22, "tcp", "sshd", 612)),
    "secrets_manager": ((8200, "tcp", "vault", 1020), (8201, "tcp", "vault", 1020), (22, "tcp", "sshd", 612)),
    "container_registry": ((443, "tcp", "nginx", 1050), (5000, "tcp", "harbor_core", 1055), (22, "tcp", "sshd", 612)),
    "git_repo": ((443, "tcp", "nginx", 1080), (22, "tcp", "sshd", 612)),
    "siem": ((1514, "tcp", "wazuh-remoted", 1200), (1515, "tcp", "wazuh-authd", 1201), (55000, "tcp", "wazuh-apid", 1202)),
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
    "firewall": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        (640, 1, "charon", "/usr/sbin/charon --use-syslog", "root"),
    ),
    "bastion": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D -o PasswordAuthentication=no", "root"),
        (690, 1, "fail2ban-server", "/usr/bin/python3 /usr/bin/fail2ban-server -xf start", "root"),
    ),
    "cache": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        (1080, 1, "redis-server", "/usr/bin/redis-server 127.0.0.1:6379", "redis"),
    ),
    "data_warehouse": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        (1120, 1, "postgres", "/usr/lib/postgresql/15/bin/postgres -D /var/lib/dwh/data", "postgres"),
    ),
    "dns": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (720, 1, "named", "/usr/sbin/named -f -u bind", "bind"),
    ),
    "vpn": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (810, 1, "openvpn", "/usr/sbin/openvpn --config /etc/openvpn/server.conf", "root"),
        (812, 1, "charon", "/usr/sbin/charon", "root"),
    ),
    "load_balancer": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (910, 1, "haproxy", "/usr/sbin/haproxy -Ws -f /etc/haproxy/haproxy.cfg", "haproxy"),
    ),
    "waf": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (940, 1, "nginx", "nginx: master process /usr/sbin/nginx -c /etc/nginx/waf.conf", "www-data"),
    ),
    "api_gateway": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (960, 1, "kong", "/usr/local/bin/kong start", "kong"),
    ),
    "secrets_manager": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (1020, 1, "vault", "/usr/bin/vault server -config=/etc/vault.d/vault.hcl", "vault"),
    ),
    "container_registry": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (1055, 1, "harbor_core", "/harbor/harbor_core", "harbor"),
    ),
    "git_repo": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        (1080, 1, "gitlab-workhorse", "/opt/gitlab/embedded/bin/gitlab-workhorse", "git"),
    ),
    "siem": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (1200, 1, "wazuh-remoted", "/var/ossec/bin/wazuh-remoted", "wazuh"),
        (1201, 1, "wazuh-authd", "/var/ossec/bin/wazuh-authd", "root"),
    ),
}

_WORKSTATION_PROCS_BY_OS: dict[str, tuple[tuple[int, int, str, str, str], ...]] = {
    "windows": _ROLE_DEFAULT_PROCS["workstation"],
    "macos": (
        (1, 0, "launchd", "/sbin/launchd", "root"),
        (412, 1, "Finder", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", "staff"),
        (620, 1, "falcond", "/Applications/Falcon.app/Contents/Resources/falcond", "root"),
    ),
    "linux": (
        (1, 0, "systemd", "/sbin/init", "root"),
        (612, 1, "sshd", "/usr/sbin/sshd -D", "root"),
        (920, 1, "falcon-sensor", "/opt/CrowdStrike/falcon-sensor", "root"),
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

    addr_item = _sha1_hex(f"addr:{agent_name}:{iface_name}:{ip_addr}")
    addr_data = {
        "iface": iface_name,
        "proto": 0,
        "address": ip_addr,
        "netmask": "255.255.255.0",
        "broadcast": _derive_broadcast(ip_addr),
        "checksum": _sha1_hex(f"addr-cs:{agent_name}:{ip_addr}"),
        "item_id": addr_item,
    }
    msgs.append(_dbsync_msg("network_address", addr_data))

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

    pkg_fmt = "win" if is_win else ("pkg" if is_mac else "deb")
    pkg_arch = "arm64" if is_mac else "amd64"
    pkgs_by_name: dict[str, tuple[str, str, str, str, str, str]] = {}
    os_key = "windows" if is_win else ("macos" if is_mac else "linux")
    role_pkg_entries = (
        _WORKSTATION_PACKAGES_BY_OS[os_key]
        if role == "workstation"
        else _ROLE_PACKAGES.get(role, _ROLE_PACKAGES["vm_server"])
    )
    for entry in role_pkg_entries:
        pkgs_by_name[entry[0]] = entry

    raw_vulns = host_meta.get("vulnerabilities")
    if isinstance(raw_vulns, (list, tuple, set)):
        for raw_v in raw_vulns:
            v_key = str(raw_v).strip().upper()
            mapped = CVE_PACKAGE_MAP.get(v_key)
            if mapped is not None:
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

    if role == "workstation":
        procs: tuple[tuple[int, int, str, str, str], ...] = _WORKSTATION_PROCS_BY_OS[os_key]
    else:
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

    role = _normalize_role(host_meta)
    is_win = "win" in os_low
    is_mac = "mac" in os_low or "darwin" in os_low
    raw_metadata = host_meta.get("metadata")
    metadata: Mapping[str, Any] = raw_metadata if isinstance(raw_metadata, Mapping) else {}
    exposure = str(host_meta.get("exposure") or "internal").strip().lower()
    vulns = host_meta.get("vulnerabilities")
    vuln_set: set[str] = (
        {str(v).strip().lower() for v in vulns if str(v).strip()}
        if isinstance(vulns, (list, tuple, set))
        else set()
    )
    has_vulns = bool(vuln_set)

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

    ssh_rule = (
        "c:powershell -Command \"Get-Service sshd | Select StartType\" -> !r:Automatic"
        if is_win
        else "f:/etc/ssh/sshd_config -> r:^PasswordAuthentication\\s+no"
    )
    enc_rule = (
        "c:powershell -Command \"(Get-BitLockerVolume).ProtectionStatus\" -> r:On"
        if is_win
        else ("c:fdesetup status -> r:FileVault is On" if is_mac else "c:lsblk -o NAME,TYPE -> r:crypt")
    )
    priv_rule = (
        "r:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -> EnableLUA=1"
        if is_win
        else ("c:spctl --status -> r:assessments enabled" if is_mac else "c:sysctl kernel.unprivileged_bpf_disabled -> r:1")
    )

    checks_spec: list[tuple[int, str, str, str, str, str, bool]] = [
        (
            10001,
            "Ensure IMDSv2 token-only metadata access is enforced",
            "Instance Metadata Service v1 must be disabled to prevent SSRF credential theft.",
            "IMDSv1 exposes IAM credentials to unauthenticated local HTTP requests.",
            "Set HttpTokens=required and disable IMDSv1 on workload launch templates.",
            "c:curl -sf http://169.254.169.254/latest/meta-data/ -> !r:ami-id",
            not (_flag_true("imds_v1") or _flag_false("imds_v2_required") or "imds_v1" in vuln_set),
        ),
        (
            10002,
            "Ensure Multi-Factor Authentication (MFA) is enforced for privileged access",
            "All administrative and interactive accounts must require MFA.",
            "Single-factor authentication significantly increases account takeover risk.",
            "Enable MFA enforcement policy for all privileged identities and sessions.",
            "c:auth-policy-check --require-mfa -> r:enforced",
            not (_flag_false("mfa_enforced") or "mfa_disabled" in vuln_set),
        ),
        (
            10003,
            "Ensure SSH password authentication is disabled",
            "Disable PasswordAuthentication in SSH daemon configuration in favor of key-based auth.",
            "Password-based SSH allows brute-force and credential-stuffing attacks.",
            "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config and reload sshd.",
            ssh_rule,
            not (_flag_true("ssh_password_auth") or "ssh_password_auth" in vuln_set),
        ),
        (
            10004,
            "Ensure workloads do not run with excessive host privileges",
            "Containers and services must not run in privileged mode or mount sensitive host paths.",
            "Privileged workloads allow trivial container escape to the underlying host.",
            "Drop privileged=true from pod/service specs and enforce Pod Security Standards.",
            priv_rule,
            not (_flag_true("privileged") or "overprivileged_irsa" in vuln_set),
        ),
        (
            10005,
            "Ensure data-at-rest encryption and endpoint protection are enabled",
            "Storage volumes must be encrypted and EDR sensors must remain active.",
            "Unencrypted data or disabled EDR increases breach impact and dwell time.",
            "Enable disk/volume encryption and verify EDR sensor service status.",
            enc_rule,
            not (
                _flag_true("unencrypted")
                or _flag_false("encrypted")
                or _flag_false("edr_enabled")
                or _flag_true("public_bucket")
                or _flag_true("public_access")
                or "public_bucket" in vuln_set
                or "unencrypted_exports" in vuln_set
            ),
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

    _role_extra_check: dict[str, tuple[str, str, str, str, str, bool]] = {
        "cache": (
            "Ensure Redis cache enforces authentication and private bind",
            "In-memory caches must require ACL/password auth and bind strictly to internal interfaces.",
            "Unauthenticated Redis exposed on 0.0.0.0:6379 enables data theft and RCE.",
            "Configure 'requirepass' and 'bind 127.0.0.1' in /etc/redis/redis.conf.",
            "f:/etc/redis/redis.conf -> r:^requirepass\\s+\\S+",
            exposure != "public" and not _flag_true("unauthenticated_cache"),
        ),
        "database": (
            "Ensure database connections enforce TLS/SSL encryption",
            "Relational databases must mandate encrypted transport and restrict public exposure.",
            "Unencrypted DB traffic exposes credentials and sensitive query results.",
            "Enable ssl = on and require hostssl entries in pg_hba.conf.",
            "f:/etc/postgresql/15/main/postgresql.conf -> r:^ssl\\s*=\\s*on",
            exposure != "public" and not _flag_true("unencrypted_exports"),
        ),
        "bastion": (
            "Ensure bastion enforces PermitRootLogin no and session recording",
            "Jump hosts must disable direct root login and audit interactive SSH sessions.",
            "Compromised root SSH access grants unrestricted lateral movement into private tiers.",
            "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and enable session logging.",
            "f:/etc/ssh/sshd_config -> r:^PermitRootLogin\\s+no",
            not (_flag_true("ssh_password_auth") or "ssh_password_auth" in vuln_set),
        ),
        "firewall": (
            "Ensure perimeter firewall enforces default-deny egress policy",
            "Firewalls must drop unauthorized outbound connections by default.",
            "Permissive egress rules allow effortless C2 beaconing and bulk exfiltration.",
            "Configure explicit egress allowlists and log denied outbound traffic.",
            "c:nft list ruleset -> r:policy drop",
            not _flag_true("allow_any_egress"),
        ),
        "kubernetes": (
            "Ensure Pod Security Admission and least-privilege RBAC are enforced",
            "Kubernetes clusters must restrict privileged pods and wildcard ClusterRoleBindings.",
            "Overprivileged pods/RBAC enable cluster-wide compromise and secret exfiltration.",
            "Enforce PodSecurity 'restricted' label and audit RBAC bindings.",
            "c:kubectl get ns -o json -> r:pod-security.kubernetes.io/enforce",
            "overprivileged_irsa" not in vuln_set and not _flag_true("overprivileged_irsa"),
        ),
        "active_directory": (
            "Ensure LDAP signing and Kerberos AES encryption are enforced",
            "Domain Controllers must require LDAP signing and disable weak RC4 Kerberos tickets.",
            "Missing LDAP signing or RC4 tickets enable relay and Kerberoasting attacks.",
            "Set LDAPServerIntegrity=2 and SupportedEncryptionTypes to AES-only via GPO.",
            "r:HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters -> LDAPServerIntegrity=2",
            not _flag_true("legacy_krb_rc4"),
        ),
        "workstation": (
            "Ensure full-disk encryption is active on corporate endpoints",
            "Employee and admin laptops must enforce BitLocker/FileVault/LUKS encryption.",
            "Lost or stolen unencrypted endpoints expose corporate credentials and data.",
            "Enable BitLocker (Windows), FileVault (macOS), or LUKS (Linux) via MDM.",
            enc_rule,
            not (_flag_true("unencrypted") or _flag_false("encrypted")),
        ),
    }
    extra = _role_extra_check.get(role)
    if extra is not None:
        title, desc, rationale, remediation, rule_txt, is_pass = extra
        checks_spec.append((10007, title, desc, rationale, remediation, rule_txt, is_pass))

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


_MONITORED_FIM_PATHS = (
    "/etc/",
    "/usr/bin/",
    "/usr/sbin/",
    "/var/www/",
    "/root/.ssh/",
    "/boot/",
    "windows\\system32",
    "inetpub",
    ".locked",
    "authorized_keys",
    "sudoers",
    "crontab",
    "passwd",
    "shadow",
    "webshell",
)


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
    path_low = file_path.lower()
    is_security_relevant = event.severity in (Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL) or bool(
        event.labels.get("is_malicious")
    )
    if not is_security_relevant and not any(tok in path_low for tok in _MONITORED_FIM_PATHS):
        return None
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


def build_syscollector_delta_from_security_event(
    event: SecurityEvent,
    *,
    os_profile: str = "linux",
    virtual_ip: str = "10.30.0.10",
    agent_name: str = "agent",
    strip_labels: bool = True,
) -> list[bytes]:
    """Emit live Syscollector ``dbsync_processes`` / ``dbsync_ports`` deltas during suspicious/attack events."""
    is_mal = bool(event.labels.get("is_malicious"))
    if not is_mal and event.severity not in (Severity.HIGH, Severity.CRITICAL):
        return []

    _, safe_user = sanitize_actor_identity(event.actor_id, event.username, strip_labels)
    safe_details = sanitize_event_details(event.details, strip_labels, safe_user)
    dt = event.timestamp if event.timestamp.tzinfo else event.timestamp.replace(tzinfo=timezone.utc)
    ts = int(dt.astimezone(timezone.utc).timestamp())
    scan_time = _format_scan_time(ts)
    euser = safe_user if safe_user and safe_user != "anonymous" else ("SYSTEM" if "win" in (os_profile or "").lower() else "root")
    msgs: list[bytes] = []

    cmd_raw = str(safe_details.get("command_line") or "").strip()
    proc_raw = str(safe_details.get("process_name") or "").strip()
    if event.log_source == LogSourceType.EDR_PROCESS or cmd_raw or proc_raw:
        pid = int(safe_details.get("pid") or (3000 + _stable_positive_int(event.event_id, 25000)))
        ppid = int(safe_details.get("ppid") or safe_details.get("parent_pid") or 1024)
        pname = proc_raw or (cmd_raw.split()[0] if cmd_raw else event.action or "unknown")
        cmd = cmd_raw or pname
        proc_data = {
            "scan_time": scan_time,
            "pid": str(pid),
            "name": pname[:64],
            "state": "R",
            "ppid": ppid,
            "utime": 15,
            "stime": 5,
            "cmd": cmd[:256],
            "argvs": "",
            "euser": euser,
            "ruser": euser,
            "suser": euser,
            "egroup": euser,
            "rgroup": euser,
            "sgroup": euser,
            "fgroup": euser,
            "priority": 20,
            "nice": 0,
            "size": 16384,
            "vm_size": 32768,
            "resident": 8192,
            "share": 2048,
            "start_time": ts,
            "pgrp": pid,
            "session": pid,
            "nlwp": 1,
            "tgid": pid,
            "tty": 0,
            "processor": 0,
            "checksum": _sha1_hex(f"proc-delta:{agent_name}:{event.event_id}:{pid}:{pname}"),
        }
        msgs.append(_dbsync_msg("processes", proc_data))

    ev_blob = f"{event.event_type} {event.action} {cmd_raw}".lower()
    net_trigger = any(tok in ev_blob for tok in ("c2", "beacon", "reverse_shell", "lateral", "bind", "backdoor", "tunnel", "ssh"))
    dst_port_raw = safe_details.get("dst_port")
    has_net = (
        event.log_source in (LogSourceType.EDR_NETWORK, LogSourceType.FIREWALL, LogSourceType.SSH_AUTH)
        or (dst_port_raw is not None and net_trigger)
    )
    if has_net:
        try:
            remote_port = int(dst_port_raw) if dst_port_raw is not None else 443
        except (TypeError, ValueError):
            remote_port = 443
        is_listen = any(tok in ev_blob for tok in ("bind", "backdoor", "listen"))
        local_port = remote_port if is_listen else (49152 + _stable_positive_int(event.event_id, 15000))
        remote_ip = "0.0.0.0" if is_listen else str(event.dst_ip or safe_details.get("dst_ip") or "0.0.0.0")
        port_state = "listening" if is_listen else "established"
        port_proc = proc_raw or ("sshd" if event.log_source == LogSourceType.SSH_AUTH else "network_client")
        port_pid = int(safe_details.get("pid") or (3000 + _stable_positive_int(event.event_id, 25000)))
        port_data = {
            "scan_time": scan_time,
            "protocol": str(safe_details.get("protocol") or "tcp").lower()[:8],
            "local_ip": virtual_ip or "10.30.0.10",
            "local_port": local_port,
            "remote_ip": remote_ip,
            "remote_port": 0 if is_listen else remote_port,
            "tx_queue": 0,
            "rx_queue": 0,
            "inode": 40000 + (local_port % 20000),
            "state": port_state,
            "pid": port_pid,
            "process": port_proc[:64],
            "checksum": _sha1_hex(f"port-delta:{agent_name}:{event.event_id}:{local_port}:{remote_ip}"),
            "item_id": _sha1_hex(f"port-item:{agent_name}:{event.event_id}:{local_port}"),
        }
        msgs.append(_dbsync_msg("ports", port_data))

    return msgs


def build_vulnerability_baseline_events(
    host_meta: Mapping[str, Any],
    os_profile: str,
    virtual_ip: str,
    agent_name: str,
    *,
    now_epoch: int | None = None,
) -> list[bytes]:
    """Emit zero-disk-cost CVE baseline JSON frames matching Wazuh rule ``100518``."""
    raw_vulns = host_meta.get("vulnerabilities")
    if not isinstance(raw_vulns, (list, tuple, set)):
        return []
    cves = sorted(
        {
            str(v).strip().upper()
            for v in raw_vulns
            if str(v).strip().upper().startswith("CVE-")
        }
    )
    if not cves:
        return []
    ts = int(time.time()) if now_epoch is None else int(now_epoch)
    ts_iso = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    dst_comp = str(host_meta.get("component_id") or agent_name)
    msgs: list[bytes] = []
    for cve in cves:
        mapped = CVE_PACKAGE_MAP.get(cve)
        if mapped is not None:
            pkg_name, pkg_ver, _vendor, _groups, desc, pkg_loc = mapped
        else:
            pkg_name, pkg_ver, desc, pkg_loc = "unknown-package", "unknown", f"Reported vulnerability {cve}", ""
        sev = "critical" if cve in _CRITICAL_CVES else "high"
        record = {
            "timestamp": ts_iso,
            "log_source": "vuln_scan",
            "event_type": "cve_vulnerability_detected",
            "action": "vuln_baseline_scan",
            "outcome": "alert",
            "severity": sev,
            "cve": cve,
            "package": pkg_name,
            "version": pkg_ver,
            "package_location": pkg_loc,
            "description": desc,
            "dst_component": dst_comp,
            "host": agent_name,
            "dst_ip": virtual_ip or str(host_meta.get("ip") or "10.30.0.10"),
            "os_profile": os_profile or "linux",
            "remediation": f"Upgrade {pkg_name} to a patched release addressing {cve}.",
        }
        msgs.append(f"1:/var/log/archsim/vuln_scan.json:{json.dumps(record, ensure_ascii=False)}".encode())
    return msgs
