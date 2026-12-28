"""Shared security, protocol, OS, and anti-leak guardrails across archsim."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

THREAT_LEAK_MARKERS: tuple[str, ...] = (
    "-hijacked-",
    "threat_ext_",
    "threat_actor",
    "insider_threat",
    "malicious",
    "attacker",
    "hijacked",
    "compromised",
    "-ins-",
)

_LEAK_MARKER_RE = re.compile(
    r"(?:^|[^a-z0-9])ins_|_comp(?:[^a-z0-9]|$)|-hijacked-|threat_ext_|threat_actor|insider_threat|malicious|attacker|hijacked|compromised|-ins-",
    re.IGNORECASE,
)

ANON_FORBIDDEN_PATH_TOKENS: tuple[str, ...] = (
    "orders",
    "profile",
    "checkout",
    "admin",
    "login",
    "account",
    "settings",
    "password",
    "token",
)

WIN_ONLY_MARKERS: tuple[str, ...] = (
    ".exe",
    "c:\\",
    "d:\\",
    "powershell",
    "pwsh",
    "cmd.exe",
    "net user",
    "certutil",
    "rundll32",
    "schtasks",
)

UNIX_ONLY_MARKERS: tuple[str, ...] = (
    "/etc/",
    "/bin/",
    "/usr/",
    "/opt/",
    "/tmp/",
    "/var/",
    "/root/",
    "/proc/",
    "/home/",
    "/users/",
    "/applications/",
    "zsh ",
    "bash ",
    "systemctl ",
    "dscl ",
    "osascript",
    "launchctl",
)

MACOS_ONLY_MARKERS: tuple[str, ...] = (
    "/applications/",
    "/users/",
    "dscl ",
    "osascript",
    "launchctl",
    "zsh ",
)

LINUX_ONLY_MARKERS: tuple[str, ...] = (
    "/proc/",
    "/root/",
    "systemctl ",
)

RFC1035_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def has_leak_marker(value: str) -> bool:
    """Return True if value contains internal threat naming markers."""
    return bool(_LEAK_MARKER_RE.search(value))


def sanitize_actor_identity(actor_id: str, username: str, strip_labels: bool = True) -> tuple[str, str]:
    """Opaque-ize ground-truth-leaking actor identifiers when strip_labels=True."""
    if not strip_labels:
        return actor_id, username
    import hashlib

    safe_id = (
        f"actor_{hashlib.sha256(actor_id.encode()).hexdigest()[:8]}"
        if has_leak_marker(actor_id)
        else actor_id
    )
    safe_user = (
        f"user_{hashlib.sha256(username.encode()).hexdigest()[:6]}"
        if has_leak_marker(username)
        else username
    )
    return safe_id, safe_user


_NEUTRAL_ACTOR_CATEGORY_MAP: dict[str, str] = {
    "external_attacker": "external_anonymous",
    "insider_threat": "internal_employee",
    "compromised_endpoint": "internal_employee",
    "compromised_service": "service_account",
}


def sanitize_actor_category(category_value: str, strip_labels: bool = True) -> str:
    """Replace threat-indicating actor_category values with neutral baseline categories when strip_labels=True."""
    if not strip_labels:
        return category_value
    return _NEUTRAL_ACTOR_CATEGORY_MAP.get(category_value, category_value)


def sanitize_correlation_id(corr_id: str | None, strip_labels: bool = True) -> str | None:
    """Hash attack-prefixed correlation IDs (`atk-...`) when strip_labels=True."""
    if not strip_labels or not corr_id:
        return corr_id
    if corr_id.startswith("atk-") or has_leak_marker(corr_id):
        import hashlib

        return f"corr_{hashlib.sha256(corr_id.encode()).hexdigest()[:12]}"
    return corr_id


_STRIP_DETAIL_KEYS: frozenset[str] = frozenset(
    {
        "edr_detection_name",
        "impossible_travel_alert",
        "off_hours_anomaly",
    }
)


_SANITIZED_ACTOR_ID_RE = re.compile(r"^actor_[0-9a-f]{8,10}$")


def sanitize_event_details(
    details: Mapping[str, Any],
    strip_labels: bool = True,
    fallback_username: str = "user_redacted",
) -> dict[str, Any]:
    """Remove alert/ground-truth leak keys and scrub leaking usernames from event.details."""
    if not strip_labels or not details:
        return dict(details)
    cleaned: dict[str, Any] = {}
    for k, v in details.items():
        if k in _STRIP_DETAIL_KEYS:
            continue
        if k in ("target_username", "target_user") and isinstance(v, str) and has_leak_marker(v):
            cleaned[k] = fallback_username
            continue
        if k.endswith("_actor_id") and isinstance(v, str):
            if _SANITIZED_ACTOR_ID_RE.fullmatch(v):
                cleaned[k] = v
                continue
            import hashlib

            cleaned[k] = f"actor_{hashlib.sha256(v.encode()).hexdigest()[:10]}"
            continue
        if k.endswith("_correlation_id") and isinstance(v, str):
            cleaned[k] = sanitize_correlation_id(v, True)
            continue
        if isinstance(v, str) and has_leak_marker(v):
            import hashlib

            cleaned[k] = f"ref_{hashlib.sha256(v.encode()).hexdigest()[:10]}"
            continue
        cleaned[k] = v
    return cleaned


def is_valid_rfc1035_domain(qname: str) -> bool:
    """Validate a DNS FQDN (supporting DSL placeholders) against RFC 1035 label and length limits."""
    expanded = (
        qname.replace("{domain}", "example.com")
        .replace("{service}", "api")
        .replace("{user}", "user")
        .replace("{bucket}", "data-bucket")
        .replace("{namespace}", "production")
        .replace("{db_name}", "prod-db")
        .strip()
        .lower()
    )
    if expanded.endswith("."):
        expanded = expanded[:-1]
    if not expanded or len(expanded) > 253 or "." not in expanded:
        return False
    return all(RFC1035_LABEL_RE.fullmatch(lbl) for lbl in expanded.split("."))
