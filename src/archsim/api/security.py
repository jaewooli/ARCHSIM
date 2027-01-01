from __future__ import annotations

import hmac
import os
import threading
import time
from collections import deque

from fastapi import Request, Response


def get_configured_api_token() -> str:
    return os.environ.get("ARCHSIM_API_TOKEN", "").strip()


def is_api_auth_enabled() -> bool:
    return bool(get_configured_api_token())


def verify_api_token(request: Request) -> bool:
    expected = get_configured_api_token()
    if not expected:
        return True
    auth_header = request.headers.get("authorization", "")
    candidate = ""
    if auth_header.lower().startswith("bearer "):
        candidate = auth_header[7:].strip()
    if not candidate:
        candidate = request.headers.get("x-api-key", "").strip()
    if not candidate:
        return False
    return hmac.compare_digest(candidate, expected)


def get_configured_rate_limit_rpm() -> int:
    raw = os.environ.get("ARCHSIM_RATE_LIMIT_RPM", "").strip()
    if not raw:
        return 0
    try:
        val = int(raw)
    except ValueError:
        return 0
    return val if val > 0 else 0


class InMemoryRateLimiter:
    """Sliding 60-second per-IP rate limiter for API endpoints."""

    def __init__(self, window_seconds: float = 60.0) -> None:
        self._window = window_seconds
        self._buckets: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, client_ip: str, limit_rpm: int | None = None) -> tuple[bool, int]:
        limit = get_configured_rate_limit_rpm() if limit_rpm is None else limit_rpm
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - self._window
        with self._lock:
            if len(self._buckets) > 1024:
                stale_ips = [ip for ip, dq in self._buckets.items() if not dq or dq[-1] <= cutoff]
                for ip in stale_ips:
                    del self._buckets[ip]
            q = self._buckets.setdefault(client_ip, deque())
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(self._window - (now - q[0])) + 1)
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


API_RATE_LIMITER = InMemoryRateLimiter()


def apply_security_headers(response: Response) -> None:
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
