from __future__ import annotations

from fastapi.testclient import TestClient

from archsim.api.app import app
from archsim.api.security import API_RATE_LIMITER


def test_api_auth_disabled_by_default_and_security_headers(monkeypatch) -> None:
    monkeypatch.delenv("ARCHSIM_API_TOKEN", raising=False)
    monkeypatch.delenv("ARCHSIM_RATE_LIMIT_RPM", raising=False)
    API_RATE_LIMITER.reset()

    client = TestClient(app)
    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["auth_enabled"] is False
    assert r_health.headers["x-content-type-options"] == "nosniff"
    assert r_health.headers["x-frame-options"] == "DENY"
    assert r_health.headers["referrer-policy"] == "same-origin"

    r_cat = client.get("/api/v1/catalog")
    assert r_cat.status_code == 200


def test_api_auth_token_enforced_when_configured(monkeypatch) -> None:
    monkeypatch.setenv("ARCHSIM_API_TOKEN", "s3cr3t-lab-token")
    monkeypatch.delenv("ARCHSIM_RATE_LIMIT_RPM", raising=False)
    API_RATE_LIMITER.reset()

    client = TestClient(app)
    # /health stays accessible without auth
    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["auth_enabled"] is True

    # /api/v1/* requires matching token
    assert client.get("/api/v1/catalog").status_code == 401
    assert client.get("/api/v1/catalog", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.get("/api/v1/catalog", headers={"Authorization": "Bearer s3cr3t-lab-token"}).status_code == 200
    assert client.get("/api/v1/catalog", headers={"X-API-Key": "s3cr3t-lab-token"}).status_code == 200


def test_api_rate_limiter_enforced_when_configured(monkeypatch) -> None:
    monkeypatch.delenv("ARCHSIM_API_TOKEN", raising=False)
    monkeypatch.setenv("ARCHSIM_RATE_LIMIT_RPM", "2")
    API_RATE_LIMITER.reset()

    try:
        client = TestClient(app)
        assert client.get("/api/v1/catalog").status_code == 200
        assert client.get("/api/v1/catalog").status_code == 200
        r_limited = client.get("/api/v1/catalog")
        assert r_limited.status_code == 429
        assert int(r_limited.headers["retry-after"]) >= 1
    finally:
        API_RATE_LIMITER.reset()
