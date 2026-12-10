"""Tests for WBS 5.3: v1.0.0 release metadata, Docker packaging, Compose, and docs."""

from __future__ import annotations

from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
import yaml
from fastapi.testclient import TestClient

from archsim import __version__
from archsim.api.app import app

ROOT = Path(__file__).resolve().parent.parent


def test_version_1_0_0_alignment_and_health_contract():
    assert __version__ == "1.0.0"

    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == "1.0.0"

    client = TestClient(app)
    resp = client.get("/health")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["status"] == "ok"
    assert payload["version"] == "1.0.0"


def test_docker_packaging_compose_and_release_docs():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert dockerfile.count("FROM ") >= 2
    assert "USER archsim" in dockerfile
    assert "EXPOSE 8000" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "/health" in dockerfile
    assert 'CMD ["archsim", "serve", "--host", "0.0.0.0", "--port", "8000"]' in dockerfile

    dockerignore = (ROOT / ".dockerignore").read_text(encoding="utf-8")
    for excluded in (".env", ".agents/", ".venv/", ".git/"):
        assert excluded in dockerignore

    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    assert "services" in compose
    arch_svc = compose["services"]["archsim"]
    assert "8000:8000" in arch_svc["ports"]
    assert "healthcheck" in arch_svc
    assert "syslog-receiver" in compose["services"]
    assert "demo-siem" in compose["services"]["syslog-receiver"]["profiles"]

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    release_notes = (ROOT / "docs" / "RELEASE_NOTES.md").read_text(encoding="utf-8")
    assert "1.0.0" in readme and "1.0.0" in release_notes
    for cli_cmd in ("parse", "predict", "generate", "replay", "benchmark", "catalog", "serve"):
        assert f"archsim {cli_cmd}" in readme
