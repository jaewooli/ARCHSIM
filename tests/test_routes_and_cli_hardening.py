from __future__ import annotations

import socket
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest
import typer
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from archsim.api.app import app
from archsim.api.routes import llm as llm_routes
from archsim.api.routes import replay as replay_routes
from archsim.cli import _build_sink, _parse_host_port, _parse_overrides
from archsim.cli import app as cli_app
from archsim.llm.client import LLMConfig, clear_runtime_llm_config
from archsim.models import ActorCategory, AssetType, InfraComponent, LogSourceType, NetworkZone
from archsim.siem.sinks import OpenSearchSink, SinkError, SplunkHECSink, SyslogSink

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def _minimal_arch_payload() -> dict[str, Any]:
    return {
        "name": "HardeningMini",
        "components": [
            InfraComponent(
                id="edge-waf",
                name="Edge WAF",
                type=AssetType.WAF,
                zone=NetworkZone.DMZ,
                exposure="public",
                log_sources=[LogSourceType.WAF],
            ).model_dump(mode="json"),
            InfraComponent(
                id="web-api",
                name="Web API",
                type=AssetType.WEB_APP,
                zone=NetworkZone.PRIVATE_APP,
                exposure="internal",
                log_sources=[LogSourceType.HTTP_ACCESS],
            ).model_dump(mode="json"),
        ],
        "edges": [],
    }


def test_llm_helpers_redaction_mode_inference_and_ollama_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    assert llm_routes.redact_url_for_health(None) is None
    assert llm_routes.redact_url_for_health("not-a-url") is None
    assert (
        llm_routes.redact_url_for_health("https://user:secret@api.example.com:8443/v1?api_key=abc#frag")
        == "https://api.example.com:8443/v1"
    )
    assert llm_routes.redact_url_for_health("http://[::1]:11434/v1") == "http://[::1]:11434/v1"

    assert llm_routes.infer_llm_mode(None) == "rule"
    expected_modes = {
        "http://127.0.0.1:11434/v1": "ollama",
        "https://generativelanguage.googleapis.com/v1beta/openai": "gemini",
        "https://api.openai.com/v1": "openai",
        "https://api.deepseek.com/v1": "deepseek",
        "https://api.moonshot.cn/v1": "kimi",
        "https://api.anthropic.com/v1": "anthropic",
        "https://dashscope.aliyuncs.com/compatible-mode/v1": "qwen",
        "https://api.x.ai/v1": "xai",
        "https://api.groq.com/openai/v1": "groq",
        "https://openrouter.ai/api/v1": "openrouter",
        "https://api.together.xyz/v1": "together",
        "https://api.mistral.ai/v1": "mistral",
        "https://llm.internal.corp/v1": "custom",
    }
    for url, mode in expected_modes.items():
        assert llm_routes.infer_llm_mode(LLMConfig(base_url=url, model="m")) == mode

    class _FakeResp:
        def __init__(self, status_code: int, payload: dict[str, Any]) -> None:
            self.status_code = status_code
            self._payload = payload

        def json(self) -> dict[str, Any]:
            return self._payload

    monkeypatch.setattr(
        httpx,
        "get",
        lambda *_a, **_kw: _FakeResp(200, {"models": [{"name": "llama3.1:latest"}, {"name": "qwen2.5:7b"}]}),
    )
    ok, models = llm_routes.probe_local_ollama_models()
    assert ok is True and models == ["llama3.1:latest", "qwen2.5:7b"]

    monkeypatch.setattr(httpx, "get", lambda *_a, **_kw: _FakeResp(500, {}))
    assert llm_routes.probe_local_ollama_models() == (False, [])

    def _boom(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("conn refused")

    monkeypatch.setattr(httpx, "get", _boom)
    assert llm_routes.probe_local_ollama_models() == (False, [])


def test_llm_models_endpoint_validation_success_and_secret_scrub(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(app)

    r_missing = client.post("/api/v1/llm/models", json={"provider": "custom"})
    assert r_missing.status_code == 422

    r_ssrf = client.post("/api/v1/llm/models", json={"provider": "custom", "base_url": "http://169.254.169.254/latest"})
    assert r_ssrf.status_code == 422

    class _FakeResp:
        def __init__(self, status_code: int, payload: dict[str, Any], text: str = "") -> None:
            self.status_code = status_code
            self._payload = payload
            self.text = text

        def json(self) -> dict[str, Any]:
            return self._payload

    class _FakeClient:
        def __init__(self, behavior: str, secret: str = "") -> None:
            self.behavior = behavior
            self.secret = secret

        def __enter__(self) -> _FakeClient:
            return self

        def __exit__(self, *_a: Any) -> None:
            return None

        def get(self, *_a: Any, **_kw: Any) -> _FakeResp:
            if self.behavior == "ok":
                return _FakeResp(200, {"data": [{"id": "b-model"}, {"id": "a-model"}, {"id": "a-model"}]})
            if self.behavior == "http_401":
                return _FakeResp(401, {}, text="unauthorized")
            raise httpx.ConnectError(f"failed with bearer {self.secret}")

    monkeypatch.setattr(httpx, "Client", lambda **_kw: _FakeClient("ok"))
    r_ok = client.post("/api/v1/llm/models", json={"provider": "openai", "api_key": "sk-dummy"})
    assert r_ok.status_code == 200
    assert r_ok.json()["models"] == ["a-model", "b-model"]

    monkeypatch.setattr(httpx, "Client", lambda **_kw: _FakeClient("http_401"))
    r_401 = client.post("/api/v1/llm/models", json={"provider": "openai", "api_key": "sk-dummy"})
    assert r_401.status_code == 502

    raw_secret = "sk-super-secret-xyz"
    monkeypatch.setattr(httpx, "Client", lambda **_kw: _FakeClient("err", secret=raw_secret))
    r_err = client.post("/api/v1/llm/models", json={"provider": "openai", "api_key": raw_secret})
    assert r_err.status_code == 502
    assert raw_secret not in r_err.json()["detail"]
    assert "***" in r_err.json()["detail"]


def test_llm_config_lifecycle_and_0600_persistence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg_file = tmp_path / "llm_config.json"
    monkeypatch.setenv("ARCHSIM_LLM_CONFIG_PATH", str(cfg_file))
    monkeypatch.delenv("ARCHSIM_LLM_DISABLED", raising=False)
    for env_key in ("OPENAI_API_KEY", "GEMINI_API_KEY", "ARCHSIM_LLM_API_KEY", "ARCHSIM_LLM_BASE_URL"):
        monkeypatch.delenv(env_key, raising=False)
    monkeypatch.setattr(llm_routes, "probe_local_ollama_models", lambda: (True, ["llama3.1:latest"]))

    client = TestClient(app)
    try:
        r_status = client.get("/api/v1/llm/status")
        assert r_status.status_code == 200
        assert r_status.json()["ollama_available"] is True

        r_nokey = client.post("/api/v1/llm/config", json={"mode": "openai"})
        assert r_nokey.status_code == 422

        r_ds = client.post(
            "/api/v1/llm/config",
            json={"mode": "deepseek", "api_key": "sk-test-dummy", "model": "deepseek-chat"},
        )
        assert r_ds.status_code == 200
        assert r_ds.json()["mode"] == "deepseek"
        assert cfg_file.is_file()
        assert stat.S_IMODE(cfg_file.stat().st_mode) == 0o600

        clear_runtime_llm_config()
        llm_routes.load_persisted_llm_config()
        restored = LLMConfig.from_env()
        assert restored is not None and restored.model == "deepseek-chat"

        r_ol = client.post("/api/v1/llm/config", json={"mode": "ollama"})
        assert r_ol.status_code == 200
        assert r_ol.json()["mode"] == "ollama"
        assert r_ol.json()["llm_model"] == "llama3.1:latest"

        r_cust_bad = client.post("/api/v1/llm/config", json={"mode": "custom", "base_url": ""})
        assert r_cust_bad.status_code == 422
        r_cust_ok = client.post(
            "/api/v1/llm/config",
            json={"mode": "custom", "base_url": "llm.local:8080/v1", "model": "local-7b"},
        )
        assert r_cust_ok.status_code == 200
        assert r_cust_ok.json()["mode"] == "custom"

        r_rule = client.post("/api/v1/llm/config", json={"mode": "rule"})
        assert r_rule.status_code == 200
        assert r_rule.json()["mode"] == "rule"
        assert not cfg_file.exists()
    finally:
        clear_runtime_llm_config()


def test_replay_routes_validation_ssrf_and_secret_scrubbing(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(app)
    arch = _minimal_arch_payload()

    assert client.post("/api/v1/replay", json={}).status_code == 400
    assert client.post("/api/v1/replay", json={"content": "name: [bad", "format": "topology"}).status_code == 422

    dup_yaml = (
        "id: dup_sc\nname: Dup\nactor_category: external_attacker\nsteps:\n"
        "  - {log_source: waf, mitre_tactic: Initial Access, mitre_technique: T1190, event_type: sqli, action: probe}\n"
    )
    r_dup = client.post(
        "/api/v1/replay",
        json={"architecture": arch, "custom_scenarios_yaml": dup_yaml, "custom_scenarios_yaml_list": [dup_yaml]},
    )
    assert r_dup.status_code == 422

    assert client.post("/api/v1/replay", json={"architecture": arch, "sink_type": "syslog-udp"}).status_code == 422
    assert client.post("/api/v1/replay", json={"architecture": arch, "sink_type": "splunk-hec"}).status_code == 422
    assert (
        client.post(
            "/api/v1/replay",
            json={"architecture": arch, "sink_type": "splunk-hec", "url": "ftp://splunk.local", "token": "t"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/replay",
            json={"architecture": arch, "sink_type": "splunk-hec", "url": "http://169.254.169.254", "token": "t"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/v1/replay",
            json={"architecture": arch, "sink_type": "splunk-hec", "url": "https://splunk.local:8088"},
        ).status_code
        == 422
    )
    assert client.post("/api/v1/replay", json={"architecture": arch, "sink_type": "opensearch"}).status_code == 422
    assert (
        client.post(
            "/api/v1/replay",
            json={"architecture": arch, "sink_type": "opensearch", "url": "http://metadata.google.internal"},
        ).status_code
        == 422
    )

    secret_tok = "super-secret-hec-999"

    def _fail_send(*_a: Any, **_kw: Any) -> Any:
        raise SinkError(f"HEC rejected token={secret_tok}")

    monkeypatch.setattr(SplunkHECSink, "send_batch", _fail_send)
    r_scrub = client.post(
        "/api/v1/replay",
        json={
            "architecture": arch,
            "sink_type": "splunk-hec",
            "url": "https://splunk.local:8088/services/collector/event",
            "token": secret_tok,
            "max_events": 5,
            "scale": {"preset": "tiny", "total_actors": 5, "events_per_actor": 1.0, "volume_profile": "compact"},
            "use_llm": False,
        },
    )
    assert r_scrub.status_code == 502
    assert secret_tok not in r_scrub.json()["detail"]
    assert "***" in r_scrub.json()["detail"]

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    udp_port = sock.getsockname()[1]
    try:
        r_ok = client.post(
            "/api/v1/replay",
            json={
                "architecture": arch,
                "sink_type": "syslog-udp",
                "host": "127.0.0.1",
                "port": udp_port,
                "max_events": 5,
                "custom_scenario_prompt": "SQL injection attack on web api",
                "scale": {"preset": "tiny", "total_actors": 5, "events_per_actor": 1.0, "volume_profile": "compact"},
                "use_llm": False,
            },
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["ok"] is True
    finally:
        sock.close()

    assert replay_routes._scrub_secret("k=abc", "abc", None) == "k=***"


def test_live_routes_sink_validation_and_error_branches() -> None:
    client = TestClient(app)
    arch = _minimal_arch_payload()
    client.post("/api/v1/live/stop")

    assert client.post("/api/v1/live/start", json={}).status_code == 400
    assert client.post("/api/v1/live/start", json={"content": "name: [bad", "format": "topology"}).status_code == 422
    assert client.post("/api/v1/live/start", json={"architecture": arch, "sink_type": "wazuh-agent"}).status_code == 422
    assert client.post("/api/v1/live/start", json={"architecture": arch, "sink_type": "syslog-udp"}).status_code == 422
    assert client.post("/api/v1/live/start", json={"architecture": arch, "sink_type": "syslog-tcp"}).status_code == 422
    assert client.post("/api/v1/live/start", json={"architecture": arch, "sink_type": "splunk-hec"}).status_code == 422
    assert (
        client.post(
            "/api/v1/live/start",
            json={"architecture": arch, "sink_type": "splunk-hec", "url": "https://splunk.local:8088"},
        ).status_code
        == 422
    )
    assert client.post("/api/v1/live/start", json={"architecture": arch, "sink_type": "opensearch"}).status_code == 422

    dup_yaml = (
        "id: live_dup\nname: Dup\nactor_category: external_attacker\nsteps:\n"
        "  - {log_source: waf, mitre_tactic: Initial Access, mitre_technique: T1190, event_type: sqli, action: probe}\n"
    )
    assert (
        client.post(
            "/api/v1/live/start",
            json={"architecture": arch, "custom_scenarios_yaml": dup_yaml, "custom_scenarios_yaml_list": [dup_yaml]},
        ).status_code
        == 422
    )

    assert client.post("/api/v1/live/inject", json={"scenario_id": "web_exploit_and_bruteforce"}).status_code == 409
    assert client.post("/api/v1/live/reinject", json={"injection_id": "inj-missing"}).status_code == 404

    try:
        r_start = client.post(
            "/api/v1/live/start",
            json={
                "architecture": arch,
                "sink_type": "preview-only",
                "scale": {"preset": "tiny", "total_actors": 5, "volume_profile": "compact"},
            },
        )
        assert r_start.status_code == 200
        assert client.post("/api/v1/live/inject", json={"scenario_id": "no_such_scenario"}).status_code == 422
        assert (
            client.post("/api/v1/live/actions", json={"action_type": "block_ip", "target": "   "}).status_code == 422
        )
        r_act = client.post("/api/v1/live/actions", json={"action_type": "block_ip", "target": "203.0.113.5"})
        assert r_act.status_code == 200
        r_del = client.request(
            "DELETE",
            "/api/v1/live/actions",
            json={"action_type": "block_ip", "target": "203.0.113.5"},
        )
        assert r_del.status_code == 200 and r_del.json()["removed"] is True
        assert (
            client.post("/api/v1/live/drill/start", json={"scenario_ids": ["no_such_scenario"], "count": 1}).status_code
            == 422
        )
    finally:
        client.post("/api/v1/live/stop")


def test_cli_helper_parsers_and_sink_builders(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SinkError):
        _parse_host_port("")
    assert _parse_host_port("[::1]:5140") == ("::1", 5140)
    assert _parse_host_port("[::1]") == ("::1", 514)
    with pytest.raises(SinkError):
        _parse_host_port("[::1")
    with pytest.raises(SinkError):
        _parse_host_port("[]:514")
    with pytest.raises(SinkError):
        _parse_host_port("[::1]bad")
    with pytest.raises(SinkError):
        _parse_host_port("[::1]:abc")
    with pytest.raises(SinkError):
        _parse_host_port("::1")
    with pytest.raises(SinkError):
        _parse_host_port("host:notaport")
    assert _parse_host_port("127.0.0.1") == ("127.0.0.1", 514)

    with pytest.raises(typer.BadParameter):
        _parse_overrides(["missing_equals"])
    with pytest.raises(typer.BadParameter):
        _parse_overrides(["internal_employee=-1"])
    with pytest.raises(typer.BadParameter):
        _parse_overrides(["unknown_cat=5"])
    assert _parse_overrides(["internal_employee=50"]) == {ActorCategory.INTERNAL_EMPLOYEE: 50}

    with pytest.raises(SinkError):
        _build_sink(
            "syslog-udp",
            "127.0.0.1:514",
            export_fmt="json",
            strip_labels=False,
            token=None,
            username=None,
            password=None,
            index="i",
            verify_tls=True,
        )
    s_tcp = _build_sink(
        "syslog-tcp",
        "127.0.0.1:514",
        export_fmt="wazuh",
        strip_labels=True,
        token=None,
        username=None,
        password=None,
        index="i",
        verify_tls=True,
    )
    assert isinstance(s_tcp, SyslogSink) and s_tcp.line_format == "wazuh_raw"
    s_tcp.close()

    monkeypatch.setenv("SPLUNK_HEC_TOKEN", "hec-env-tok")
    s_splunk = _build_sink(
        "splunk-hec",
        "https://splunk.local:8088",
        export_fmt=None,
        strip_labels=False,
        token=None,
        username=None,
        password=None,
        index="main",
        verify_tls=False,
    )
    assert isinstance(s_splunk, SplunkHECSink)
    s_splunk.close()

    s_os_basic = _build_sink(
        "opensearch",
        "https://os.local:9200",
        export_fmt=None,
        strip_labels=False,
        token=None,
        username="admin",
        password="secret",
        index="logs",
        verify_tls=False,
    )
    assert isinstance(s_os_basic, OpenSearchSink)
    s_os_basic.close()

    monkeypatch.setenv("OPENSEARCH_API_KEY", "os-env-key")
    s_os_key = _build_sink(
        "opensearch",
        "https://os.local:9200",
        export_fmt=None,
        strip_labels=False,
        token=None,
        username=None,
        password=None,
        index="logs",
        verify_tls=False,
    )
    assert isinstance(s_os_key, OpenSearchSink)
    s_os_key.close()


def test_cli_commands_stdin_catalog_predict_and_errors() -> None:
    runner = CliRunner()

    assert runner.invoke(cli_app, ["catalog"]).exit_code == 0

    r_parse = runner.invoke(cli_app, ["parse", "--text", "AWS EKS, WAF, RDS PostgreSQL", "--no-llm"])
    assert r_parse.exit_code == 0

    r_pred = runner.invoke(
        cli_app,
        ["predict", str(EXAMPLES / "enterprise_saas.yaml"), "--override", "internal_employee=20", "--no-llm"],
    )
    assert r_pred.exit_code == 0

    stdin_yaml = "name: StdinMini\ncomponents:\n  - id: waf\n    type: waf\n    zone: dmz\n    exposure: public\n"
    r_audit = runner.invoke(
        cli_app,
        ["audit", "-", "--format", "json", "--fail-on", "none", "--no-llm"],
        input=stdin_yaml,
    )
    assert r_audit.exit_code == 0

    r_rules = runner.invoke(
        cli_app,
        ["rules", "-", "--format", "wazuh", "--no-llm"],
        input=stdin_yaml,
    )
    assert r_rules.exit_code == 0

    r_bad = runner.invoke(
        cli_app,
        ["parse", "--text", "not: [valid: yaml", "--format", "topology", "--no-llm"],
    )
    assert r_bad.exit_code == 1


def test_app_topology_review_rule_and_llm_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    from archsim.llm.client import OpenAICompatibleLLMClient, set_runtime_llm_config

    client = TestClient(app)
    assert client.post("/api/v1/topology/review", json={}).status_code == 400
    assert (
        client.post("/api/v1/topology/review", json={"content": "name: [bad", "format": "topology"}).status_code
        == 422
    )

    arch = _minimal_arch_payload()
    try:
        clear_runtime_llm_config()
        set_runtime_llm_config(None)
        r_rule = client.post("/api/v1/topology/review", json={"architecture": arch, "lang": "ko"})
        assert r_rule.status_code == 200
        assert r_rule.json()["used_llm"] is False

        set_runtime_llm_config(LLMConfig(base_url="https://api.openai.com/v1", model="gpt-4o-mini"))
        monkeypatch.setattr(
            OpenAICompatibleLLMClient,
            "complete_json",
            lambda *_a, **_kw: {
                "score": 88,
                "verdict": "Good",
                "summary": "Reasonable segmentation.",
                "issues": [],
            },
        )
        r_llm = client.post("/api/v1/topology/review", json={"architecture": arch, "lang": "en"})
        assert r_llm.status_code == 200
        assert r_llm.json()["used_llm"] is True and r_llm.json()["score"] == 88
    finally:
        clear_runtime_llm_config()


def test_app_compile_scenarios_validation_and_prompt_path() -> None:
    client = TestClient(app)
    assert client.post("/api/v1/scenarios/compile", json={}).status_code == 400
    assert (
        client.post(
            "/api/v1/scenarios/compile",
            json={"prompt": "SQLi attack", "content": "name: [bad", "format": "topology", "use_llm": False},
        ).status_code
        == 422
    )
    r_ok = client.post(
        "/api/v1/scenarios/compile",
        json={"prompt": "SQL injection against web api then DB exfiltration", "use_llm": False, "num_candidates": 2},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["count"] >= 1


def test_cli_parse_rejects_missing_file_path_but_allows_inline_nl() -> None:
    runner = CliRunner()
    res_missing = runner.invoke(cli_app, ["parse", "/tmp/archsim_does_not_exist_12345.yaml", "--no-llm"])
    assert res_missing.exit_code == 1
    assert "not found" in res_missing.stdout.lower()

    res_rel = runner.invoke(cli_app, ["parse", "missing_topology.tf", "--no-llm"])
    assert res_rel.exit_code == 1
    assert "not found" in res_rel.stdout.lower()

    res_inline = runner.invoke(cli_app, ["parse", "WAF + CI/CD + EKS + PostgreSQL", "--no-llm"])
    assert res_inline.exit_code == 0
