from __future__ import annotations

import ipaddress
import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse, urlunparse

import httpx
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, SecretStr

from archsim import __version__
from archsim.llm.client import LLMConfig, LLMError, set_runtime_llm_config

router = APIRouter(tags=["llm"])
_LLM_CFG_LOCK = threading.Lock()
_BLOCKED_METADATA_HOSTS = frozenset({"169.254.169.254", "169.254.170.2", "fd00:ec2::254", "metadata.google.internal", "metadata.goog"})


def _is_llm_disabled_env() -> bool:
    return os.environ.get("ARCHSIM_LLM_DISABLED", "").strip().lower() in ("1", "true", "yes")


def _validate_outbound_url(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(status_code=422, detail="Endpoint URL must use http:// or https:// with a valid host.")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if host in _BLOCKED_METADATA_HOSTS:
        raise HTTPException(status_code=422, detail="Cloud metadata endpoints are not allowed.")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if str(ip) in _BLOCKED_METADATA_HOSTS:
            raise HTTPException(status_code=422, detail="Cloud metadata endpoints are not allowed.")
    except ValueError:
        pass
    return raw_url

LLM_PROVIDER_PRESETS: dict[str, dict[str, Any]] = {
    "gemini": {
        "label": "Google Gemini",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "default_model": "gemini-2.5-flash",
        "models": ["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"],
    },
    "openai": {
        "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "default_model": "gpt-4o-mini",
        "models": ["gpt-4o-mini", "gpt-4o", "gpt-4.1-mini", "gpt-4.1"],
    },
    "deepseek": {
        "label": "DeepSeek",
        "base_url": "https://api.deepseek.com/v1",
        "default_model": "deepseek-chat",
        "models": ["deepseek-chat", "deepseek-reasoner", "deepseek-flash"],
    },
    "kimi": {
        "label": "Kimi (Moonshot AI)",
        "base_url": "https://api.moonshot.ai/v1",
        "default_model": "kimi-k2-0711-preview",
        "models": ["kimi-k2-0711-preview", "moonshot-v1-8k", "moonshot-v1-32k", "moonshot-v1-128k"],
    },
    "anthropic": {
        "label": "Anthropic Claude",
        "base_url": "https://api.anthropic.com/v1",
        "default_model": "claude-sonnet-4-20250514",
        "models": ["claude-sonnet-4-20250514", "claude-3-5-haiku-latest"],
    },
    "qwen": {
        "label": "Qwen (Alibaba DashScope)",
        "base_url": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        "default_model": "qwen-plus",
        "models": ["qwen-plus", "qwen-max", "qwen-turbo", "qwen2.5-72b-instruct"],
    },
    "xai": {
        "label": "xAI Grok",
        "base_url": "https://api.x.ai/v1",
        "default_model": "grok-3-mini",
        "models": ["grok-3-mini", "grok-3"],
    },
    "groq": {
        "label": "Groq",
        "base_url": "https://api.groq.com/openai/v1",
        "default_model": "llama-3.3-70b-versatile",
        "models": ["llama-3.3-70b-versatile", "llama-3.1-8b-instant", "deepseek-r1-distill-llama-70b"],
    },
    "openrouter": {
        "label": "OpenRouter (300+ Models)",
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "openai/gpt-4o-mini",
        "models": [
            "openai/gpt-4o-mini",
            "anthropic/claude-3.5-sonnet",
            "deepseek/deepseek-chat",
            "moonshotai/kimi-k2",
            "google/gemini-2.5-flash",
        ],
    },
    "together": {
        "label": "Together AI",
        "base_url": "https://api.together.xyz/v1",
        "default_model": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "models": ["meta-llama/Llama-3.3-70B-Instruct-Turbo", "deepseek-ai/DeepSeek-V3"],
    },
    "mistral": {
        "label": "Mistral AI",
        "base_url": "https://api.mistral.ai/v1",
        "default_model": "mistral-small-latest",
        "models": ["mistral-small-latest", "mistral-large-latest"],
    },
}


class LLMRuntimeConfigRequest(BaseModel):
    mode: Literal[
        "rule",
        "ollama",
        "gemini",
        "openai",
        "deepseek",
        "kimi",
        "anthropic",
        "qwen",
        "xai",
        "groq",
        "openrouter",
        "together",
        "mistral",
        "custom",
    ]
    model: str | None = Field(default=None, max_length=120)
    base_url: str | None = Field(default=None, max_length=300)
    api_key: str | None = Field(default=None, max_length=300)


def redact_url_for_health(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.hostname:
        return None
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname and not parsed.hostname.startswith("[") else parsed.hostname
    netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
    return urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


def probe_local_ollama_models(base_host: str = "http://127.0.0.1:11434") -> tuple[bool, list[str]]:
    try:
        resp = httpx.get(f"{base_host}/api/tags", timeout=0.8)
        if resp.status_code != 200:
            return False, []
        data = resp.json()
        models = [
            str(m["name"])
            for m in data.get("models", [])
            if isinstance(m, dict) and m.get("name")
        ]
        return True, models
    except Exception:
        return False, []


def infer_llm_mode(cfg: LLMConfig | None) -> str:
    if cfg is None:
        return "rule"
    base = (cfg.base_url or "").lower()
    if "11434" in base or "ollama" in base:
        return "ollama"
    if "generativelanguage.googleapis.com" in base:
        return "gemini"
    if "api.openai.com" in base:
        return "openai"
    if "api.deepseek.com" in base:
        return "deepseek"
    if "moonshot." in base:
        return "kimi"
    if "api.anthropic.com" in base:
        return "anthropic"
    if "dashscope" in base:
        return "qwen"
    if "api.x.ai" in base:
        return "xai"
    if "api.groq.com" in base:
        return "groq"
    if "openrouter.ai" in base:
        return "openrouter"
    if "together.xyz" in base:
        return "together"
    if "mistral.ai" in base:
        return "mistral"
    return "custom"


class LLMModelsFetchRequest(BaseModel):
    provider: str = Field(default="custom", max_length=64)
    base_url: str | None = Field(default=None, max_length=300)
    api_key: str | None = Field(default=None, max_length=300)


@router.post("/api/v1/llm/models")
def api_fetch_provider_models(req: LLMModelsFetchRequest) -> dict[str, Any]:
    """Query an OpenAI-compatible provider's /models endpoint for all currently available models."""
    preset = LLM_PROVIDER_PRESETS.get(req.provider)
    raw_url = (req.base_url or "").strip() or (str(preset["base_url"]) if preset else "")
    if raw_url and "://" not in raw_url:
        raw_url = f"https://{raw_url}"
    if not raw_url:
        raise HTTPException(status_code=422, detail="Provide a provider endpoint URL to fetch models.")
    _validate_outbound_url(raw_url)

    key = (req.api_key or "").strip()
    if not key:
        try:
            cur_cfg = LLMConfig.from_env()
            if cur_cfg and cur_cfg.base_url.rstrip("/") == raw_url.rstrip("/") and cur_cfg.api_key is not None:
                key = cur_cfg.api_key.get_secret_value()
        except LLMError:
            pass

    headers: dict[str, str] = {"Accept": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    models_url = raw_url.rstrip("/") + "/models"

    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.get(models_url, headers=headers)
        if resp.status_code >= 400:
            body_snip = resp.text[:160]
            if key:
                body_snip = body_snip.replace(key, "***")
            raise HTTPException(
                status_code=502,
                detail=f"Provider /models returned HTTP {resp.status_code} ({body_snip})",
            )
        payload = resp.json()
        raw_list = payload.get("data", []) if isinstance(payload, dict) else []
        ids = sorted(
            {
                str(m.get("id")).strip()
                for m in raw_list
                if isinstance(m, dict) and m.get("id") and str(m.get("id")).strip()
            }
        )
        return {"models": ids, "count": len(ids), "source": "live"}
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError) as exc:
        msg = str(exc)
        if key:
            msg = msg.replace(key, "***")
        raise HTTPException(status_code=502, detail=f"Failed to fetch models: {msg}") from exc


@router.get("/api/v1/llm/status")
def api_llm_status() -> dict[str, Any]:
    try:
        cfg = LLMConfig.from_env()
    except (LLMError, ValueError, TypeError):
        cfg = None
    ollama_ok, ollama_models = probe_local_ollama_models()
    return {
        "version": __version__,
        "mode": infer_llm_mode(cfg),
        "llm_enabled": cfg is not None,
        "llm_model": cfg.model if cfg else None,
        "llm_base_url": redact_url_for_health(cfg.base_url) if cfg else None,
        "ollama_available": ollama_ok,
        "ollama_models": ollama_models,
        "providers": LLM_PROVIDER_PRESETS,
    }


def _llm_config_path() -> Path:
    env_p = os.environ.get("ARCHSIM_LLM_CONFIG_PATH", "").strip()
    if env_p:
        return Path(env_p)
    return Path.home() / ".archsim" / "llm_config.json"


def _save_persisted_llm_config(mode: str, cfg: LLMConfig | None) -> None:
    if _is_llm_disabled_env():
        return
    path = _llm_config_path()
    with _LLM_CFG_LOCK:
        try:
            if mode == "rule" or cfg is None:
                if path.is_file():
                    path.unlink()
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "mode": mode,
                "model": cfg.model,
                "base_url": cfg.base_url,
                "api_key": cfg.api_key.get_secret_value() if cfg.api_key is not None else "",
                "timeout_seconds": cfg.timeout_seconds,
            }
            data_bytes = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
            try:
                fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data_bytes)
                tmp.replace(path)
            finally:
                if tmp.exists():
                    tmp.unlink(missing_ok=True)
        except OSError:
            pass


def load_persisted_llm_config() -> None:
    """Restore persisted runtime LLM config on server startup (owner-readable only)."""
    if _is_llm_disabled_env():
        return
    if any(
        os.environ.get(k)
        for k in ("OPENAI_API_KEY", "GEMINI_API_KEY", "ARCHSIM_LLM_API_KEY", "ARCHSIM_LLM_BASE_URL")
    ):
        return
    path = _llm_config_path()
    if not path.is_file():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("mode") == "rule":
            return
        model = str(data.get("model") or "").strip()
        base_url = str(data.get("base_url") or "").strip()
        raw_key = str(data.get("api_key") or "").strip()
        timeout = float(data.get("timeout_seconds") or 60.0)
        if not model or not base_url:
            return
        set_runtime_llm_config(
            LLMConfig(
                api_key=SecretStr(raw_key) if raw_key else None,
                base_url=base_url,
                model=model,
                timeout_seconds=timeout,
            )
        )
    except (OSError, ValueError, TypeError, LLMError):
        pass


@router.post("/api/v1/llm/config")
def api_set_llm_config(req: LLMRuntimeConfigRequest) -> dict[str, Any]:
    if req.mode == "rule":
        set_runtime_llm_config(None)
        _save_persisted_llm_config("rule", None)
    elif req.mode == "ollama":
        ollama_ok, ollama_models = probe_local_ollama_models()
        chosen_model = (req.model or "").strip() or (ollama_models[0] if ollama_models else "llama3.1:latest")
        raw_url = (req.base_url or "").strip()
        if raw_url and "://" not in raw_url:
            raw_url = f"http://{raw_url}"
        base_url = _validate_outbound_url(raw_url or "http://127.0.0.1:11434/v1")
        new_cfg = LLMConfig(
            api_key=SecretStr("ollama"),
            base_url=base_url,
            model=chosen_model,
            timeout_seconds=90.0,
        )
        set_runtime_llm_config(new_cfg)
        _save_persisted_llm_config("ollama", new_cfg)
        return {
            "version": __version__,
            "mode": "ollama",
            "llm_enabled": True,
            "llm_model": chosen_model,
            "llm_base_url": redact_url_for_health(base_url),
            "ollama_available": ollama_ok,
            "ollama_models": ollama_models,
        }
    elif req.mode in LLM_PROVIDER_PRESETS:
        preset = LLM_PROVIDER_PRESETS[req.mode]
        key = (req.api_key or "").strip()
        raw_url = (req.base_url or "").strip()
        if raw_url and "://" not in raw_url:
            raw_url = f"https://{raw_url}"
        base_url = _validate_outbound_url(raw_url or str(preset["base_url"]))
        if not key:
            try:
                cur_cfg = LLMConfig.from_env()
                if cur_cfg and cur_cfg.base_url.rstrip("/") == base_url.rstrip("/") and cur_cfg.api_key is not None:
                    key = cur_cfg.api_key.get_secret_value()
            except LLMError:
                pass
        if not key:
            raise HTTPException(status_code=422, detail=f"{preset['label']} requires an API key.")
        model = (req.model or "").strip() or str(preset["default_model"])
        new_cfg = LLMConfig(api_key=SecretStr(key), base_url=base_url, model=model, timeout_seconds=60.0)
        set_runtime_llm_config(new_cfg)
        _save_persisted_llm_config(req.mode, new_cfg)
    else:
        raw_url = (req.base_url or "").strip()
        if raw_url and "://" not in raw_url:
            raw_url = f"https://{raw_url}"
        model = (req.model or "").strip()
        if not raw_url or not model:
            raise HTTPException(status_code=422, detail="Custom mode requires both base_url and model.")
        raw_url = _validate_outbound_url(raw_url)
        key = (req.api_key or "").strip()
        new_cfg = LLMConfig(
            api_key=SecretStr(key) if key else None,
            base_url=raw_url,
            model=model,
            timeout_seconds=60.0,
        )
        set_runtime_llm_config(new_cfg)
        _save_persisted_llm_config("custom", new_cfg)

    cfg = LLMConfig.from_env()
    return {
        "version": __version__,
        "mode": infer_llm_mode(cfg),
        "llm_enabled": cfg is not None,
        "llm_model": cfg.model if cfg else None,
        "llm_base_url": redact_url_for_health(cfg.base_url) if cfg else None,
    }
