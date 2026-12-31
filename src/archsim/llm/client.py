from __future__ import annotations

import json
import math
import os
import re
import threading
import uuid
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlparse

import openai
from pydantic import BaseModel, Field, SecretStr


class LLMError(RuntimeError):
    """Raised when an external LLM call or JSON response parsing fails."""


def _is_truthy(val: str | None) -> bool:
    return (val or "").strip().lower() in ("1", "true", "yes")


def _read_dotenv_file(dotenv_path: Path | None = None) -> dict[str, str]:
    target = dotenv_path or (Path.cwd() / ".env")
    if not target.is_file():
        return {}

    parsed: dict[str, str] = {}
    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if len(val) >= 2 and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        else:
            comment_idx = re.search(r"\s+#", val)
            if comment_idx is not None:
                val = val[: comment_idx.start()].rstrip()
        parsed[key] = val
    return parsed


def _is_official_provider_base(base_url: str, expected_host: str) -> bool:
    try:
        host = (urlparse(base_url.strip()).hostname or "").lower()
    except ValueError:
        return False
    return host == expected_host


_RUNTIME_OVERRIDE_SET: bool = False
_RUNTIME_OVERRIDE_CFG: LLMConfig | None = None
_LLM_CFG_LOCK = threading.Lock()


def _llm_config_path() -> Path:
    env_p = os.environ.get("ARCHSIM_LLM_CONFIG_PATH", "").strip()
    if env_p:
        return Path(env_p)
    return Path.home() / ".archsim" / "llm_config.json"


def save_persisted_llm_config(mode: str, cfg: LLMConfig | None) -> None:
    """Persist runtime LLM config locally with 0600 permissions (owner-readable only)."""
    if _is_truthy(os.environ.get("ARCHSIM_LLM_DISABLED")):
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
    """Restore persisted runtime LLM config on startup (owner-readable only)."""
    if _is_truthy(os.environ.get("ARCHSIM_LLM_DISABLED")):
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


def set_runtime_llm_config(cfg: LLMConfig | None) -> None:
    """Apply an in-memory runtime LLM override without mutating os.environ or .env."""
    global _RUNTIME_OVERRIDE_SET, _RUNTIME_OVERRIDE_CFG
    _RUNTIME_OVERRIDE_SET = True
    _RUNTIME_OVERRIDE_CFG = cfg


def clear_runtime_llm_config() -> None:
    """Clear any in-memory runtime LLM override and revert to env/.env resolution."""
    global _RUNTIME_OVERRIDE_SET, _RUNTIME_OVERRIDE_CFG
    _RUNTIME_OVERRIDE_SET = False
    _RUNTIME_OVERRIDE_CFG = None


class LLMConfig(BaseModel):
    """Configuration for any OpenAI-compatible chat completions endpoint."""

    api_key: SecretStr | None = None
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    timeout_seconds: float = Field(default=30.0, gt=0.0)
    temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, gt=0)
    max_retries: int = Field(default=2, ge=0, le=5)

    @classmethod
    def from_env(
        cls,
        load_dotenv: bool = True,
        dotenv_path: Path | None = None,
    ) -> LLMConfig | None:
        """Resolve LLM configuration from runtime override or environment/.env, or return None if disabled."""
        if load_dotenv and dotenv_path is None and _RUNTIME_OVERRIDE_SET:
            return _RUNTIME_OVERRIDE_CFG

        if _is_truthy(os.getenv("ARCHSIM_LLM_DISABLED")):
            return None

        non_empty_env = {k: v for k, v in os.environ.items() if v != ""}
        env = {**_read_dotenv_file(dotenv_path), **non_empty_env} if load_dotenv else non_empty_env
        if _is_truthy(env.get("ARCHSIM_LLM_DISABLED")):
            return None

        custom_base = env.get("ARCHSIM_LLM_BASE_URL")
        custom_key = env.get("ARCHSIM_LLM_API_KEY")
        custom_model = env.get("ARCHSIM_LLM_MODEL")
        openai_key = env.get("OPENAI_API_KEY")
        gemini_key = env.get("GEMINI_API_KEY")

        timeout_raw = env.get("ARCHSIM_LLM_TIMEOUT")
        timeout = 30.0
        if timeout_raw:
            try:
                timeout = float(timeout_raw)
                if not math.isfinite(timeout) or timeout <= 0:
                    raise ValueError("must be finite and > 0")
            except ValueError as exc:
                raise LLMError(f"Invalid ARCHSIM_LLM_TIMEOUT '{timeout_raw}': {exc}") from exc

        max_tokens_raw = env.get("ARCHSIM_LLM_MAX_TOKENS")
        max_tokens: int | None = None
        if max_tokens_raw:
            try:
                max_tokens = int(max_tokens_raw)
                if max_tokens <= 0:
                    raise ValueError("must be > 0")
            except ValueError as exc:
                raise LLMError(f"Invalid ARCHSIM_LLM_MAX_TOKENS '{max_tokens_raw}': {exc}") from exc

        if custom_base or custom_key:
            resolved_base = custom_base or "https://api.openai.com/v1"
            if custom_key:
                resolved_key: str | None = custom_key
            elif not custom_base or _is_official_provider_base(resolved_base, "api.openai.com"):
                resolved_key = openai_key or gemini_key
            elif _is_official_provider_base(resolved_base, "generativelanguage.googleapis.com"):
                resolved_key = gemini_key
            else:
                resolved_key = None
            return cls(
                api_key=SecretStr(resolved_key) if resolved_key else None,
                base_url=resolved_base,
                model=custom_model or "gpt-4o-mini",
                timeout_seconds=timeout,
                max_tokens=max_tokens,
            )
        if openai_key:
            return cls(
                api_key=SecretStr(openai_key),
                base_url="https://api.openai.com/v1",
                model=custom_model or "gpt-4o-mini",
                timeout_seconds=timeout,
                max_tokens=max_tokens,
            )
        if gemini_key:
            return cls(
                api_key=SecretStr(gemini_key),
                base_url="https://generativelanguage.googleapis.com/v1beta/openai",
                model=custom_model or "gemini-2.5-flash",
                timeout_seconds=timeout,
                max_tokens=max_tokens,
            )
        return None


class LLMClient(Protocol):
    """Protocol for structured JSON completion clients."""

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Execute a prompt and return a parsed JSON object."""
        ...


def _strip_markdown_fences(raw: str) -> str:
    text = raw.strip()
    match = re.match(r"^```(?:json)?\s*\n?(.*?)\n?```$", text, re.DOTALL | re.IGNORECASE)
    if match:
        return match.group(1).strip()
    return text


class OpenAICompatibleLLMClient:
    """Official OpenAI SDK client supporting OpenAI, Gemini, DeepSeek, Kimi, Ollama, vLLM, and LiteLLM."""

    def __init__(
        self,
        config: LLMConfig,
        http_client: Any = None,
        sleep_fn: Any = None,
    ) -> None:
        self.config = config
        self._sdk = openai.OpenAI(
            api_key=config.api_key.get_secret_value() if config.api_key is not None else "no-key",
            base_url=config.base_url.rstrip("/"),
            timeout=config.timeout_seconds,
            max_retries=config.max_retries,
            http_client=http_client,
        )

    def complete_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        """Send a chat completion request expecting a JSON object response."""
        kwargs: dict[str, Any] = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self.config.max_tokens is not None:
            kwargs["max_tokens"] = self.config.max_tokens

        try:
            resp = self._sdk.chat.completions.create(**kwargs)
        except openai.APIStatusError as exc:
            err_msg = str(exc)[:300]
            sec = self.config.api_key.get_secret_value() if self.config.api_key is not None else ""
            if sec:
                err_msg = err_msg.replace(sec, "***")
            raise LLMError(f"LLM HTTP {exc.status_code}: {err_msg}") from exc
        except openai.OpenAIError as exc:
            raise LLMError(f"LLM request failed: {exc}") from exc

        try:
            content = resp.choices[0].message.content
        except (AttributeError, IndexError, TypeError) as exc:
            raise LLMError(f"Unexpected LLM response envelope: {exc}") from exc

        if not isinstance(content, str) or not content.strip():
            raise LLMError("LLM returned empty message content.")

        cleaned = _strip_markdown_fences(content)
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            raise LLMError(f"LLM returned invalid JSON: {exc}") from exc

        if not isinstance(parsed, dict):
            raise LLMError("LLM JSON output must be a JSON object.")
        return parsed
