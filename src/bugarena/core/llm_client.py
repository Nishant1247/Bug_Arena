"""Shared LLM provider routing, constants, and OpenAI-compatible HTTP helpers."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

import httpx

GEMINI_DEFAULT_MODEL = "gemma-4-26b-a4b-it"
GEMINI_MODEL_URL_TEMPLATE = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)
OLLAMA_GENERATE_URL = "http://localhost:11434/api/generate"
OLLAMA_TAGS_URL = "http://localhost:11434/api/tags"


@dataclass(frozen=True)
class OpenAICompatibleProviderConfig:
    """Configuration for an OpenAI-compatible chat completions endpoint."""

    provider_name: str
    chat_url: str
    env_var: str
    default_model: str
    temperature: float | None = 0.2
    max_tokens: int | None = 2048
    model_aliases: tuple[str, ...] = ()
    strip_prefix: str = ""
    skip_temp_prefixes: tuple[str, ...] = ()


OPENAI_COMPATIBLE_PROVIDERS: dict[str, OpenAICompatibleProviderConfig] = {
    "openai": OpenAICompatibleProviderConfig(
        provider_name="OpenAI",
        chat_url="https://api.openai.com/v1/chat/completions",
        env_var="OPENAI_API_KEY",
        default_model="gpt-4o-mini",
        temperature=0.2,
        max_tokens=None,
        skip_temp_prefixes=("o1", "o3", "o4"),
    ),
    "deepseek": OpenAICompatibleProviderConfig(
        provider_name="DeepSeek",
        chat_url="https://api.deepseek.com/chat/completions",
        env_var="DEEPSEEK_API_KEY",
        default_model="deepseek-chat",
        temperature=0.1,
        max_tokens=None,
    ),
    "groq": OpenAICompatibleProviderConfig(
        provider_name="Groq",
        chat_url="https://api.groq.com/openai/v1/chat/completions",
        env_var="GROQ_API_KEY",
        default_model="qwen/qwen3.8-27b",
        temperature=0.2,
        max_tokens=2048,
        model_aliases=("groq", "default"),
    ),
    "grok": OpenAICompatibleProviderConfig(
        provider_name="Grok",
        chat_url="https://api.x.ai/v1/chat/completions",
        env_var="XAI_API_KEY",
        default_model="grok-3-mini",
        temperature=0.2,
        max_tokens=2048,
        strip_prefix="xai/",
    ),
}


def resolve_provider_for_model(
    model: str,
) -> Literal["ollama", "gemini", "grok", "deepseek", "groq", "anthropic", "openai"]:
    """Determine the canonical provider backend for a requested model identifier."""
    m_low = (model or "").lower()
    if m_low.startswith("ollama/") or "ollama" in m_low or "localhost" in m_low:
        return "ollama"
    if "gemini" in m_low or "gemma" in m_low:
        return "gemini"
    if "grok" in m_low or m_low.startswith("xai/"):
        return "grok"
    if "deepseek" in m_low:
        return "deepseek"
    if "groq" in m_low or "llama" in m_low or "qwen" in m_low:
        return "groq"
    if "claude" in m_low:
        return "anthropic"
    return "openai"


def resolve_openai_compatible_model(
    cfg: OpenAICompatibleProviderConfig,
    model: str,
) -> str:
    """Normalize provider aliases and prefixes to the wire model name."""
    clean_model = model
    if cfg.strip_prefix:
        clean_model = clean_model.removeprefix(cfg.strip_prefix)
    if not clean_model or clean_model.lower() in cfg.model_aliases:
        return cfg.default_model
    return clean_model


def _build_chat_payload(
    cfg: OpenAICompatibleProviderConfig,
    *,
    clean_model: str,
    system: str,
    user_prompt: str,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "model": clean_model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": user_prompt},
        ],
    }
    if cfg.temperature is not None and not (
        cfg.skip_temp_prefixes and clean_model.lower().startswith(cfg.skip_temp_prefixes)
    ):
        payload["temperature"] = cfg.temperature
    if cfg.max_tokens is not None:
        payload["max_tokens"] = cfg.max_tokens
    return payload


def _extract_openai_chat_text(data: Any) -> str:
    if not isinstance(data, dict):
        raise TypeError("Response JSON must be an object")
    choices = data["choices"]
    if not isinstance(choices, list) or not choices:
        raise IndexError("Response JSON missing choices[0]")
    first = choices[0]
    if not isinstance(first, dict):
        raise TypeError("Choice item must be an object")
    msg = first["message"]
    if not isinstance(msg, dict):
        raise TypeError("Choice message must be an object")
    return msg.get("content") or ""


async def post_openai_compatible_chat_async(
    cfg: OpenAICompatibleProviderConfig,
    *,
    model: str,
    system: str,
    user_prompt: str,
    timeout_seconds: float,
    client_cls: Callable[..., httpx.AsyncClient] = httpx.AsyncClient,
) -> tuple[str, str | None]:
    """Send an async OpenAI-compatible chat completion request.

    Returns ``(content_text, None)`` on success or ``("", error_message)`` on failure.
    """
    api_key = os.environ.get(cfg.env_var)
    if not api_key:
        return "", f"Missing {cfg.env_var} environment variable"

    clean_model = resolve_openai_compatible_model(cfg, model)
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = _build_chat_payload(
        cfg,
        clean_model=clean_model,
        system=system,
        user_prompt=user_prompt,
    )
    try:
        async with client_cls(timeout=timeout_seconds) as client:
            resp = await client.post(cfg.chat_url, headers=headers, json=payload)
            resp.raise_for_status()
            return _extract_openai_chat_text(resp.json()), None
    except (httpx.HTTPError, KeyError, IndexError, ValueError, TypeError) as exc:
        return "", f"{cfg.provider_name} API error: {exc}"


def post_openai_compatible_chat_sync(
    cfg: OpenAICompatibleProviderConfig,
    *,
    model: str,
    system: str,
    user_prompt: str,
    timeout_seconds: float,
    client_cls: Callable[..., httpx.Client] = httpx.Client,
) -> tuple[str, str | None]:
    """Send a synchronous OpenAI-compatible chat completion request.

    Returns ``(content_text, None)`` on success or ``("", error_message)`` on failure.
    """
    api_key = os.environ.get(cfg.env_var)
    if not api_key:
        return "", f"Missing {cfg.env_var} environment variable"

    clean_model = resolve_openai_compatible_model(cfg, model)
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = _build_chat_payload(
        cfg,
        clean_model=clean_model,
        system=system,
        user_prompt=user_prompt,
    )
    try:
        with client_cls(timeout=timeout_seconds) as client:
            resp = client.post(cfg.chat_url, headers=headers, json=payload)
            resp.raise_for_status()
            return _extract_openai_chat_text(resp.json()), None
    except (httpx.HTTPError, KeyError, IndexError, ValueError, TypeError) as exc:
        return "", f"{cfg.provider_name} API error: {exc}"


async def probe_openai_compatible_async(
    cfg: OpenAICompatibleProviderConfig,
    *,
    timeout_seconds: float = 10.0,
    client_cls: Callable[..., httpx.AsyncClient] = httpx.AsyncClient,
) -> dict[str, Any]:
    """Probe an OpenAI-compatible provider key & endpoint with a minimal completion call."""
    key = os.environ.get(cfg.env_var)
    if not key:
        return {
            "provider": cfg.provider_name,
            "status": "KEY_NOT_FOUND",
            "message": f"{cfg.env_var} is not set.",
        }

    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": cfg.default_model,
        "messages": [{"role": "user", "content": "Hello"}],
        "max_tokens": 5,
    }
    start = time.perf_counter()
    try:
        async with client_cls(timeout=timeout_seconds) as client:
            resp = await client.post(cfg.chat_url, headers=headers, json=payload)
            elapsed = time.perf_counter() - start
            if resp.status_code == 200:
                return {
                    "provider": f"{cfg.provider_name} ({cfg.default_model})",
                    "status": "ONLINE",
                    "latency": f"{elapsed:.2f}s",
                    "message": "Authenticated and responding successfully.",
                }
            return {
                "provider": cfg.provider_name,
                "status": "ERROR",
                "code": resp.status_code,
                "message": resp.text[:120],
            }
    except (httpx.HTTPError, OSError) as exc:
        return {
            "provider": cfg.provider_name,
            "status": "NETWORK_ERROR",
            "message": str(exc),
        }
