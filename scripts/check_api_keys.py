"""Live API connectivity and key verification script for BugArena."""

import argparse
import asyncio
import os
import sys
import time
from pathlib import Path

import httpx

# Add src to sys.path
root_dir = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root_dir / "src"))

from bugarena.config import load_env_file
from bugarena.core.llm_client import (
    GEMINI_DEFAULT_MODEL,
    GEMINI_MODEL_URL_TEMPLATE,
    OLLAMA_TAGS_URL,
    OPENAI_COMPATIBLE_PROVIDERS,
    probe_openai_compatible_async,
)


async def check_gemini() -> dict:
    key = os.environ.get("GEMINI_API_KEY")
    if not key:
        return {"provider": "Google Gemini", "status": "KEY_NOT_FOUND", "message": "GEMINI_API_KEY is not set."}

    url = GEMINI_MODEL_URL_TEMPLATE.format(model=GEMINI_DEFAULT_MODEL)
    headers = {"x-goog-api-key": key, "Content-Type": "application/json"}
    payload = {"contents": [{"role": "user", "parts": [{"text": "Hello"}]}], "generationConfig": {"maxOutputTokens": 5}}

    start = time.perf_counter()
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            elapsed = time.perf_counter() - start
            if resp.status_code == 200:
                return {
                    "provider": f"Google Gemini ({GEMINI_DEFAULT_MODEL})",
                    "status": "ONLINE",
                    "latency": f"{elapsed:.2f}s",
                    "message": "Authenticated and responding successfully.",
                }
            else:
                return {
                    "provider": "Google Gemini",
                    "status": "ERROR",
                    "code": resp.status_code,
                    "message": resp.text[:120],
                }
    except (httpx.HTTPError, OSError) as exc:
        return {"provider": "Google Gemini", "status": "NETWORK_ERROR", "message": str(exc)}


async def check_openai() -> dict:
    return await probe_openai_compatible_async(
        OPENAI_COMPATIBLE_PROVIDERS["openai"],
        client_cls=httpx.AsyncClient,
    )


async def check_deepseek() -> dict:
    return await probe_openai_compatible_async(
        OPENAI_COMPATIBLE_PROVIDERS["deepseek"],
        client_cls=httpx.AsyncClient,
    )


async def check_groq() -> dict:
    return await probe_openai_compatible_async(
        OPENAI_COMPATIBLE_PROVIDERS["groq"],
        client_cls=httpx.AsyncClient,
    )


async def check_ollama() -> dict:
    url = OLLAMA_TAGS_URL
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            resp = await client.get(url)
            if resp.status_code == 200:
                try:
                    data = resp.json()
                except ValueError:
                    return {
                        "provider": "Local Ollama",
                        "status": "ERROR",
                        "code": resp.status_code,
                        "message": "Invalid JSON response from localhost:11434.",
                    }
                if not isinstance(data, dict):
                    return {
                        "provider": "Local Ollama",
                        "status": "ERROR",
                        "code": resp.status_code,
                        "message": "Unexpected payload format from localhost:11434.",
                    }
                models = [m.get("name") for m in data.get("models", []) if isinstance(m, dict)]
                return {
                    "provider": "Local Ollama",
                    "status": "ONLINE",
                    "message": f"Connected. Installed models: {models[:3]}",
                }
            return {
                "provider": "Local Ollama",
                "status": "ERROR",
                "code": resp.status_code,
                "message": f"Unexpected HTTP {resp.status_code}: {resp.text[:120]}",
            }
    except (httpx.HTTPError, OSError):
        return {"provider": "Local Ollama", "status": "OFFLINE", "message": "Not running on localhost:11434."}


def _dry_run_results() -> list[dict]:
    env_checks = [
        ("Google Gemini", "GEMINI_API_KEY"),
        ("OpenAI", "OPENAI_API_KEY"),
        ("DeepSeek", "DEEPSEEK_API_KEY"),
        ("Groq", "GROQ_API_KEY"),
    ]
    results = [
        {
            "provider": provider,
            "status": "DRY_RUN" if os.environ.get(var) else "KEY_NOT_FOUND",
            "message": f"{var} is {'set' if os.environ.get(var) else 'not set'} (live request skipped).",
        }
        for provider, var in env_checks
    ]
    results.append(
        {
            "provider": "Local Ollama",
            "status": "DRY_RUN",
            "message": f"Would probe {OLLAMA_TAGS_URL} (live request skipped).",
        }
    )
    return results


async def main(dry_run: bool = False, env_file: str | None = None):
    if env_file:
        load_env_file(env_file)

    print("\n=======================================================")
    print("        BugArena Multi-Agent API Status Check          ")
    print("=======================================================\n")

    if dry_run:
        results = _dry_run_results()
    else:
        results = await asyncio.gather(
            check_gemini(),
            check_openai(),
            check_deepseek(),
            check_groq(),
            check_ollama(),
        )

    for r in results:
        status = r["status"]
        provider = r["provider"]
        msg = r["message"]
        latency = f" ({r['latency']})" if "latency" in r else ""

        if status == "ONLINE":
            print(f" [ONLINE]  {provider}{latency} -> {msg}")
        elif status == "DRY_RUN":
            print(f" [DRY_RUN] {provider} -> {msg}")
        elif status == "KEY_NOT_FOUND":
            print(f" [WAITING] {provider} -> {msg}")
        elif status == "OFFLINE":
            print(f" [OFFLINE] {provider} -> {msg}")
        else:
            print(f" [ERROR]   {provider} -> {msg}")

    config_hint = Path.home() / ".gemini" / "config" / "mcp_config.json"
    print("\n-------------------------------------------------------")
    print("To activate any provider, add your key to `.env` or:")
    print(str(config_hint))
    print("=======================================================\n")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check BugArena LLM provider connectivity.")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate environment key presence without sending live network requests.",
    )
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional path to a .env file to load before checking.",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_args()
    asyncio.run(main(dry_run=args.dry_run, env_file=args.env_file))
