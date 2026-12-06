"""MCP tool payload redaction preserving artifact path keys, session tokens, and booleans."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bugarena.core.redaction import scrub_evidence_text

_PRESERVED_PATH_KEYS = frozenset({
    "run_dir",
    "scope_file",
    "report_md",
    "report_pdf",
    "report_json",
    "verify_dir",
    "verify_script",
    "verify_prompt",
    "claims_file",
    "report_path",
    "manifest_path",
    "package_dir",
})

_SENSITIVE_DICT_KEYS = frozenset({
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "x-auth-token",
    "token",
    "secret",
    "password",
    "api_key",
    "apikey",
    "watch_token",
    "csrf_token",
    "cookie_secret",
    "bootstrap_code",
})


def scrub_tool_payload(obj: Any, base_dir: Path | str | None = None) -> Any:
    """Recursively scrub secrets/PII in tool responses while preserving paths, session_token, and booleans."""
    if isinstance(obj, str):
        scrubbed, _ = scrub_evidence_text(obj, base_dir=base_dir)
        return scrubbed
    if isinstance(obj, tuple):
        return [scrub_tool_payload(item, base_dir=base_dir) for item in obj]
    if isinstance(obj, list):
        return [scrub_tool_payload(item, base_dir=base_dir) for item in obj]
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            if k in _PRESERVED_PATH_KEYS:
                out[k] = v
            elif isinstance(k, str) and k.lower() in _SENSITIVE_DICT_KEYS and isinstance(v, str) and v:
                out[k] = "[REDACTED]"
            else:
                out[k] = scrub_tool_payload(v, base_dir=base_dir)
        return out
    return obj
