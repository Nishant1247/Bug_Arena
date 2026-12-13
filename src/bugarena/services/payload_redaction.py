"""MCP tool payload redaction preserving artifact path keys, session tokens, and booleans."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from bugarena.core.redaction import redact_sensitive_value

_PRESERVED_PATH_KEYS = frozenset(
    {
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
    }
)

_SENSITIVE_DICT_KEYS = frozenset(
    {
        "cookie",
        "set-cookie",
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-goog-api-key",
        "x-auth-token",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "secret",
        "client_secret",
        "private_key",
        "password",
        "passwd",
        "api_key",
        "api-key",
        "apikey",
        "watch_token",
        "csrf_token",
        "cookie_secret",
        "bootstrap_code",
    }
)


def scrub_tool_payload(obj: Any, base_dir: Path | str | None = None) -> Any:
    """Recursively scrub secrets/PII in tool responses while preserving paths, session_token, and booleans."""
    return redact_sensitive_value(
        obj,
        base_dir=base_dir,
        key_pattern=None,
        exact_keys=_SENSITIVE_DICT_KEYS,
        artifact_path_keys=_PRESERVED_PATH_KEYS,
    )
