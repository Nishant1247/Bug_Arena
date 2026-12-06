"""Secret, PII, path, and structured-value redaction utilities."""

from __future__ import annotations

import os
import re
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import Any

_COOKIE_HEADER_RE = re.compile(
    r'("(?:cookie|set-cookie)"\s*:\s*")([^"\r\n]+)'
    r'|(^(?:cookie|set-cookie)\s*:\s*)([^\r\n]+)',
    re.IGNORECASE | re.MULTILINE,
)
_COOKIE_KV_RE = re.compile(
    r"(?i)\b(cookie|set-cookie|sessionid|phpsessid|asp\.net_sessionid|csrftoken|jsessionid|connect\.sid|sid|jwt|auth_token|id_token|access_token)\s*[:=]\s*([^\r\n\"',;}]+)"
)
_AUTH_HEADER_RE = re.compile(
    r'(?:^|(?<=[\s{,`]))("?(?:authorization|proxy-authorization|x-api-key|x-goog-api-key|x-auth-token)"?\s*:\s*"?)(?!\*\*|\s*\[REDACTED)([^\r\n",}]+)',
    re.IGNORECASE | re.MULTILINE,
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)")

DEFAULT_SENSITIVE_KEY_RE = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|apikey|authorization|cookie)",
    re.IGNORECASE,
)


def scrub_sensitive_data(
    text: str,
    sensitive_patterns: Sequence[str] | None = None,
    base_dir: str | Path | None = None,
) -> str:
    """
    Scrub sensitive tokens, API keys, URLs, and absolute paths from output or error logs.
    """
    if not text:
        return ""

    scrubbed = text
    if sensitive_patterns:
        for pat in sensitive_patterns:
            if pat and len(pat) > 3:
                scrubbed = scrubbed.replace(pat, "[REDACTED]")

    # Redact base_dir variants BEFORE generic home-directory regexes
    if base_dir:
        raw_base = str(base_dir)
        base_p = Path(raw_base)
        candidates = {
            raw_base,
            raw_base.replace("\\", "/"),
            raw_base.replace("/", "\\"),
            base_p.as_posix(),
            str(base_p.resolve()),
            base_p.resolve().as_posix(),
        }
        flags = re.IGNORECASE if os.name == "nt" else 0
        for variant in sorted((c for c in candidates if c), key=len, reverse=True):
            scrubbed = re.sub(re.escape(variant), "[WORKSPACE]", scrubbed, flags=flags)

    # Redact provider API keys and tokens
    scrubbed = re.sub(r"gh[pousr]_[A-Za-z0-9_]{16,}", "[REDACTED_GITHUB_TOKEN]", scrubbed)
    scrubbed = re.sub(r"glpat-[A-Za-z0-9_-]{12,}", "[REDACTED_GITLAB_TOKEN]", scrubbed)
    scrubbed = re.sub(r"xox[baprs]-[A-Za-z0-9-]{10,}", "[REDACTED_SLACK_TOKEN]", scrubbed)
    scrubbed = re.sub(r"hf_[A-Za-z0-9]{16,}", "[REDACTED_HF_TOKEN]", scrubbed)
    scrubbed = re.sub(r"sk-[A-Za-z0-9_-]{20,}", "[REDACTED_API_KEY]", scrubbed)
    scrubbed = re.sub(r"AIza[0-9A-Za-z_-]{16,}", "[REDACTED_GEMINI_KEY]", scrubbed)
    scrubbed = re.sub(r"xai-[A-Za-z0-9_-]{16,}", "[REDACTED_XAI_KEY]", scrubbed)
    scrubbed = re.sub(r"gsk_[A-Za-z0-9]{48,}", "[REDACTED_GROQ_KEY]", scrubbed)
    scrubbed = re.sub(r"AKIA[0-9A-Z]{16}", "[REDACTED_AWS_KEY]", scrubbed)
    scrubbed = re.sub(
        r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+",
        "[REDACTED_JWT]",
        scrubbed,
    )
    scrubbed = re.sub(
        r"Bearer\s+[A-Za-z0-9_\-\.~+/]+=*",
        "Bearer [REDACTED_TOKEN]",
        scrubbed,
        flags=re.IGNORECASE,
    )

    # Redact remaining absolute home paths (both '\' and '/' on Windows/POSIX)
    scrubbed = re.sub(r"[a-zA-Z]:[/\\][Uu]sers[/\\][^/\s\\]+", "[REDACTED_PATH]", scrubbed)
    scrubbed = re.sub(r"/(?:home|Users)/[^/\s]+", "[REDACTED_PATH]", scrubbed)

    return scrubbed


def scrub_evidence_text(
    text: str,
    *,
    base_dir: Path | str | None = None,
    sensitive_patterns: Sequence[str] | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Scrub secrets, cookies, authorization headers, emails, and phones, returning redaction records."""
    redactions: list[dict[str, str]] = []
    scrubbed = scrub_sensitive_data(
        text,
        sensitive_patterns=sensitive_patterns,
        base_dir=base_dir,
    )
    if scrubbed != text:
        redactions.append({"kind": "token_or_path", "count": "1+"})

    rules: tuple[tuple[str, re.Pattern[str], Any], ...] = (
        ("auth_header", _AUTH_HEADER_RE, r"\1[REDACTED_AUTH]"),
        (
            "cookie_header",
            _COOKIE_HEADER_RE,
            lambda m: f"{m.group(1) or m.group(3)}[REDACTED_COOKIE]",
        ),
        ("cookie_or_session", _COOKIE_KV_RE, r"\1=[REDACTED_COOKIE]"),
        ("email", _EMAIL_RE, "[REDACTED_EMAIL]"),
        ("phone", _PHONE_RE, "[REDACTED_PHONE]"),
    )
    for kind, pattern, repl in rules:
        new_text, n = pattern.subn(repl, scrubbed)
        if n:
            redactions.append({"kind": kind, "count": str(n)})
            scrubbed = new_text

    return scrubbed, redactions


def redact_sensitive_value(
    obj: Any,
    *,
    base_dir: Path | str | None = None,
    sensitive_patterns: Sequence[str] = (),
    pattern_replacement: str = "[REDACTED_SECRET]",
    key_pattern: re.Pattern[str] | None = DEFAULT_SENSITIVE_KEY_RE,
    exact_keys: Collection[str] = (),
    preserved_keys: Collection[str] = (),
    scrub_strings: bool = True,
    scrub_keys: bool = False,
    redact_empty: bool = False,
    key_redaction_token: str = "[REDACTED]",
) -> Any:
    """Recursively redact sensitive dict keys, secrets, and PII across nested structures."""
    exact_lower = {k.lower() for k in exact_keys}
    preserved_lower = {k.lower() for k in preserved_keys}

    def _scrub_str(value: str) -> str:
        out = value
        if sensitive_patterns:
            for pat in sensitive_patterns:
                if pat and len(pat) > 3:
                    out = out.replace(pat, pattern_replacement)
        cleaned, _ = scrub_evidence_text(out, base_dir=base_dir)
        return cleaned

    def _walk(node: Any) -> Any:
        if isinstance(node, Mapping):
            result: dict[Any, Any] = {}
            for k, v in node.items():
                k_str = str(k)
                k_low = k_str.lower()
                out_key = _scrub_str(k) if (scrub_keys and isinstance(k, str)) else k
                is_preserved = k_low in preserved_lower
                matches_key = (
                    not is_preserved
                    and (
                        k_low in exact_lower
                        or (key_pattern is not None and key_pattern.search(k_str) is not None)
                    )
                )
                if matches_key and (redact_empty or (v is not None and v != "")):
                    result[out_key] = key_redaction_token
                else:
                    result[out_key] = _walk(v)
            return result
        if isinstance(node, (list, tuple)):
            return [_walk(item) for item in node]
        if isinstance(node, str) and scrub_strings:
            return _scrub_str(node)
        return node

    return _walk(obj)
