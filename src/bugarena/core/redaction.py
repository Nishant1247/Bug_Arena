"""Secret, PII, path, and structured-value redaction utilities."""

from __future__ import annotations

import base64
import binascii
import os
import re
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import unquote

# Keep the sensitive query parameter and its delimiters, including the next field.
_SESSION_KEYS = (
    r"cookie|set-cookie|sessionid|phpsessid|asp\.net_sessionid|csrftoken|"
    r"jsessionid|connect\.sid|sid|jwt|auth_token|id_token|access_token"
)
_ASSIGNMENT_KEYS = (
    r"token|refresh_token|session_token|auth_token|id_token|access_token|api[_-]?key|"
    r"secret|password|passwd|client_secret|private_key|cookie_secret|signing_key|"
    r"encryption_key|webhook_secret"
)
_SECRET_KEYS = rf"{_SESSION_KEYS}|{_ASSIGNMENT_KEYS}|auth|authorization"
_QUERY_RE = re.compile(
    rf"""([?&](?:{_SECRET_KEYS})=)(?!\[REDACTED\](?:[&#\s"']|$))[^&\s#"']+""", re.IGNORECASE
)
# Logfmt assignments and quoted JSON fields. Leave query delimiters, comparisons,
# empty values and non-string JSON fields to their respective parsers.
_ASSIGNMENT_RE = re.compile(
    rf"""(?<![\w?&-])(["']?(?:{_ASSIGNMENT_KEYS})["']?[ \t]*(?:=(?!=)|:(?=[ \t]*["']))[ \t]*)"""
    r"""("(?:\\.|[^"\\\r\n])+"|'(?:\\.|[^'\\\r\n])+'|[^\s,"';&)}]+)""",
    re.IGNORECASE,
)
_USERINFO_RE = re.compile(r"(://)[^/\s:@?#]*:[^/\s@?#]*@")
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?"
    r"(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|\Z)",
    re.DOTALL,
)
_PROVIDER_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:"
    r"(?P<GITHUB_TOKEN>gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})"
    r"|(?P<GITLAB_TOKEN>glpat[-_][A-Za-z0-9_-]{12,})"
    r"|(?P<SLACK_TOKEN>xox[baprs][-_][A-Za-z0-9_-]{10,})"
    r"|(?P<HF_TOKEN>hf_[A-Za-z0-9]{16,})"
    r"|(?P<API_KEY>(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|sk-[A-Za-z0-9_-]{16,})"
    r"|(?P<GEMINI_KEY>AIza[0-9A-Za-z_-]{16,})"
    r"|(?P<XAI_KEY>xai-[A-Za-z0-9_-]{16,})"
    r"|(?P<GROQ_KEY>gsk_[A-Za-z0-9]{48,})"
    r"|(?P<AWS_KEY>(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9]))"
    r"|(?P<JWT>eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+)"
    r")"
)
_AUTH_SCHEME_RE = re.compile(
    r"\b(Bearer|Basic)[ \t]+(?!(?:authentication|authorization|token) (?:required|header|is)\b)"
    r"([A-Za-z0-9._~+/%-]+=*)",
    re.IGNORECASE | re.ASCII,
)

# Anchor the start of each candidate. Retrying from every character in a long
# identifier with no percent escape would make the scan quadratic.
_URL_ENCODED_RE = re.compile(
    r"(?<![A-Za-z0-9_.~+-])[A-Za-z0-9_.~+-]*%[0-9A-Fa-f]{2}[A-Za-z0-9_.~+%=-]*"
)
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9_+/-])[A-Za-z0-9+/_-]{10,}={0,2}(?![A-Za-z0-9_+/-])")
_DECODED_KEY_RE = re.compile(rf"""\b(?:{_SECRET_KEYS})\b["']?\s*[:=]""", re.IGNORECASE)
_ENCODED_MARKER = "[REDACTED_ENCODED_SECRET]"

_WINDOWS_HOME_RE = re.compile(r"""[a-z]:[/\\]+users[/\\]+[^/\s\\"'\x00-\x1f]+""", re.IGNORECASE)
_POSIX_HOME_RE = re.compile(r"""/(?:home|Users)/[^/\s"'\x00-\x1f]+""")
DEFAULT_SENSITIVE_KEY_RE = re.compile(
    r"token|secret|password|passwd|api[_-]?key|authorization|cookie", re.IGNORECASE
)


def _decode_base64(value: str) -> str | None:
    """Accept standard and URL-safe Base64, including omitted padding."""
    if len(value) % 4 == 1 or (("+" in value or "/" in value) and ("-" in value or "_" in value)):
        return None
    padded = value if "=" in value else value + "=" * (-len(value) % 4)
    try:
        return base64.b64decode(padded, altchars=b"-_", validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None


def _replace_auth(match: re.Match[str]) -> str:
    scheme, token = match.groups()
    # "Basic setup" is ordinary prose. A Basic credential encodes user:password.
    if (
        scheme.lower() == "basic"
        and token.isalpha()
        and (token.islower() or token.istitle() or token.isupper())
        and ":" not in (_decode_base64(token) or "")
    ):
        return match[0]
    return f"{scheme} [REDACTED_TOKEN]"


def _replace_assignment(match: re.Match[str]) -> str:
    prefix, value = match.groups()
    quote = value[0] if value[0] in "\"'" else ""
    return f"{prefix}{quote}[REDACTED]{quote}"


_Replacement = str | Callable[[re.Match[str]], str]


def _direct_rules(text: str) -> Iterator[tuple[re.Pattern[str], _Replacement]]:
    """Use cheap literal checks to skip irrelevant scans of common log lines."""
    if "-----BEGIN" in text:
        yield _PRIVATE_KEY_RE, "[REDACTED_PRIVATE_KEY]"
    if "://" in text and "@" in text:
        yield _USERINFO_RE, r"\1[REDACTED_CREDENTIALS]@"
    if "?" in text or "&" in text:
        yield _QUERY_RE, r"\1[REDACTED]"
    if "=" in text or (":" in text and ('"' in text or "'" in text)):
        yield _ASSIGNMENT_RE, _replace_assignment
    if " " in text or "\t" in text:
        yield _AUTH_SCHEME_RE, _replace_auth
    if len(text) >= 15 and any(
        prefix in text for prefix in ("_", "-", "AIza", "AKIA", "ASIA", "eyJ")
    ):
        yield _PROVIDER_RE, lambda m: f"[REDACTED_{m.lastgroup}]"


def _has_direct_secret(text: str) -> bool:
    for pattern, replacement in _direct_rules(text):
        if callable(replacement):
            if any(replacement(m) != m[0] for m in pattern.finditer(text)):
                return True
        elif pattern.search(text):
            return True
    return False


def _is_secret_base64(candidate: str) -> bool:
    decoded = _decode_base64(candidate)
    return bool(decoded and (_DECODED_KEY_RE.search(decoded) or _has_direct_secret(decoded)))


def _is_secret_url_segment(candidate: str) -> bool:
    decoded = unquote(candidate)
    return bool(
        _DECODED_KEY_RE.search(decoded)
        or _has_direct_secret(decoded)
        or any(_is_secret_base64(m[0]) for m in _BASE64_RE.finditer(decoded))
    )


def _encoded_rules(text: str) -> Iterator[tuple[re.Pattern[str], Callable[[str], bool]]]:
    # Exactly one percent-decoding pass and one Base64 pass, never recursive decoding.
    if "%" in text:
        yield _URL_ENCODED_RE, _is_secret_url_segment
    if len(text) >= 10:
        yield _BASE64_RE, _is_secret_base64


def contains_secret_pattern(text: str) -> bool:
    """Stop at the first credential without building a redacted copy."""
    return _has_direct_secret(text) or any(
        is_secret(m[0])
        for pattern, is_secret in _encoded_rules(text)
        for m in pattern.finditer(text)
    )


def _scrub_credentials(text: str) -> str:
    # Mask whole encoded segments before a raw prefix can match and leave a suffix behind.
    for pattern, is_secret in _encoded_rules(text):
        text = pattern.sub(
            lambda m, check=is_secret: _ENCODED_MARKER if check(m[0]) else m[0], text
        )
    for pattern, replacement in _direct_rules(text):
        text = pattern.sub(replacement, text)
    return text


_COOKIE_HEADER_RE = re.compile(
    r'("(?:cookie|set-cookie)"\s*:\s*")([^"\r\n]+)'
    r"|(^(?:cookie|set-cookie)\s*:\s*)([^\r\n]+)",
    re.IGNORECASE | re.MULTILINE,
)
_COOKIE_KV_RE = re.compile(
    rf"(?<![?&])\b({_SESSION_KEYS})[ \t]*[:=]"
    r"""(?![ \t]*\[REDACTED_COOKIE\](?:[;\r\n"',}]|$))[ \t]*[^\r\n"',;}]+""",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r'(?:^|(?<=[\s{,`]))("?(?:authorization|proxy-authorization|x-api-key|x-goog-api-key|x-auth-token)"?\s*:\s*"?)(?!\*\*|\s*\[REDACTED)([^\r\n",}]+)',
    re.IGNORECASE | re.MULTILINE,
)
_EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
)

_EVIDENCE_RULES = (
    ("auth_header", _AUTH_HEADER_RE, r"\1[REDACTED_AUTH]"),
    ("cookie_header", _COOKIE_HEADER_RE, lambda m: f"{m[1] or m[3]}[REDACTED_COOKIE]"),
    ("cookie_or_session", _COOKIE_KV_RE, r"\1=[REDACTED_COOKIE]"),
    ("email", _EMAIL_RE, "[REDACTED_EMAIL]"),
    ("phone", _PHONE_RE, "[REDACTED_PHONE]"),
)


def _workspace_pattern(base_dir: str | Path | None) -> re.Pattern[str] | None:
    """Resolve once per payload, never cache relative paths across working directories."""
    if not base_dir:
        return None
    path = Path(base_dir)
    variants = set()
    for name in (str(base_dir), str(path.resolve())):
        if name in (".", "..", "/", "\\"):
            continue
        windows = name.replace("/", "\\")
        variants.update((name, name.replace("\\", "/"), windows, windows.replace("\\", "\\\\")))
    if not variants:
        return None
    pattern = "|".join(re.escape(v) for v in sorted(variants, key=len, reverse=True))
    return re.compile(pattern, re.IGNORECASE if os.name == "nt" else 0)


class _TextRedactor:
    """Redaction settings shared by all strings in a single call."""

    def __init__(
        self,
        base_dir: str | Path | None,
        patterns: Sequence[str] | None,
        replacement: str = "[REDACTED]",
    ) -> None:
        self.workspace = _workspace_pattern(base_dir)
        self.patterns = sorted(
            {p for p in patterns or () if p and len(p) > 3}, key=len, reverse=True
        )
        self.replacement = replacement

    def scrub(self, text: str, *, preserve_path: bool = False) -> str:
        if not text:
            return ""
        for secret in self.patterns:
            text = text.replace(secret, self.replacement)
        if preserve_path:
            return _scrub_credentials(text)
        if self.workspace:
            text = self.workspace.sub("[WORKSPACE]", text)
        text = _scrub_credentials(text)
        if ":" in text:
            text = _WINDOWS_HOME_RE.sub("[REDACTED_PATH]", text)
        if "/" in text:
            text = _POSIX_HOME_RE.sub("[REDACTED_PATH]", text)
        return text

    def evidence(self, text: str, records: list[dict[str, str]] | None = None) -> str:
        result = self.scrub(text)
        if records is not None and result != text:
            records.append({"kind": "token_or_path", "count": "1+"})
        for kind, pattern, replacement in _EVIDENCE_RULES:
            if kind == "email" and "@" not in result:
                continue
            if kind == "phone" and len(result) < 12:
                continue
            previous = result
            result, count = pattern.subn(replacement, result)
            if records is not None and result != previous:
                records.append({"kind": kind, "count": str(count)})
        return result


def scrub_sensitive_data(
    text: str,
    sensitive_patterns: Sequence[str] | None = None,
    base_dir: str | Path | None = None,
) -> str:
    """Scrub known secrets, credentials and local paths from a log line or report."""
    return _TextRedactor(base_dir, sensitive_patterns).scrub(text)


def scrub_evidence_text(
    text: str,
    *,
    base_dir: Path | str | None = None,
    sensitive_patterns: Sequence[str] | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Additionally scrub headers and PII, returning the applied redaction records."""
    records: list[dict[str, str]] = []
    return _TextRedactor(base_dir, sensitive_patterns).evidence(text, records), records


def redact_sensitive_value(
    obj: Any,
    *,
    base_dir: Path | str | None = None,
    sensitive_patterns: Sequence[str] = (),
    pattern_replacement: str = "[REDACTED_SECRET]",
    key_pattern: re.Pattern[str] | None = DEFAULT_SENSITIVE_KEY_RE,
    exact_keys: Collection[str] = (),
    preserved_keys: Collection[str] = (),
    artifact_path_keys: Collection[str] = (),
    scrub_strings: bool = True,
    scrub_keys: bool = False,
    redact_empty: bool = False,
    key_redaction_token: str = "[REDACTED]",
) -> Any:
    """Recursively redact sensitive dict keys, secrets, and PII across nested structures."""
    exact_lower = {k.lower() for k in exact_keys}
    preserved_lower = {k.lower() for k in preserved_keys}

    scrubber = _TextRedactor(base_dir, sensitive_patterns, pattern_replacement)

    def _walk(node: Any) -> Any:
        if isinstance(node, Mapping):
            result: dict[Any, Any] = {}
            for k, v in node.items():
                k_str = str(k)
                k_low = k_str.lower()
                out_key = scrubber.evidence(k) if scrub_keys and isinstance(k, str) else k
                if k in artifact_path_keys and isinstance(v, str):
                    result[out_key] = scrubber.scrub(v, preserve_path=True) if scrub_strings else v
                    continue
                is_preserved = k_low in preserved_lower
                matches_key = not is_preserved and (
                    k_low in exact_lower
                    or (key_pattern is not None and key_pattern.search(k_str) is not None)
                )
                if (
                    matches_key
                    and not isinstance(v, bool)
                    and (redact_empty or (v is not None and v != ""))
                ):
                    result[out_key] = key_redaction_token
                else:
                    result[out_key] = _walk(v)
            return result
        if isinstance(node, (list, tuple)):
            return [_walk(item) for item in node]
        if isinstance(node, str) and scrub_strings:
            return scrubber.evidence(node)
        return node

    return _walk(obj)
