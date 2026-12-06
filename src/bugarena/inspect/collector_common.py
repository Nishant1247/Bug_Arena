"""Shared helpers, redaction, origin checks, and CDP domain setup for inspect collectors."""

from __future__ import annotations

import sys
from typing import Any
from urllib.parse import urlparse

import httpx

from bugarena.browser.cdp import CDPClient, CDPError
from bugarena.core.redaction import redact_sensitive_value, scrub_evidence_text
from bugarena.inspect.precision import SubagentPacket

_SENSITIVE_HEADER_KEYS = frozenset({
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "x-auth-token",
})


def _httpx_module() -> Any:
    facade = sys.modules.get("bugarena.inspect.collectors")
    if facade is not None and hasattr(facade, "httpx"):
        return facade.httpx
    return httpx


def _clean_str(val: str) -> str:
    return scrub_evidence_text(val)[0] if val else ""


def _scrub_headers(headers: dict[str, Any]) -> dict[str, str]:
    normalized = {str(k): str(v) for k, v in headers.items()}
    return redact_sensitive_value(
        normalized,
        exact_keys=_SENSITIVE_HEADER_KEYS,
        key_pattern=None,
        redact_empty=True,
        key_redaction_token="[REDACTED]",
    )


def _same_origin(base_url: str, target_url: str) -> bool:
    b = urlparse(base_url)
    t = urlparse(target_url)
    if b.scheme not in ("http", "https") or t.scheme != b.scheme:
        return False
    if t.username or t.password:
        return False
    return (t.hostname or "").lower() == (b.hostname or "").lower() and t.port == b.port


def _extract_eval_value(res: dict[str, Any], default: Any = None) -> Any:
    if isinstance(res, dict) and res.get("exceptionDetails"):
        details = res["exceptionDetails"]
        exc_msg = details.get("exception", {}).get("description") or details.get("text") or "JS evaluation error"
        raise CDPError(f"Runtime.evaluate failed: {exc_msg}")
    val = res.get("result", {}).get("value") if isinstance(res, dict) else None
    return default if val is None else val


def _packet_dict(
    *,
    agent: str,
    url: str,
    viewport: str = "1440x900",
    hypotheses: tuple[str, ...],
    observation: str,
    calculation: str,
    rationale: str,
    evidence_ids: list[str],
    root_cause_key: str,
    impact: str,
    confidence: float = 0.85,
    steps: tuple[str, ...] = (),
    expected: str = "",
    observed: str = "",
    selector: str = "",
    fix: str = "",
    is_hardening_gap: bool = False,
) -> dict[str, Any]:
    loc = f"{urlparse(url).path or '/'} ({viewport}) {selector}".strip()
    return SubagentPacket(
        agent=agent,
        route=urlparse(url).path or "/",
        viewport=viewport,
        hypotheses=hypotheses,
        observation=_clean_str(observation),
        calculation=_clean_str(calculation),
        verdict="LEAD",
        rationale=_clean_str(rationale),
        evidence_refs=tuple(evidence_ids),
        root_cause_key=root_cause_key,
        impact=_clean_str(impact),
        confidence=confidence,
        steps=steps or (f"Navigate {url} at {viewport}", f"Inspect {selector or 'DOM/telemetry'}"),
        expected=expected or "Target passes check cleanly",
        observed=_clean_str(observed or observation),
        affected_locations=(loc,),
        suggested_fix=_clean_str(fix),
        is_hardening_gap=is_hardening_gap,
    ).model_dump()


def _finding(
    *,
    panel: str,
    title: str,
    severity: str,
    detail: str,
    evidence_ids: list[str],
    url: str,
    selector: str = "",
    script_url: str = "",
    line: int | None = None,
    col: int | None = None,
    quote_hint: str = "",
    cited_numbers: tuple[str, ...] = (),
    exploitable: bool = False,
    fix: str = "",
    browsers: tuple[str, ...] = (),
    root_cause_key: str = "",
    impact: str = "",
    subagent_packet: dict[str, Any] | None = None,
    is_hardening_gap: bool = False,
) -> dict[str, Any]:
    where: dict[str, Any] = {
        "url": _clean_str(url),
        "panel": panel,
        "selector": _clean_str(selector),
        "script_url": _clean_str(script_url),
    }
    if line is not None:
        where["line"] = line
    if col is not None:
        where["col"] = col
    return {
        "panel": panel,
        "title": _clean_str(title),
        "severity": severity,
        "detail": _clean_str(detail),
        "evidence_refs": evidence_ids,
        "where_found": where,
        "quote_hint": _clean_str(quote_hint),
        "cited_numbers": list(cited_numbers),
        "exploitable": exploitable,
        "fix_guidance": _clean_str(fix),
        "browsers_affected": list(browsers),
        "root_cause_key": root_cause_key,
        "impact": _clean_str(impact),
        "subagent_packet": subagent_packet,
        "is_hardening_gap": is_hardening_gap,
    }


async def enable_base_domains(cdp: CDPClient) -> list[dict[str, str]]:
    """Enable core CDP telemetry domains before initial navigation, recording any unsupported failures."""
    failures: list[dict[str, str]] = []
    for method in (
        "Page.enable",
        "Runtime.enable",
        "Log.enable",
        "Network.enable",
        "DOM.enable",
        "Audits.enable",
        "Security.enable",
        "Performance.enable",
        "Debugger.enable",
    ):
        try:
            await cdp.send(method)
        except CDPError as exc:
            failures.append({"domain": method, "error": str(exc)})
    return failures
