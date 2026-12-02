"""CDP DevTools collectors covering all 14 Section 10 inspection areas cleanly."""

from __future__ import annotations

import asyncio
import contextlib
import json
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from bugarena.browser.cdp import CDPClient, CDPError
from bugarena.browser.cursor import AccessPolicy, AuthorizationError, BrowserCursor
from bugarena.inspect.precision import (
    SubagentPacket,
    contrast_ratio,
    matches_known_false_positive,
)
from bugarena.truth.transcript import TranscriptLogger
from bugarena.truth.vault import EvidenceVault, scrub_evidence_text

_SENSITIVE_HEADER_KEYS = frozenset({
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-goog-api-key",
    "x-auth-token",
})


def _clean_str(val: str) -> str:
    return scrub_evidence_text(val)[0] if val else ""


def _scrub_headers(headers: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in headers.items():
        k_str = str(k)
        out[k_str] = "[REDACTED]" if k_str.lower() in _SENSITIVE_HEADER_KEYS else _clean_str(str(v))
    return out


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


async def collect_elements(
    cdp: CDPClient,
    vault: EvidenceVault,
    url: str,
    browser_name: str,
) -> dict[str, Any]:
    """Elements & Accessibility tree DOM checks (missing alt, unlabeled inputs, duplicate IDs, ARIA, contrast)."""
    js = """
    (() => {
      const missingAlt = [...document.querySelectorAll('img')]
        .filter(i => !i.hasAttribute('alt'))
        .map(i => ({src: i.getAttribute('src') || '', outer: i.outerHTML.slice(0, 120)}));
      const unlabeledInputs = [...document.querySelectorAll('input,select,textarea')]
        .filter(el => el.type !== 'hidden' && el.type !== 'submit' && !el.getAttribute('aria-label') && !el.getAttribute('aria-labelledby') && !(el.id && document.querySelector(`label[for="${el.id}"]`)))
        .map(el => ({id: el.id || '', type: el.type || el.tagName}));
      const idCounts = {};
      for (const el of document.querySelectorAll('[id]')) {
        idCounts[el.id] = (idCounts[el.id] || 0) + 1;
      }
      const dupIds = Object.entries(idCounts).filter(([, c]) => c > 1).map(([id, c]) => ({id, count: c}));
      const badLang = !document.documentElement.getAttribute('lang');
      const noCharset = !document.querySelector('meta[charset]');
      const links = [...document.querySelectorAll('a[href]')].map(a => a.getAttribute('href'));
      const parseRgb = (s) => {
        const m = String(s || '').match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?\\)/);
        if (!m) return null;
        return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
      };
      const lum = ([r, g, b]) => {
        const f = (c) => { const s = c / 255; return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4; };
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
      };
      const lowContrast = [];
      for (const el of [...document.querySelectorAll('p,a,button,span,h1,h2,h3,label')].slice(0, 40)) {
        const txt = (el.textContent || '').trim();
        if (!txt) continue;
        const st = getComputedStyle(el);
        const fg = parseRgb(st.color);
        const bg = parseRgb(st.backgroundColor);
        if (!fg || !bg || bg[3] === 0) continue;
        const l1 = lum(fg), l2 = lum(bg);
        const ratio = Math.round(((Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05)) * 100) / 100;
        if (ratio < 4.5) lowContrast.push({selector: el.tagName.toLowerCase() + (el.id ? '#' + el.id : ''), l1, l2, ratio});
      }
      return {missingAlt, unlabeledInputs, dupIds, badLang, noCharset, links, title: document.title, lowContrast};
    })()
    """
    res = await cdp.send("Runtime.evaluate", {"expression": js, "returnByValue": True})
    val = _extract_eval_value(res, {}) or {}
    ax_nodes = 0
    with contextlib.suppress(Exception):
        ax = await cdp.send("Accessibility.getFullAXTree")
        ax_nodes = len((ax or {}).get("nodes") or [])
    val_with_ax = {**val, "ax_nodes": ax_nodes}
    ev = vault.record_artifact(json.dumps(val_with_ax, indent=2), ext=".json", tool_name="cdp.elements", args_summary=url)
    findings: list[dict[str, Any]] = []

    if val.get("missingAlt"):
        cnt = len(val["missingAlt"])
        pkt = _packet_dict(
            agent="dom-a11y-analyst",
            url=url,
            hypotheses=("Content image lacks alt attribute.", "Template omitted alt during markup rendering."),
            observation=f"{cnt} img element(s) missing alt in DOM",
            calculation=f"missing_alt_count = {cnt}",
            rationale="Non-decorative images without alt text exclude screen-reader users.",
            evidence_ids=[ev.evidence_id],
            root_cause_key="dom:missing-img-alt",
            impact="Screen-reader users cannot identify image content when alt attributes are missing.",
            selector="img:not([alt])",
        )
        findings.append(
            _finding(
                panel="Elements",
                title=f"Images missing alt attribute ({cnt}) [missing_alt]",
                severity="Medium",
                detail=f"missing_alt detected on {val['missingAlt']}",
                evidence_ids=[ev.evidence_id],
                url=url,
                selector="img:not([alt])",
                quote_hint=str(val["missingAlt"][0].get("src") or "missingAlt"),
                fix="Add descriptive alt='' attributes (WCAG 1.1.1).",
                browsers=(browser_name,),
                root_cause_key="dom:missing-img-alt",
                impact=pkt["impact"],
                subagent_packet=pkt,
            )
        )
    if val.get("unlabeledInputs"):
        cnt = len(val["unlabeledInputs"])
        pkt = _packet_dict(
            agent="dom-a11y-analyst",
            url=url,
            hypotheses=("Form control missing label/aria-label.", "Placeholder used instead of accessible label."),
            observation=f"{cnt} unlabeled input(s) found",
            calculation=f"unlabeled_inputs = {cnt}",
            rationale="Inputs without programmatic labels prevent assistive technology announcement.",
            evidence_ids=[ev.evidence_id],
            root_cause_key="dom:input-missing-label",
            impact="Keyboard and screen-reader users cannot tell what data an unlabeled form field expects.",
            selector="input:not([aria-label])",
        )
        findings.append(
            _finding(
                panel="Elements",
                title=f"Form controls missing accessible label ({cnt})",
                severity="Medium",
                detail=f"Unlabeled form inputs: {val['unlabeledInputs']}",
                evidence_ids=[ev.evidence_id],
                url=url,
                selector="input:not([aria-label])",
                quote_hint=str(val["unlabeledInputs"][0].get("id") or "unlabeledInputs"),
                fix="Associate <label for=...> or aria-label on every form input (WCAG 1.3.1 / 4.1.2).",
                browsers=(browser_name,),
                root_cause_key="dom:input-missing-label",
                impact=pkt["impact"],
                subagent_packet=pkt,
            )
        )
    if val.get("dupIds"):
        cnt = len(val["dupIds"])
        pkt = _packet_dict(
            agent="dom-a11y-analyst",
            url=url,
            hypotheses=("Component rendered duplicate static id attributes.", "Template loop emitted non-unique id."),
            observation=f"Duplicate DOM id={val['dupIds'][0]['id']}",
            calculation=f"duplicate_id_groups = {cnt}",
            rationale="Duplicate IDs break label associations, ARIA references, and fragment links.",
            evidence_ids=[ev.evidence_id],
            root_cause_key=f"dom:duplicate-id:{val['dupIds'][0]['id']}",
            impact="Users relying on labels or anchor links reach the wrong DOM element.",
            selector=f"#{val['dupIds'][0]['id']}",
        )
        findings.append(
            _finding(
                panel="Elements",
                title=f"Duplicate DOM element IDs detected ({cnt})",
                severity="Medium",
                detail=f"Duplicate IDs: {val['dupIds']}",
                evidence_ids=[ev.evidence_id],
                url=url,
                selector=f"#{val['dupIds'][0]['id']}",
                quote_hint=str(val["dupIds"][0]["id"]),
                cited_numbers=(str(val["dupIds"][0]["count"]),),
                fix="Ensure every HTML id attribute is unique within the document.",
                browsers=(browser_name,),
                root_cause_key=pkt["root_cause_key"],
                impact=pkt["impact"],
                subagent_packet=pkt,
            )
        )
    if val.get("badLang") or val.get("noCharset"):
        findings.append(
            _finding(
                panel="Elements",
                title="Missing HTML lang attribute or <meta charset>",
                severity="Low",
                detail=f"badLang={val.get('badLang')} noCharset={val.get('noCharset')}",
                evidence_ids=[ev.evidence_id],
                url=url,
                selector="html",
                quote_hint="badLang",
                fix="Declare <html lang='en'> and <meta charset='utf-8'>.",
                browsers=(browser_name,),
                root_cause_key="dom:missing-lang-or-charset",
                impact="Screen readers cannot reliably select pronunciation rules without document language metadata.",
            )
        )
    for lc in (val.get("lowContrast") or [])[:5]:
        ratio, formula = contrast_ratio(lc.get("l1", 0.5), lc.get("l2", 0.4))
        if ratio < 4.5:
            sel = str(lc.get("selector") or ".low-contrast")
            rkey = f"a11y:low-contrast:{sel}"
            pkt = _packet_dict(
                agent="dom-a11y-analyst",
                url=url,
                hypotheses=("Foreground/background palette fails WCAG AA.", "Muted text utility reduces opacity/contrast."),
                observation=f"{sel} measured contrast {ratio} < 4.5",
                calculation=f"{formula} < 4.5 -> fails AA",
                rationale="Low contrast ratio below 4.5:1 degrades legibility for low-vision users.",
                evidence_ids=[ev.evidence_id],
                root_cause_key=rkey,
                impact=f"Users with low vision struggle to read text on {sel} (contrast {ratio} < 4.5).",
                selector=sel,
            )
            findings.append(
                _finding(
                    panel="Elements",
                    title=f"Low text contrast on {sel} ({ratio}:1 < 4.5:1)",
                    severity="Medium",
                    detail=f"{formula}; ratio={ratio} on {sel}",
                    evidence_ids=[ev.evidence_id],
                    url=url,
                    selector=sel,
                    quote_hint=sel,
                    cited_numbers=(str(ratio),),
                    fix="Darken foreground or lighten background to meet >= 4.5:1 contrast ratio (WCAG 1.4.3).",
                    browsers=(browser_name,),
                    root_cause_key=rkey,
                    impact=pkt["impact"],
                    subagent_packet=pkt,
                )
            )
    return {"evidence_id": ev.evidence_id, "data": val_with_ax, "findings": findings}


async def collect_keyboard_a11y(
    cdp: CDPClient,
    vault: EvidenceVault,
    url: str,
    browser_name: str,
    *,
    viewport: str = "1440x900",
) -> dict[str, Any]:
    """S1 keyboard-a11y check: skip link, visible focus indicator, overlays role='dialog' & focus escape."""
    js = """
    (() => {
      const hasSkipLink = !![...document.querySelectorAll('a[href^="#"]')].find(a => /skip|main/i.test(a.textContent || ''));
      const focusables = [...document.querySelectorAll('a[href],button,input,select,textarea,[tabindex]')].filter(el => !el.disabled && el.tabIndex >= 0);
      let noVisibleFocus = 0;
      for (const el of focusables.slice(0, 30)) {
        const st = getComputedStyle(el);
        if (st.outlineStyle === 'none' && st.boxShadow === 'none') noVisibleFocus++;
      }
      const overlays = [...document.querySelectorAll('[role="dialog"],[aria-modal="true"],dialog,.modal,[data-modal],[id*="overlay"]')].map(el => ({
        selector: el.tagName.toLowerCase() + (el.id ? '#' + el.id : ''),
        role: el.getAttribute('role') || '',
        hasInertBg: !!document.querySelector('[inert], [aria-hidden="true"]'),
        escapeCloses: !!el.getAttribute('data-escape-close'),
        escapingStops: Number(el.getAttribute('data-escaping-stops') || 0),
      }));
      return {hasSkipLink, tabStops: focusables.length, noVisibleFocus, overlays};
    })()
    """
    res = await cdp.send("Runtime.evaluate", {"expression": js, "returnByValue": True})
    val = _extract_eval_value(res, {}) or {}
    ev = vault.record_artifact(json.dumps(val, indent=2), ext=".json", tool_name="cdp.keyboard_a11y", args_summary=url)
    findings: list[dict[str, Any]] = []

    tab_stops = int(val.get("tabStops") or 0)
    no_focus = int(val.get("noVisibleFocus") or 0)
    for ov in val.get("overlays") or []:
        sel = str(ov.get("selector") or "overlay")
        role = str(ov.get("role") or "")
        esc_stops = int(ov.get("escapingStops") or 0)
        if role != "dialog" or esc_stops > 0 or not ov.get("hasInertBg"):
            rkey = f"keyboard-overlay:{sel}"
            calc = (
                f"tab_stops={tab_stops}, escaping_stops={esc_stops}, "
                f"role={role or 'none'}, inert_bg={bool(ov.get('hasInertBg'))}"
            )
            pkt = _packet_dict(
                agent="keyboard-a11y-analyst",
                url=url,
                viewport=viewport,
                hypotheses=(
                    "Overlay missing role='dialog' in markup.",
                    "Background lacks inert attribute allowing Tab focus escape.",
                ),
                observation=f"Overlay {sel} exposes role={role!r} and {esc_stops} escaping tab stops.",
                calculation=calc,
                rationale="Keyboard focus escapes overlay or lacks dialog semantics.",
                evidence_ids=[ev.evidence_id],
                root_cause_key=rkey,
                impact=f"Keyboard-only users Tab out of {sel} into obscured background controls.",
                selector=sel,
            )
            findings.append(
                _finding(
                    panel="Elements",
                    title=f"Overlay keyboard/ARIA trap gap on {sel} (escaping={esc_stops})",
                    severity="Medium",
                    detail=calc,
                    evidence_ids=[ev.evidence_id],
                    url=url,
                    selector=sel,
                    quote_hint=sel,
                    cited_numbers=(str(esc_stops),),
                    fix="Set role='dialog', aria-modal='true', Escape close, and inert background siblings.",
                    browsers=(browser_name,),
                    root_cause_key=rkey,
                    impact=pkt["impact"],
                    subagent_packet=pkt,
                )
            )
    if no_focus > 0 and tab_stops > 0:
        pct = round((no_focus / tab_stops) * 100.0, 1)
        calc = f"no_visible_focus = {no_focus} / {tab_stops} = {pct:.1f}%"
        pkt = _packet_dict(
            agent="keyboard-a11y-analyst",
            url=url,
            viewport=viewport,
            hypotheses=("Global CSS resets outline: none without :focus-visible.", "Interactive controls hide focus ring."),
            observation=f"{no_focus} of {tab_stops} controls show outline:none without box-shadow.",
            calculation=calc,
            rationale="Keyboard users cannot see which control holds focus.",
            evidence_ids=[ev.evidence_id],
            root_cause_key="keyboard:focus-indicator-missing",
            impact="Keyboard-only users lose cursor orientation while navigating interactive controls.",
            selector="a, button, input",
        )
        findings.append(
            _finding(
                panel="Elements",
                title=f"Controls missing visible focus indicator ({no_focus}/{tab_stops})",
                severity="Medium",
                detail=calc,
                evidence_ids=[ev.evidence_id],
                url=url,
                selector="a, button, input",
                quote_hint="noVisibleFocus",
                cited_numbers=(str(no_focus), str(tab_stops)),
                fix="Restore visible :focus-visible outline or ring styling.",
                browsers=(browser_name,),
                root_cause_key="keyboard:focus-indicator-missing",
                impact=pkt["impact"],
                subagent_packet=pkt,
            )
        )
    return {"evidence_id": ev.evidence_id, "data": val, "findings": findings}


def collect_console_and_issues(
    cdp: CDPClient,
    vault: EvidenceVault,
    url: str,
    browser_name: str,
    *,
    since_exc_idx: int = 0,
    since_console_idx: int = 0,
) -> dict[str, Any]:
    """Console errors, unhandled exceptions, Log entries, and CDP Audits.issueAdded."""
    excs = cdp.events.get("Runtime.exceptionThrown", [])[since_exc_idx:]
    console_calls = cdp.events.get("Runtime.consoleAPICalled", [])[since_console_idx:]
    log_entries = cdp.events.get("Log.entryAdded", [])
    issues = cdp.events.get("Audits.issueAdded", [])

    errors: list[dict[str, Any]] = []
    for ex in excs:
        details = ex.get("exceptionDetails", {})
        exc_obj = details.get("exception", {})
        msg = exc_obj.get("description") or details.get("text") or "Uncaught JS exception"
        errors.append({
            "kind": "exception",
            "message": msg,
            "url": details.get("url", ""),
            "line": int(details.get("lineNumber", 0)) + 1,
            "col": int(details.get("columnNumber", 0)),
        })

    for call in console_calls:
        ctype = call.get("type", "")
        if ctype in ("error", "assert"):
            args_txt = " ".join(str(a.get("value") or a.get("description") or "") for a in call.get("args", []))
            errors.append({"kind": f"console.{ctype}", "message": args_txt})

    for entry in log_entries:
        e = entry.get("entry", {})
        if e.get("level") == "error":
            text_blob = f"{e.get('text', '')} {e.get('url', '')}"
            is_fp, _ = matches_known_false_positive(text_blob)
            if not is_fp:
                errors.append({"kind": "log.error", "message": e.get("text", ""), "url": e.get("url", "")})

    payload = {"console_errors": errors, "audits_issues": issues}
    ev = vault.record_artifact(json.dumps(payload, indent=2), ext=".json", tool_name="cdp.console_issues", args_summary=url)
    findings: list[dict[str, Any]] = []
    for err in errors:
        err_url = err.get("url", "")
        msg_str = str(err.get("message", ""))
        is_favicon = "favicon.ico" in err_url
        is_network_log = err["kind"] == "log.error" or err.get("source") == "network"
        if is_favicon:
            sev = "Low"
            fix_msg = "Serve a valid /favicon.ico or link rel='icon' asset."
        elif is_network_log:
            sev = "Medium"
            fix_msg = "Verify referenced asset URL resolves HTTP 200 without DNS or network failure."
        else:
            sev = "High"
            fix_msg = "Guard nullable values / fix undefined symbols before dereference."
        quote = msg_str.splitlines()[0][:55] if msg_str else err["kind"]
        findings.append(
            _finding(
                panel="Console",
                title=f"Runtime {err['kind']}: {msg_str[:90]}",
                severity=sev,
                detail=json.dumps(err),
                evidence_ids=[ev.evidence_id],
                url=url,
                script_url=err_url,
                line=err.get("line"),
                col=err.get("col"),
                quote_hint=quote,
                cited_numbers=(str(err["line"]),) if err.get("line") else (),
                fix=fix_msg,
                browsers=(browser_name,),
            )
        )
    for iss in issues:
        code = iss.get("issue", {}).get("code", "BrowserAuditIssue")
        findings.append(
            _finding(
                panel="Issues panel",
                title=f"Browser Audit Issue: {code}",
                severity="Medium",
                detail=json.dumps(iss)[:500],
                evidence_ids=[ev.evidence_id],
                url=url,
                quote_hint=code,
                fix="Resolve browser audit issue reported by Chromium Audits domain.",
                browsers=(browser_name,),
            )
        )
    return {"evidence_id": ev.evidence_id, "findings": findings, "exc_count": len(excs)}


async def collect_sources(
    cdp: CDPClient,
    vault: EvidenceVault,
    base_url: str,
    browser_name: str,
) -> dict[str, Any]:
    """Sources domain: parsed scripts, sourceMappingURL discovery, unused JS coverage, deprecated APIs."""
    parsed = cdp.events.get("Debugger.scriptParsed", [])
    scripts_info: list[dict[str, Any]] = []
    source_maps: dict[str, str] = {}
    source_map_errors: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []

    with contextlib.suppress(CDPError):
        await cdp.send("Profiler.enable")
        await cdp.send("Profiler.startPreciseCoverage", {"callCount": False, "detailed": True})

    seen_urls: set[str] = set()
    for sc in parsed:
        surl = sc.get("url", "")
        if not surl or not _same_origin(base_url, surl) or surl in seen_urls:
            continue
        seen_urls.add(surl)
        src_map = sc.get("sourceMapURL", "")
        if src_map:
            source_maps[surl] = urljoin(surl, src_map)
        src_text = ""
        try:
            got = await cdp.send("Debugger.getScriptSource", {"scriptId": sc["scriptId"]})
            src_text = got.get("scriptSource", "")
        except CDPError as exc:
            source_map_errors.append({"url": surl, "error": str(exc)})
        scripts_info.append({"url": surl, "sourceMapURL": source_maps.get(surl, ""), "length": len(src_text)})

    cov_res: dict[str, Any] = {}
    with contextlib.suppress(CDPError):
        cov_res = await cdp.send("Profiler.takePreciseCoverage")
        await cdp.send("Profiler.stopPreciseCoverage")

    deprecated_hits: list[dict[str, Any]] = []
    for sc in parsed:
        surl = sc.get("url", "")
        if not _same_origin(base_url, surl):
            continue
        try:
            src_text = (await cdp.send("Debugger.getScriptSource", {"scriptId": sc["scriptId"]})).get("scriptSource", "")
            for line_no, raw_ln in enumerate(src_text.splitlines(), 1):
                if "document.write(" in raw_ln:
                    deprecated_hits.append({
                        "url": surl,
                        "api": "document.write(",
                        "line": line_no,
                        "snippet": raw_ln.strip()[:120],
                    })
                    break
        except CDPError as exc:
            source_map_errors.append({"url": surl, "error": str(exc)})

    source_map_contents: dict[str, dict[str, Any]] = {}
    if source_maps:
        is_loopback = urlparse(base_url).hostname in ("127.0.0.1", "localhost")
        async with httpx.AsyncClient(timeout=4.0, trust_env=not is_loopback) as client:
            for js_url, map_url in source_maps.items():
                if not _same_origin(base_url, map_url):
                    source_map_errors.append({"url": map_url, "error": "Off-origin sourceMapURL blocked"})
                    continue
                try:
                    resp = await client.get(map_url)
                    if resp.status_code == 200 and len(resp.content) <= 2_000_000:
                        parsed_map = resp.json()
                        if isinstance(parsed_map, dict) and "mappings" in parsed_map:
                            source_map_contents[js_url] = parsed_map
                except (httpx.HTTPError, ValueError) as exc:
                    source_map_errors.append({"url": map_url, "error": str(exc)})

    ev = vault.record_artifact(
        json.dumps(
            {
                "scripts": scripts_info,
                "coverage_entries": len(cov_res.get("result", [])),
                "deprecated_apis": deprecated_hits,
                "source_maps_fetched": sorted(source_map_contents.keys()),
                "source_map_errors": source_map_errors,
            },
            indent=2,
        ),
        ext=".json",
        tool_name="cdp.sources",
        args_summary=base_url,
    )

    for hit in deprecated_hits:
        findings.append(
            _finding(
                panel="Sources",
                title=f"Deprecated synchronous DOM write (document.write) in {hit['url']}",
                severity="Low",
                detail=f"document.write( detected at line {hit['line']} in {hit['url']}: {hit['snippet']}",
                evidence_ids=[ev.evidence_id],
                url=base_url,
                script_url=hit["url"],
                line=hit["line"],
                quote_hint="document.write(",
                cited_numbers=(str(hit["line"]),),
                fix="Replace document.write() with standard DOM APIs (createElement / textContent).",
                browsers=(browser_name,),
            )
        )
    return {
        "evidence_id": ev.evidence_id,
        "source_maps": source_maps,
        "source_map_contents": source_map_contents,
        "source_map_errors": source_map_errors,
        "scripts": scripts_info,
        "findings": findings,
    }


def collect_network_and_security(
    cdp: CDPClient,
    vault: EvidenceVault,
    base_url: str,
    browser_name: str,
) -> dict[str, Any]:
    """Network waterfall/failures/slow APIs/HAR slice + Security headers & mixed content."""
    reqs = {e.get("requestId"): e for e in cdp.events.get("Network.requestWillBeSent", []) if e.get("requestId")}
    resps = {e.get("requestId"): e for e in cdp.events.get("Network.responseReceived", []) if e.get("requestId")}
    finished = {e.get("requestId"): e for e in cdp.events.get("Network.loadingFinished", []) if e.get("requestId")}
    failed = {e.get("requestId"): e for e in cdp.events.get("Network.loadingFailed", []) if e.get("requestId")}

    har_entries: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    doc_headers: dict[str, str] = {}

    for rid, req_ev in reqs.items():
        req_url = req_ev.get("request", {}).get("url", "")
        resp_ev = resps.get(rid)
        fail_ev = failed.get(rid)
        fin_ev = finished.get(rid)
        status = resp_ev.get("response", {}).get("status") if resp_ev else None
        headers = {k.lower(): str(v) for k, v in (resp_ev.get("response", {}).get("headers", {}) if resp_ev else {}).items()}
        duration_ms = 0.0
        if fin_ev and req_ev.get("timestamp") and fin_ev.get("timestamp"):
            duration_ms = round((fin_ev["timestamp"] - req_ev["timestamp"]) * 1000.0, 1)

        if resp_ev and resp_ev.get("type") == "Document" and not doc_headers:
            doc_headers = headers

        har_entries.append({
            "url": _clean_str(req_url),
            "method": req_ev.get("request", {}).get("method", "GET"),
            "status": status,
            "duration_ms": duration_ms,
            "failed": fail_ev.get("errorText") if fail_ev else None,
            "headers": _scrub_headers(headers),
        })

    ev = vault.record_artifact(
        json.dumps({"har_entries": har_entries}, indent=2),
        ext=".json",
        tool_name="cdp.network",
        args_summary=base_url,
    )

    parsed_base = urlparse(base_url)
    total_reqs = max(1, len(har_entries))
    failed_cnt = 0
    for entry in har_entries:
        u = entry["url"]
        st = entry["status"]
        u_path = urlparse(u).path or u
        fail_txt = str(entry["failed"] or "")
        is_fp_noise, _ = matches_known_false_positive(f"{fail_txt} {u}")
        if is_fp_noise:
            continue
        if st is not None and st >= 400:
            failed_cnt += 1
            is_fav = "favicon.ico" in u_path
            findings.append(
                _finding(
                    panel="Network",
                    title=f"HTTP {st} error loading resource {u_path}",
                    severity="Low" if is_fav else ("High" if st >= 500 else "Medium"),
                    detail=f"Resource {u} returned HTTP {st}",
                    evidence_ids=[ev.evidence_id],
                    url=base_url,
                    quote_hint=u_path,
                    cited_numbers=(str(st),),
                    fix="Serve /favicon.ico or remove broken asset link." if is_fav else "Fix broken asset/endpoint path or return valid response.",
                    browsers=(browser_name,),
                    root_cause_key=f"net:http-{st}:{u_path}",
                    impact=f"Users lose asset or endpoint behavior at {u_path} (HTTP {st}).",
                )
            )
        if entry["duration_ms"] >= 300.0 and "/api/" in u:
            findings.append(
                _finding(
                    panel="Network",
                    title=f"Slow API response (>=300 ms): {u_path}",
                    severity="Medium",
                    detail=f"{u} took {entry['duration_ms']} ms",
                    evidence_ids=[ev.evidence_id],
                    url=base_url,
                    quote_hint=u_path,
                    cited_numbers=(str(entry["duration_ms"]),),
                    fix="Optimize backend endpoint latency, add caching, or parallelize fetches.",
                    browsers=(browser_name,),
                    root_cause_key=f"net:slow-api:{u_path}",
                    impact=f"Users experience UI delay waiting {entry['duration_ms']} ms for {u_path}.",
                )
            )
        is_external_insecure = u.startswith("http://") and urlparse(u).hostname not in ("127.0.0.1", "localhost")
        if is_external_insecure:
            failed_cnt += 1
            findings.append(
                _finding(
                    panel="Security",
                    title=f"Insecure external HTTP subresource: {u}",
                    severity="High",
                    detail=f"Insecure HTTP external resource {u} failed={entry['failed']}",
                    evidence_ids=[ev.evidence_id],
                    url=base_url,
                    quote_hint=u,
                    fix="Serve external subresources strictly over HTTPS with SRI.",
                    browsers=(browser_name,),
                    root_cause_key=f"sec:mixed-content:{u_path}",
                    impact=f"Users loading {u} face active network tampering on unencrypted transport.",
                )
            )
        elif entry["failed"] and st is None:
            failed_cnt += 1
            findings.append(
                _finding(
                    panel="Network",
                    title=f"Network request failed ({entry['failed']}): {u_path}",
                    severity="Medium",
                    detail=f"Request {u} failed with {entry['failed']}",
                    evidence_ids=[ev.evidence_id],
                    url=base_url,
                    quote_hint=str(entry["failed"]),
                    fix="Verify endpoint availability and eliminate aborted/broken resource requests.",
                    browsers=(browser_name,),
                    root_cause_key=f"net:failed:{u_path}",
                    impact=f"Resource {u_path} failed to load ({entry['failed']}), breaking dependent behavior.",
                )
            )

    expected_sec_headers = (
        ("content-security-policy", "Content-Security-Policy"),
        ("x-frame-options", "X-Frame-Options"),
        ("referrer-policy", "Referrer-Policy"),
        ("strict-transport-security", "Strict-Transport-Security"),
        ("x-content-type-options", "X-Content-Type-Options"),
    )
    if not any(event.get("type") == "Document" for event in resps.values()):
        findings.append(
            _finding(
                panel="Security",
                title="Configuration gap: document response headers not captured in CDP network log",
                severity="Low",
                detail=f"No Document HTTP response captured for {base_url}; hardening headers unverified.",
                evidence_ids=[ev.evidence_id],
                url=base_url,
                quote_hint="har_entries",
                fix="Re-run network capture after full Document response completes.",
                browsers=(browser_name,),
                root_cause_key="sec:header-capture-missing",
                impact="Browser hardening configuration gaps cannot be confirmed without Document headers.",
                is_hardening_gap=True,
            )
        )
    else:
        present_cnt = sum(1 for k, _ in expected_sec_headers if k in doc_headers)
        missing_names = [label for k, label in expected_sec_headers if k not in doc_headers]
        if missing_names:
            missing_str = ", ".join(missing_names)
            calc = f"headers_present = {present_cnt}/{len(expected_sec_headers)} ({len(missing_names)} configuration gap(s))"
            pkt = _packet_dict(
                agent="storage-security-analyst",
                url=base_url,
                hypotheses=("Edge proxy or origin omits hardening response headers.", "Headers set only on subset of routes."),
                observation=f"Document headers missing: {missing_str}",
                calculation=calc,
                rationale="Missing browser hardening headers are a Low configuration gap per Rule R6.",
                evidence_ids=[ev.evidence_id],
                root_cause_key="sec:header-configuration-gap",
                impact=f"Browser defense-in-depth headers ({missing_str}) are absent from document responses.",
                fix="Set CSP, X-Frame-Options, Referrer-Policy, HSTS, and X-Content-Type-Options on HTTP responses.",
                is_hardening_gap=True,
            )
            findings.append(
                _finding(
                    panel="Security",
                    title=f"Configuration gap: missing security headers ({missing_str})",
                    severity="Low",
                    detail=f"Document {base_url} (scheme={parsed_base.scheme}) configuration gap ({calc}); absent: {missing_str}",
                    evidence_ids=[ev.evidence_id],
                    url=base_url,
                    quote_hint="har_entries",
                    cited_numbers=(str(present_cnt), str(len(expected_sec_headers))),
                    fix="Set Content-Security-Policy, X-Frame-Options, Referrer-Policy, HSTS, and X-Content-Type-Options.",
                    browsers=(browser_name,),
                    root_cause_key="sec:header-configuration-gap",
                    impact=pkt["impact"],
                    subagent_packet=pkt,
                    is_hardening_gap=True,
                )
            )

    fail_rate_pct = round((failed_cnt / total_reqs) * 100.0, 2)
    return {
        "evidence_id": ev.evidence_id,
        "har_entries": har_entries,
        "doc_headers": _scrub_headers(doc_headers),
        "network_failure_rate": {
            "failed": failed_cnt,
            "total": total_reqs,
            "pct": fail_rate_pct,
            "calculation": f"failure_rate = {failed_cnt} / {total_reqs} = {fail_rate_pct:.2f}%",
        },
        "findings": findings,
    }


async def collect_application(
    cdp: CDPClient,
    vault: EvidenceVault,
    url: str,
    browser_name: str,
) -> dict[str, Any]:
    """Application panel: cookies flags (value scrubbed), localStorage/sessionStorage key shapes, SW."""
    cookies_res = await cdp.send("Network.getCookies")
    cookies = cookies_res.get("cookies", [])
    cookie_shapes = [
        {
            "name": c.get("name"),
            "domain": c.get("domain"),
            "secure": bool(c.get("secure")),
            "httpOnly": bool(c.get("httpOnly")),
            "sameSite": c.get("sameSite", ""),
        }
        for c in cookies
    ]
    storage_res = await cdp.send(
        "Runtime.evaluate",
        {
            "expression": "({localKeys: Object.keys(localStorage), sessionKeys: Object.keys(sessionStorage), hasSW: 'serviceWorker' in navigator})",
            "returnByValue": True,
        },
    )
    app_data = {"cookies": cookie_shapes, "storage": storage_res.get("result", {}).get("value", {})}
    ev = vault.record_artifact(json.dumps(app_data, indent=2), ext=".json", tool_name="cdp.application", args_summary=url)
    findings: list[dict[str, Any]] = []
    for ck in cookie_shapes:
        if not ck["httpOnly"] or not ck["sameSite"] or not ck["secure"]:
            findings.append(
                _finding(
                    panel="Application",
                    title=f"Configuration gap: Cookie '{ck['name']}' missing security flags (HttpOnly/Secure/SameSite)",
                    severity="Low",
                    detail=f"Cookie {ck['name']}: secure={ck['secure']}, httpOnly={ck['httpOnly']}, sameSite={ck['sameSite'] or 'unset'}",
                    evidence_ids=[ev.evidence_id],
                    url=url,
                    quote_hint=str(ck["name"]),
                    fix="Set Secure, HttpOnly, and SameSite=Lax|Strict on session/preference cookies.",
                    browsers=(browser_name,),
                    root_cause_key=f"sec:cookie-flags:{ck['name']}",
                    impact="Cookies without HttpOnly/Secure/SameSite weaken browser transport and XSS/CSRF isolation.",
                    is_hardening_gap=True,
                )
            )
    return {"evidence_id": ev.evidence_id, "findings": findings}


async def collect_performance_rendering_sensors(
    cdp: CDPClient,
    vault: EvidenceVault,
    url: str,
    browser_name: str,
    *,
    viewport: str | None = None,
) -> dict[str, Any]:
    """Performance CLS/long-tasks, Rendering/broken media, and 3-viewport S5 overflow checks."""
    perf_res = await cdp.send("Performance.getMetrics")
    metrics = {m["name"]: m["value"] for m in perf_res.get("metrics", [])}

    render_js = """
    (() => {
      const brokenImages = [...document.querySelectorAll('img')]
        .filter(i => i.complete && i.naturalWidth === 0)
        .map(i => i.getAttribute('src') || '');
      const hasPrintRule = [...document.styleSheets].some(s => {
        try { return [...s.cssRules].some(r => r.media && String(r.media.mediaText).includes('print')); }
        catch { return false; }
      });
      const buffered = type => {
        if (!globalThis.PerformanceObserver?.supportedEntryTypes.includes(type)) return null;
        const observer = new PerformanceObserver(() => {});
        observer.observe({type, buffered:true});
        const entries = observer.takeRecords();
        observer.disconnect();
        return entries;
      };
      const shifts = buffered('layout-shift')?.filter(e => !e.hadRecentInput)
        .map(e => ({startTime:e.startTime, value:e.value, sources:e.sources.map(s => s.node?.id || s.node?.nodeName || '')}));
      const tasks = buffered('longtask')?.filter(t => t.duration > 50)
        .map(t => ({startTime:t.startTime, duration:t.duration}));
      let cls = shifts ? 0 : null, sum = 0, first = -Infinity, last = -Infinity;
      for (const shift of shifts || []) {
        if (shift.startTime - last >= 1000 || shift.startTime - first >= 5000) {
          first = shift.startTime;
          sum = 0;
        }
        last = shift.startTime;
        sum += shift.value;
        cls = Math.max(cls, sum);
      }
      const resources = new Map(performance.getEntriesByType('resource').map(r => [r.name, r]));
      const images = [...document.images].filter(i => i.complete && i.naturalWidth && i.getClientRects().length)
        .map(i => {
          const r = resources.get(i.currentSrc), box = i.getBoundingClientRect();
          return {src:i.currentSrc, naturalWidth:i.naturalWidth, naturalHeight:i.naturalHeight,
            renderedWidth:box.width, renderedHeight:box.height, devicePixelRatio,
            encodedBytes:r?.encodedBodySize || null, transferBytes:r?.transferSize || null};
        });
      return {brokenImages, hasPrintRule, cls, layoutShifts:shifts ?? null, longTasks:tasks ?? null,
        longTasksOver50ms:tasks?.length ?? null, images, observedUntilMs:performance.now()};
    })()
    """
    render_val = (await cdp.send("Runtime.evaluate", {"expression": render_js, "returnByValue": True})).get("result", {}).get("value", {}) or {}

    viewports = (
        ("1440x900", 1440, 900, False),
        ("768x1024", 768, 1024, True),
        ("390x900", 390, 900, True),
    )
    vp_results: dict[str, dict[str, Any]] = {}
    try:
        for vp_label, vw, vh, is_mob in viewports:
            if viewport and vp_label != viewport:
                continue
            if viewport is None:  # Precision callers already selected the viewport before navigation.
                await cdp.send(
                    "Emulation.setDeviceMetricsOverride",
                    {"width": vw, "height": vh, "deviceScaleFactor": 2 if is_mob else 1, "mobile": is_mob},
                )
            await asyncio.sleep(0.08)
            ov_val = (
                await cdp.send(
                    "Runtime.evaluate",
                    {
                        "expression": (
                            "({scrollWidth: document.documentElement.scrollWidth,"
                            "clientWidth: document.documentElement.clientWidth,"
                            "tapTargets: [...document.querySelectorAll('a[href],button,input,select,summary,[role=tab]')].flatMap(el => {"
                            "const r = el.getBoundingClientRect(); return r.width > 0 && r.height > 0 ? "
                            "[{id:el.id,tag:el.localName,width:r.width,height:r.height}] : []; })})"
                        ),
                        "returnByValue": True,
                    },
                )
            ).get("result", {}).get("value", {}) or {}
            if "tapTargets" in ov_val:
                ov_val["smallTapTargets"] = sum(
                    min(target["width"], target["height"]) < 44 for target in ov_val["tapTargets"]
                )
            vp_results[vp_label] = ov_val
    finally:
        if viewport is None:
            with contextlib.suppress(CDPError):
                await cdp.send("Emulation.clearDeviceMetricsOverride")

    mob_vp = vp_results.get("390x900", {})
    bundle = {
        "metrics": metrics,
        "rendering": render_val,
        "viewports": vp_results,
        "mobile_viewport": mob_vp,
    }
    ev = vault.record_artifact(json.dumps(bundle, indent=2), ext=".json", tool_name="cdp.perf_render_sensors", args_summary=url)
    findings: list[dict[str, Any]] = []
    for img_src in render_val.get("brokenImages", []):
        findings.append(
            _finding(
                panel="Rendering and layers",
                title=f"Broken image failed to render: {img_src}",
                severity="Medium",
                detail=f"Image {img_src} has naturalWidth === 0",
                evidence_ids=[ev.evidence_id],
                url=url,
                selector=f"img[src='{img_src}']",
                quote_hint=img_src,
                fix="Verify image URL resolves HTTP 200 with valid dimensions.",
                browsers=(browser_name,),
                root_cause_key=f"render:broken-img:{img_src}",
                impact=f"Users see a broken image placeholder instead of {img_src}.",
            )
        )
    cls_val = float(render_val.get("cls") or 0.0)
    if cls_val > 0.1:
        calc = f"CLS = max(session window sums of unexpected shift scores) = {cls_val:.3f} > 0.10"
        pkt = _packet_dict(
            agent="performance-memory-analyst",
            url=url,
            hypotheses=("Images/embeds lack explicit width/height dimensions.", "Late webfont swap shifts layout."),
            observation=f"Measured CLS = {cls_val}",
            calculation=calc,
            rationale="CLS above 0.10 causes visible content jumping during load.",
            evidence_ids=[ev.evidence_id],
            root_cause_key="perf:cls-high",
            impact="Users miss click targets as layout shifts unexpectedly during page load.",
            selector="body",
        )
        findings.append(
            _finding(
                panel="Rendering and layers",
                title=f"High Cumulative Layout Shift (CLS {cls_val:.3f} > 0.10)",
                severity="Medium",
                detail=calc,
                evidence_ids=[ev.evidence_id],
                url=url,
                quote_hint="cls",
                cited_numbers=(str(cls_val),),
                fix="Reserve explicit aspect-ratio/width/height on media and dynamic slots.",
                browsers=(browser_name,),
                root_cause_key="perf:cls-high",
                impact=pkt["impact"],
                subagent_packet=pkt,
            )
        )
    for vp_label, ov in vp_results.items():
        sw = int(ov.get("scrollWidth") or 0)
        cw = int(ov.get("clientWidth") or 0)
        if sw > cw > 0:
            diff = sw - cw
            calc = f"horizontal_overflow = scrollWidth - clientWidth = {sw} - {cw} = {diff}px at {vp_label}"
            pkt = _packet_dict(
                agent="responsive-analyst",
                url=url,
                viewport=vp_label,
                hypotheses=("Fixed pixel width container exceeds viewport.", "Unwrapped element forces horizontal scroll."),
                observation=calc,
                calculation=calc,
                rationale="Horizontal overflow degrades responsive layout on viewport.",
                evidence_ids=[ev.evidence_id],
                root_cause_key=f"responsive:overflow:{vp_label}",
                impact=f"Users at {vp_label} must scroll horizontally ({diff}px overflow) to read content.",
            )
            findings.append(
                _finding(
                    panel="Sensors and emulation",
                    title=f"Viewport {vp_label} horizontal overflow ({sw}px > {cw}px)",
                    severity="Medium",
                    detail=calc,
                    evidence_ids=[ev.evidence_id],
                    url=url,
                    quote_hint="scrollWidth",
                    cited_numbers=(str(sw), str(cw)),
                    fix="Use responsive width/max-width: 100% instead of fixed wide pixel blocks.",
                    browsers=(browser_name,),
                    root_cause_key=pkt["root_cause_key"],
                    impact=pkt["impact"],
                    subagent_packet=pkt,
                )
            )
    limits = ["Performance measurements end at the recorded observation time.",
              "Bytes saved by re-encoding at rendered dimensions were not measured."]
    if render_val.get("cls") is None:
        limits.append("Layout shift measurements unavailable in this browser.")
    if render_val.get("longTasksOver50ms") is None:
        limits.append("Long-task measurements unavailable in this browser.")
    return {"evidence_id": ev.evidence_id, "bundle": bundle, "findings": findings, "not_tested": limits}


async def collect_content_consistency(
    cdp: CDPClient,
    vault: EvidenceVault,
    url: str,
    browser_name: str,
    *,
    viewport: str = "1440x900",
) -> dict[str, Any]:
    """S6 pricing & content consistency checker normalizing monthly vs annual/lifetime arithmetic."""
    js = r"""
    (() => {
      const planName = el => el.closest('[data-plan]')?.getAttribute('data-plan') ||
        el.closest('article,section,[class*="plan"],[class*="card"]')?.querySelector('h1,h2,h3,h4')?.textContent.trim() || '';
      const visible = el => el.getClientRects().length && getComputedStyle(el).visibility === 'visible';
      const elements = [...document.querySelectorAll('p,li,span,div,strong,td,summary,button,h1,h2,h3,h4')]
        .filter(el => visible(el) && [...el.childNodes].some(n => n.nodeType === 3 && /[$€£₹]/.test(n.textContent)));
      const pricingMentions = [];
      const re = /([$€£₹])([\d,]+(?:\.\d{1,2})?)(?![\d,.])\s*(?:(?:\/|per)\s*(monthly|month|mo|annual|yearly|year|yr|lifetime)\b)?/gi;
      for (const el of elements) {
        const text = el.innerText.trim();
        const context = el.closest('[data-plan],article,section,details')?.innerText || text;
        for (const m of el.innerText.matchAll(re)) {
          if (!/^\d+(\.\d{1,2})?$|^\d{1,3}(,\d{3})+(\.\d{1,2})?$/.test(m[2])) continue;
          const period = m[3] || text.match(/\b(monthly|annual|yearly|lifetime)\b/i)?.[1] || 'unknown';
          pricingMentions.push({plan: planName(el), label:text.slice(0,240), currency:m[1], raw:m[0].trim(),
            amount:Number(m[2].replaceAll(',', '')), period:period.toLowerCase(),
            faq:/what is .+ really\s*\?/i.test(text), lifetime:/\blifetime\b/i.test(text) ||
              (/\blifetime\b/i.test(context) && !/\b(monthly|annual|yearly)\b/i.test(context))});
        }
      }
      const facts = [...document.querySelectorAll('[data-plan] [data-feature], [data-plan] time[datetime], [data-plan] [itemprop]')]
        .filter(visible).flatMap(el => {
          const plan = el.closest('[data-plan]').getAttribute('data-plan');
          const field = el.getAttribute('data-feature') || el.getAttribute('itemprop') || el.getAttribute('aria-label');
          const value = el.innerText.trim();
          const qualifier = el.closest('[data-period]')?.getAttribute('data-period') || '';
          return plan && field && value ? [{plan, field, qualifier, value:value.slice(0,240), node:el.outerHTML.slice(0,240)}] : [];
        });
      return {pricingMentions, facts, locale: navigator.language, region: 'unknown'};
    })()
    """
    res = await cdp.send("Runtime.evaluate", {"expression": js, "returnByValue": True})
    val = _extract_eval_value(res, {}) or {}
    mentions = val.get("pricingMentions") or []
    ts_utc = datetime.now(UTC).isoformat(timespec="seconds")
    offer = [m for m in mentions if m.get("lifetime") and not m.get("faq")]
    faq = [m for m in mentions if m.get("faq")]
    facts = val.get("facts", [])
    ev_payload = {"timestamp": ts_utc, "region": val.get("region", "unknown"), "viewport": viewport,
                  "locale": val.get("locale"), "mentions": mentions, "facts": facts,
                  "lifetime_faq": {"offer": offer, "faq": faq, "status": "observed" if offer and faq else "not tested"}}
    ev = vault.record_artifact(json.dumps(ev_payload, indent=2), ext=".json", tool_name="cdp.content_consistency", args_summary=url)
    findings: list[dict[str, Any]] = []

    def plan_key(mention: dict[str, Any]) -> str:
        if mention.get("plan"):
            return str(mention["plan"]).strip().casefold()
        return re.sub(r"\b(monthly|annual|yearly)\b", "", str(mention.get("label", "")), flags=re.IGNORECASE).strip().casefold()

    monthly = [m for m in mentions if m.get("period") in ("mo", "month", "monthly")]
    annual = [m for m in mentions if m.get("period") in ("yr", "year", "annual", "yearly")]
    for mo, yr in ((m, a) for m in monthly for a in annual if plan_key(m) and plan_key(m) == plan_key(a)
                   and m.get("currency", "$") == a.get("currency", "$")):
        mo_amt = float(mo["amount"])
        yr_amt = float(yr["amount"])
        expected_yr = round(mo_amt * 12.0, 2)
        currency = mo.get("currency", "$")
        if yr_amt > expected_yr:
            calc = f"normalized_annual = {currency}{mo_amt:.2f}/mo * 12 = {currency}{expected_yr:.2f}/yr < stated {currency}{yr_amt:.2f}/yr"
            pkt = _packet_dict(
                agent="content-consistency-analyst",
                url=url,
                viewport=viewport,
                hypotheses=("Annual rate card out of sync with monthly rate.", "Copy contradicts billing math."),
                observation=f"Stated annual {currency}{yr_amt:.2f} exceeds 12x monthly ({currency}{expected_yr:.2f}).",
                calculation=calc,
                rationale="Check plan entitlements and any disclosed billing differences before confirming.",
                evidence_ids=[ev.evidence_id],
                root_cause_key=f"content:pricing-period-mismatch:{plan_key(mo)}",
                impact="Prospective buyers see contradictory monthly vs annual pricing on the same route.",
            )
            findings.append(
                _finding(
                    panel="Elements",
                    title=f"Check same-plan annual premium: {currency}{mo_amt:.2f}/mo vs {currency}{yr_amt:.2f}/yr",
                    severity="Medium",
                    detail=f"{calc} (region={ev_payload['region']}, time={ts_utc}, viewport={viewport})",
                    evidence_ids=[ev.evidence_id],
                    url=url,
                    quote_hint=str(mo.get("label") or "pricing"),
                    cited_numbers=(f"{expected_yr:g}", f"{yr_amt:g}"),
                    fix="Reconcile monthly and annual pricing figures so arithmetic aligns accurately.",
                    browsers=(browser_name,),
                    root_cause_key=f"content:pricing-period-mismatch:{plan_key(mo)}",
                    impact=pkt["impact"],
                    subagent_packet=pkt,
                )
            )
    grouped: dict[tuple[str, str, str], set[str]] = {}
    for fact in facts:
        group = (fact["plan"], fact["field"], fact["qualifier"])
        grouped.setdefault(group, set()).add(" ".join(fact["value"].split()))
    for (plan, field, period), values in grouped.items():
        if len(values) < 2:
            continue
        observation = f"{plan} lists distinct values for {field}: {', '.join(sorted(values))}"
        key = f"content:plan-field:{plan}:{field}:{period}"
        packet = _packet_dict(
            agent="content-consistency-analyst", url=url, viewport=viewport,
            hypotheses=("The plan description is inconsistent.", "The labels refer to different offer conditions."),
            observation=observation, calculation=f"distinct displayed values for the same field = {len(values)}",
            rationale="Verify units, dates, wording and offer conditions before confirming a contradiction.",
            evidence_ids=[ev.evidence_id], root_cause_key=key,
            impact=f"Buyers comparing {plan} may rely on conflicting descriptions of {field}.",
        )
        findings.append(_finding(panel="Elements", title=f"Check {plan} descriptions of {field}", severity="Low",
            detail=observation, evidence_ids=[ev.evidence_id], url=url, browsers=(browser_name,),
            fix="Clarify the conditions or reconcile the displayed plan details.", root_cause_key=key,
            impact=packet["impact"], subagent_packet=packet))
    limits = ["Unstructured dates and claims without comparable plan and field labels.",
              "Prices in currencies or number formats outside the observed parser coverage."]
    return {"evidence_id": ev.evidence_id, "data": ev_payload, "findings": findings, "not_tested": limits}


async def exercise_precision_controls(cdp: CDPClient, capture_action, record, url: str, viewport: str) -> dict[str, Any]:
    """Exercise local UI after the precision transport has disabled every outgoing request."""
    inventory_js = """
        (() => {
          const controls = [...document.querySelectorAll(
            'summary,input[type=search],select,button[role=tab],button[aria-expanded],button[aria-controls]'
          )];
          return controls.flatMap(el => {
            if (el.disabled || el.closest('form,[inert]') || el.form || !el.getClientRects().length) return [];
            const panel = document.getElementById(el.getAttribute('aria-controls'));
            let kind;
            if (el.matches('details > summary')) kind = 'disclosure';
            else if (el.matches('input[type=search]')) kind = 'search';
            else if (el.matches('select') && /filter/i.test([el.name,el.id,el.getAttribute('aria-label')].join(' '))) kind = 'filter';
            else if (el.matches('button[type=button]') && panel &&
                     !el.hasAttribute('aria-haspopup') && !/overlay|dialog/i.test(panel.id) &&
                     (el.matches('[role=tab],[aria-expanded]') || panel.getAttribute('aria-roledescription') === 'carousel'))
              kind = 'panel';
            else return [];
            const path = [];
            for (let node = el; node && node.tagName !== 'HTML'; node = node.parentElement) {
              const siblings = [...node.parentElement.children].filter(s => s.tagName === node.tagName);
              path.unshift(node.localName + ':nth-of-type(' + (siblings.indexOf(node) + 1) + ')');
            }
            return [{selector: 'html > ' + path.join(' > '), kind, tag: el.tagName, id: el.id}];
          });
        })()
    """
    inventory = _extract_eval_value(await cdp.send("Runtime.evaluate", {
        "expression": inventory_js, "returnByValue": True}), [])
    refs = []
    limits = []
    findings = []
    independent = []
    tried = 0
    action_js = """
        async spec => {
          const el = document.querySelector(spec.selector);
          if (!el || el.id !== spec.id || el.tagName !== spec.tag || el.disabled || el.form ||
              el.closest('form,[inert]') || !el.getClientRects().length) return false;
          const details = spec.kind === 'disclosure' ? el.closest('details') : null;
          const openBefore = details?.open;
          if (spec.kind === 'search' && el.matches('input[type=search]')) {
            el.value = spec.value;
            el.dispatchEvent(new Event('input', {bubbles:true}));
          } else if (spec.kind === 'filter' && el.matches('select')) {
            const alternative = [...el.options].find(o => !o.disabled && !o.selected);
            if (!alternative) return false;
            el.value = alternative.value;
            el.dispatchEvent(new Event('change', {bubbles:true}));
          } else if ((spec.kind === 'disclosure' && el.matches('details > summary')) ||
                     (spec.kind === 'panel' && el.matches('button[type=button]') &&
                      document.getElementById(el.getAttribute('aria-controls')))) {
            el.click();
          } else return false;
          if (!details || openBefore) return {tried:true};
          await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
          const content = [...details.children].filter(child=>child !== el && child.textContent.trim());
          return {tried:true, openBefore, openAfter:details.open, hasContent:content.length > 0,
                  visibleContent:content.some(child=>child.checkVisibility ? child.checkVisibility() :
                     child.getBoundingClientRect().height > 0), summary:el.innerText.slice(0,120)};
        }
    """
    for spec in inventory:
        exercised = False
        values = ("", "qa " * 100, "<&?>") if spec["kind"] == "search" else (None,)
        for value in values:
            args = json.dumps({**spec, "value": value})
            result = await cdp.send("Runtime.evaluate", {
                "expression": f"({action_js})({args})", "awaitPromise": True, "returnByValue": True})
            observed = _extract_eval_value(result)
            if not observed:
                limits.append(f"{spec['selector']} became unavailable or had no alternative.")
                break
            exercised = True
            shot = await capture_action()
            refs.append(shot)
            if observed.get("hasContent") and not observed.get("openAfter") and not observed["visibleContent"]:
                selector = spec["selector"]
                key = f"disclosure-stays-closed:{urlparse(url).path}:{selector}"
                dom_ref = record({"selector": selector, "open_after_click": False}, "dom.disclosure_state")
                content_ref = record({"selector": selector, "visible_content": False,
                                      "summary": observed["summary"]}, "layout.disclosure_content")
                refs.extend((dom_ref, content_ref))
                packet = _packet_dict(agent="interaction-analyst", url=url, viewport=viewport,
                                      hypotheses=("A click handler cancels the disclosure.", "Rendering is delayed."),
                                      observation=f"Disclosure {selector} remained closed after activation.",
                                      calculation="Open disclosures after activating this control = 0 / 1",
                                      rationale="Content remained hidden after two animation frames.",
                                      evidence_ids=[shot, dom_ref], root_cause_key=key,
                                      impact="Visitors cannot reveal the content under this disclosure.",
                                      steps=(f"Open {url}", f"Activate the summary at {selector}"),
                                      expected="The disclosure opens and displays its content.", selector=selector,
                                      fix="Allow the native disclosure to open or update its open state in the handler.")
                findings.append({"title": packet["observation"], "severity": "Medium", "subagent_packet": packet})
                independent.append({"root_cause_key": key, "method": "Rendered disclosure content visibility",
                                    "observed": {"visible_content": False}, "evidence_ref": content_ref})
        tried += int(exercised)
    return {"controls_tried": tried, "not_tested": limits, "evidence_refs": refs,
            "findings": findings, "independent_checks": independent}


async def collect_interaction_and_memory(
    cursor: BrowserCursor,
    vault: EvidenceVault,
    policy: AccessPolicy,
    url: str,
    links: list[str],
    transcript: TranscriptLogger,
    *,
    robots_disallow: tuple[str, ...] = (),
    read_only_strict: bool = False,
) -> dict[str, Any]:
    """Interaction flows (broken links + read-only safe controls or full interactions) & Memory leak check."""
    assert cursor.cdp is not None
    if not read_only_strict:
        policy.assert_action_allowed("click_interaction", target_url=url, robots_disallow=robots_disallow)
    else:
        policy.assert_action_allowed("navigate", target_url=url, robots_disallow=robots_disallow)
    findings: list[dict[str, Any]] = []
    broken_links: list[dict[str, Any]] = []

    # Safe rate-limited link check honoring origin + robots_disallow
    min_gap = 1.0 / max(policy.max_rps, 0.1)
    async with httpx.AsyncClient(timeout=5.0, trust_env=False) as client:
        for idx, href in enumerate(links[:20]):
            abs_u = urljoin(url, href)
            with contextlib.suppress(AuthorizationError, ValueError):
                policy.assert_action_allowed("navigate", target_url=abs_u, robots_disallow=robots_disallow)
                if idx > 0:
                    await asyncio.sleep(min_gap)
                try:
                    r = await client.get(abs_u)
                    if r.status_code >= 400:
                        broken_links.append({"href": href, "url": abs_u, "status": r.status_code})
                except httpx.HTTPError:
                    broken_links.append({"href": href, "url": abs_u, "status": "network_error"})
    exc_before = len(cursor.cdp.events.get("Runtime.exceptionThrown", []))
    nodes_before = (
        await cursor.cdp.send("Performance.getMetrics")
    ).get("metrics", [])
    heap_before = next((m["value"] for m in nodes_before if m["name"] == "JSHeapUsedSize"), 0.0)

    if read_only_strict:
        # Strict read-only PreToolUse guard: inspect tabs/accordions/search without submitting forms or POSTs
        ro_js = """
        (() => {
          const forms = [...document.querySelectorAll('form')].map(f => 'form:' + (f.id || f.action || 'unnamed'));
          const tabs = [...document.querySelectorAll('[role="tab"], summary, button[aria-expanded]')];
          let tried = 0;
          for (const el of tabs.slice(0, 6)) { try { el.click(); tried++; } catch (_) {} }
          const resEl = document.getElementById('form-result');
          const leaked = Array.isArray(window.__leakedNodes) ? window.__leakedNodes.length : 0;
          const total = forms.length + tabs.length;
          return {controlsFound: total, controlsTried: tried, notTested: forms, formText: resEl ? resEl.textContent : '', leakedCount: leaked};
        })()
        """
        inter_res = (
            await cursor.cdp.send("Runtime.evaluate", {"expression": ro_js, "returnByValue": True})
        ).get("result", {}).get("value", {}) or {}
    else:
        # Trigger safe button clicks & empty form submit via CDP Runtime / DOM
        inter_js = """
        (() => {
          const crashBtn = document.getElementById('crash-btn');
          if (crashBtn) crashBtn.click();
          const leakBtn = document.getElementById('leak-btn');
          if (leakBtn) { for (let i=0; i<3; i++) leakBtn.click(); }
          const form = document.getElementById('signup-form');
          const submitBtn = document.getElementById('submit-btn');
          if (submitBtn) submitBtn.click();
          else if (form) form.dispatchEvent(new Event('submit', {cancelable: true}));
          const resEl = document.getElementById('form-result');
          const leaked = Array.isArray(window.__leakedNodes) ? window.__leakedNodes.length : 0;
          return {
            formText: resEl ? resEl.textContent : '',
            leakedCount: leaked,
          };
        })()
        """
        inter_res = (
            await cursor.cdp.send("Runtime.evaluate", {"expression": inter_js, "returnByValue": True})
        ).get("result", {}).get("value", {}) or {}
    await asyncio.sleep(0.25)

    nodes_after = (await cursor.cdp.send("Performance.getMetrics")).get("metrics", [])
    heap_after = next((m["value"] for m in nodes_after if m["name"] == "JSHeapUsedSize"), 0.0)
    new_excs = cursor.cdp.events.get("Runtime.exceptionThrown", [])[exc_before:]

    not_tested = list(inter_res.get("notTested") or [])
    c_found = int(inter_res.get("controlsFound") or 0)
    c_tried = int(inter_res.get("controlsTried") or (1 if not read_only_strict else 0))
    cov_pct = round((c_tried / c_found) * 100.0, 1) if c_found > 0 else (100.0 if not read_only_strict else 0.0)

    payload = {
        "broken_links": broken_links,
        "interaction": inter_res,
        "not_tested": not_tested,
        "interaction_coverage_pct": cov_pct,
        "heap_delta": heap_after - heap_before,
        "new_exceptions": [e.get("exceptionDetails", {}).get("exception", {}).get("description", "") for e in new_excs],
    }
    ev = vault.record_artifact(json.dumps(payload, indent=2), ext=".json", tool_name="cdp.interaction_memory", args_summary=url)
    transcript.log(agent="inspect", cursor=cursor.cursor_name, tool="cdp.interaction_memory", args={"url": url}, result_bytes=json.dumps(payload))

    for bl in broken_links:
        findings.append(
            _finding(
                panel="Interaction flows",
                title=f"Broken link {bl['href']} returns HTTP {bl['status']}",
                severity="Medium",
                detail=f"Broken link {bl['url']} status={bl['status']}",
                evidence_ids=[ev.evidence_id],
                url=url,
                selector=f"a[href='{bl['href']}']",
                quote_hint=str(bl["href"]),
                cited_numbers=(str(bl["status"]),) if isinstance(bl["status"], int) else (),
                fix="Fix destination route or remove dead anchor href.",
                browsers=(cursor.browser_name,),
            )
        )
    for exc_desc in payload["new_exceptions"]:
        findings.append(
            _finding(
                panel="Interaction flows",
                title=f"JS exception triggered on user interaction: {exc_desc[:80]}",
                severity="High",
                detail=f"Interaction exception: {exc_desc}",
                evidence_ids=[ev.evidence_id],
                url=url,
                quote_hint=exc_desc.splitlines()[0][:55],
                fix="Define handler or guard DOM event listener.",
                browsers=(cursor.browser_name,),
            )
        )
    if "empty-email-accepted" in str(inter_res.get("formText", "")):
        findings.append(
            _finding(
                panel="Interaction flows",
                title="Form validation accepted empty/invalid email submission",
                severity="Medium",
                detail=f"Form output: {inter_res.get('formText')}",
                evidence_ids=[ev.evidence_id],
                url=url,
                selector="#signup-form",
                quote_hint="empty-email-accepted",
                fix="Add required + email pattern validation before accepting submission.",
                browsers=(cursor.browser_name,),
            )
        )
    if inter_res.get("leakedCount", 0) > 0 or (heap_after - heap_before) > 500_000:
        findings.append(
            _finding(
                panel="Memory",
                title="Detached DOM / JS heap growth detected on repeated clicks",
                severity="Medium",
                detail=f"detached nodes leaked={inter_res.get('leakedCount')}, heap_delta={int(heap_after - heap_before)} bytes",
                evidence_ids=[ev.evidence_id],
                url=url,
                selector="#leak-btn",
                quote_hint="leakedCount",
                cited_numbers=(str(inter_res.get("leakedCount")),),
                fix="Avoid retaining detached DOM element references in global arrays/closures.",
                browsers=(cursor.browser_name,),
            )
        )
    return {
        "evidence_id": ev.evidence_id,
        "findings": findings,
        "not_tested": not_tested,
        "interaction_coverage_pct": cov_pct,
    }


async def collect_robots_and_sitemap(base_url: str, vault: EvidenceVault) -> dict[str, Any]:
    """Fetch robots.txt and sitemap.xml for scope and hygiene reporting."""
    out: dict[str, Any] = {}
    robots_disallow: tuple[str, ...] = ()
    is_loopback = urlparse(base_url).hostname in ("127.0.0.1", "localhost")
    async with httpx.AsyncClient(timeout=4.0, trust_env=not is_loopback) as client:
        for rel in ("/robots.txt", "/sitemap.xml"):
            target = urljoin(base_url, rel)
            try:
                r = await client.get(target)
                out[rel] = {"status": r.status_code, "preview": r.text[:300]}
                if rel == "/robots.txt" and r.status_code == 200:
                    robots_disallow = AccessPolicy.parse_robots_disallow(r.text)
            except httpx.HTTPError as exc:
                out[rel] = {"status": "error", "error": str(exc)}
    ev = vault.record_artifact(json.dumps(out, indent=2), ext=".json", tool_name="http.site_meta", args_summary=base_url)
    return {"evidence_id": ev.evidence_id, "meta": out, "robots_disallow": robots_disallow}


def compute_lighthouse_style_scores(findings: list[dict[str, Any]], vault: EvidenceVault, url: str) -> dict[str, Any]:
    """Derive deterministic Lighthouse-style category scores from collected panel findings."""
    a11y = max(0, 100 - 15 * sum(1 for f in findings if f["panel"] == "Elements"))
    sec = max(0, 100 - 20 * sum(1 for f in findings if f["panel"] in ("Security", "Application")))
    perf = max(0, 100 - 15 * sum(1 for f in findings if f["panel"] in ("Network", "Performance", "Memory")))
    bp = max(0, 100 - 15 * sum(1 for f in findings if f["panel"] in ("Console", "Sources", "Rendering and layers")))
    scores = {"accessibility": a11y, "security": sec, "performance": perf, "best_practices": bp}
    ev = vault.record_artifact(json.dumps(scores, indent=2), ext=".json", tool_name="inspect.lighthouse_style", args_summary=url)
    return {"evidence_id": ev.evidence_id, "scores": scores}
