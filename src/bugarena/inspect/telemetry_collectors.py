"""Console, Sources, Network, Security, Application, robots/sitemap, and Lighthouse-style CDP collectors."""

from __future__ import annotations

import contextlib
import json
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from bugarena.browser.cdp import CDPClient, CDPError
from bugarena.browser.cursor import AccessPolicy
from bugarena.inspect.collector_common import (
    _clean_str,
    _finding,
    _httpx_module,
    _packet_dict,
    _same_origin,
    _scrub_headers,
)
from bugarena.inspect.precision import matches_known_false_positive
from bugarena.truth.vault import EvidenceVault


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
    cached_sources: list[tuple[str, str]] = []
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
            cached_sources.append((surl, src_text))
        except CDPError as exc:
            source_map_errors.append({"url": surl, "error": str(exc)})
        scripts_info.append({"url": surl, "sourceMapURL": source_maps.get(surl, ""), "length": len(src_text)})

    cov_res: dict[str, Any] = {}
    with contextlib.suppress(CDPError):
        cov_res = await cdp.send("Profiler.takePreciseCoverage")
        await cdp.send("Profiler.stopPreciseCoverage")

    deprecated_hits: list[dict[str, Any]] = []
    for surl, src_text in cached_sources:
        for line_no, raw_ln in enumerate(src_text.splitlines(), 1):
            if "document.write(" in raw_ln:
                deprecated_hits.append({
                    "url": surl,
                    "api": "document.write(",
                    "line": line_no,
                    "snippet": raw_ln.strip()[:120],
                })
                break

    source_map_contents: dict[str, dict[str, Any]] = {}
    if source_maps:
        is_loopback = urlparse(base_url).hostname in ("127.0.0.1", "localhost")
        httpx_mod = _httpx_module()
        async with httpx_mod.AsyncClient(timeout=4.0, trust_env=not is_loopback) as client:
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


async def collect_robots_and_sitemap(base_url: str, vault: EvidenceVault) -> dict[str, Any]:
    """Fetch robots.txt and sitemap.xml for scope and hygiene reporting."""
    out: dict[str, Any] = {}
    robots_disallow: tuple[str, ...] = ()
    is_loopback = urlparse(base_url).hostname in ("127.0.0.1", "localhost")
    httpx_mod = _httpx_module()
    async with httpx_mod.AsyncClient(timeout=4.0, trust_env=not is_loopback) as client:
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
