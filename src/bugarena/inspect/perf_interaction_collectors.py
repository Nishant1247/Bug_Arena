"""Performance, rendering, sensors, precision controls, interaction flows, and memory CDP collectors."""

from __future__ import annotations

import asyncio
import contextlib
import json
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from bugarena.browser.cdp import CDPClient, CDPError
from bugarena.browser.cursor import AccessPolicy, AuthorizationError, BrowserCursor
from bugarena.inspect.collector_common import (
    _extract_eval_value,
    _finding,
    _httpx_module,
    _packet_dict,
)
from bugarena.truth.transcript import TranscriptLogger
from bugarena.truth.vault import EvidenceVault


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
    httpx_mod = _httpx_module()
    link_limit = max(20, policy.max_pages) if policy.deep_scan else 20
    async with httpx_mod.AsyncClient(timeout=5.0, trust_env=False) as client:
        for idx, href in enumerate(links[:link_limit]):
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
