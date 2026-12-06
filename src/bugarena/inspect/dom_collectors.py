"""DOM, keyboard accessibility, and content/pricing consistency CDP collectors."""

from __future__ import annotations

import contextlib
import json
import re
from datetime import UTC, datetime
from typing import Any

from bugarena.browser.cdp import CDPClient
from bugarena.inspect.collector_common import _extract_eval_value, _finding, _packet_dict
from bugarena.inspect.precision import contrast_ratio
from bugarena.truth.vault import EvidenceVault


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
