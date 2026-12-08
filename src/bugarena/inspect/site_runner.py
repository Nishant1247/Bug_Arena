"""Site inspection orchestrator, annotated screenshot capture, and cross-browser diff."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
from collections.abc import Callable
from typing import Any

from bugarena.browser.cdp import CDPError
from bugarena.browser.cursor import AccessPolicy, AuthorizationError, BrowserCursor
from bugarena.inspect.collectors import (
    collect_application,
    collect_console_and_issues,
    collect_content_consistency,
    collect_elements,
    collect_interaction_and_memory,
    collect_keyboard_a11y,
    collect_network_and_security,
    collect_performance_rendering_sensors,
    collect_robots_and_sitemap,
    collect_sources,
    compute_lighthouse_style_scores,
    enable_base_domains,
)
from bugarena.inspect.matrix import ALL_PANELS, InspectCoverageMatrix
from bugarena.truth.transcript import TranscriptLogger
from bugarena.truth.vault import EvidenceVault
from bugarena.watch.control import ControlState, RunController
from bugarena.watch.events import RunEventBus
from bugarena.watch.plan import PlanStep, RunPlanManager, StepState
from bugarena.watch.screencast import is_blank_frame
from bugarena.watch.windows import is_window_minimized


class _StopRunSignal(Exception):
    """Internal control-flow signal raised when Watch Mode RunController stops mid-run."""


def collect_cross_browser_diff(
    per_browser_results: dict[str, dict[str, Any]],
    vault: EvidenceVault,
    url: str,
) -> dict[str, Any]:
    """Compare findings across granted browsers and flag browser-specific discrepancies."""
    if len(per_browser_results) < 2:
        return {"compared": list(per_browser_results.keys()), "diffs": [], "evidence_id": ""}

    title_sets = {
        b: {f["title"] for f in res.get("findings", [])} for b, res in per_browser_results.items()
    }
    union = set().union(*title_sets.values()) if title_sets else set()
    diffs: list[dict[str, Any]] = []
    for title in sorted(union):
        present_in = [b for b, s in title_sets.items() if title in s]
        absent_in = [b for b, s in title_sets.items() if title not in s]
        if absent_in:
            diffs.append({"finding_title": title, "present_in": present_in, "absent_in": absent_in})

    ev = vault.record_artifact(
        json.dumps({"browsers": list(per_browser_results), "diffs": diffs}, indent=2),
        ext=".json",
        tool_name="inspect.cross_browser_diff",
        args_summary=url,
    )
    findings = [
        {
            "panel": "Cross-browser diff",
            "title": f"Browser discrepancy ({','.join(d['present_in'])} vs {','.join(d['absent_in'])}): {d['finding_title'][:70]}",
            "severity": "Medium",
            "detail": json.dumps(d),
            "evidence_refs": [ev.evidence_id],
            "where_found": {"url": url, "panel": "Cross-browser diff", "selector": "", "script_url": ""},
            "quote_hint": d["finding_title"][:55],
            "fix_guidance": "Normalize browser-specific APIs and CSS layout across Chromium derivatives.",
            "browsers_affected": d["present_in"],
        }
        for d in diffs
    ]
    return {"compared": list(per_browser_results), "diffs": diffs, "findings": findings, "evidence_id": ev.evidence_id}


async def capture_screenshots(
    cursor: BrowserCursor,
    vault: EvidenceVault,
    url: str,
    *,
    annotate_selector: str = "img:not([alt]), #dup-widget, .wide-mobile-break",
    label: str = "BUGARENA",
    shield: Any | None = None,
    require_non_blank: bool = False,
) -> dict[str, Any]:
    """Capture raw PNG screenshot and annotated PNG overlay natively via Chromium CDP."""
    assert cursor.cdp is not None
    vis_state = "unknown" if require_non_blank else "visible"
    try:
        vr = await cursor.cdp.send(
            "Runtime.evaluate",
            {"expression": "document.visibilityState", "returnByValue": True},
        )
        raw_v = (vr or {}).get("result", {}).get("value")
        if raw_v:
            vis_state = str(raw_v)
    except CDPError:
        if require_non_blank:
            vis_state = "unavailable"

    if shield is not None:
        with contextlib.suppress(Exception):
            await shield.remove_for_capture()

    try:
        raw_res = await cursor.cdp.send("Page.captureScreenshot", {"format": "png"})
        raw_bytes = base64.b64decode(raw_res["data"])
        blank_flag = is_blank_frame(raw_bytes)
        if require_non_blank and (vis_state != "visible" or blank_flag):
            raise RuntimeError(
                f"Blocked screenshot capture on non-visible/blank page (visibility={vis_state}, blank={blank_flag})"
            )
        raw_ev = vault.record_artifact(
            raw_bytes,
            ext=".png",
            tool_name="cdp.captureScreenshot_raw",
            args_summary=url,
            mime_type="image/png",
            is_binary=True,
        )

        # Render non-destructive highlight box in Chromium and capture annotated PNG (always cleanup in finally)
        highlight_js = (
            "(() => { const el = document.querySelector(" + json.dumps(annotate_selector) + "); "
            "const box = document.createElement('div'); box.id='__ba_ann_box'; "
            "const r = el ? el.getBoundingClientRect() : {left:12,top:12,width:240,height:36}; "
            "box.style.cssText = `position:fixed;left:${Math.max(4,r.left)}px;top:${Math.max(4,r.top)}px;"
            "width:${Math.max(60,r.width)}px;height:${Math.max(24,r.height)}px;border:3px solid #dc2626;"
            "background:rgba(220,38,38,0.12);z-index:2147483646;pointer-events:none;font:bold 12px monospace;color:#dc2626;`;"
            f"box.textContent = {json.dumps(label)}; document.documentElement.appendChild(box); return true; }})()"
        )
        try:
            with contextlib.suppress(CDPError):
                await cursor.cdp.send("Runtime.evaluate", {"expression": highlight_js})
            ann_res = await cursor.cdp.send("Page.captureScreenshot", {"format": "png"})
        finally:
            with contextlib.suppress(CDPError):
                await cursor.cdp.send("Runtime.evaluate", {"expression": "document.getElementById('__ba_ann_box')?.remove();"})
        ann_bytes = base64.b64decode(ann_res["data"])
        if require_non_blank and is_blank_frame(ann_bytes):
            raise RuntimeError("Blocked annotated screenshot capture on blank frame")
        ann_ev = vault.record_artifact(
            ann_bytes,
            ext=".png",
            tool_name="cdp.captureScreenshot_annotated",
            args_summary=f"{url} ({label})",
            mime_type="image/png",
            is_binary=True,
        )
        return {
            "raw_id": raw_ev.evidence_id,
            "annotated_id": ann_ev.evidence_id,
            "visibility_state": vis_state,
            "is_blank": blank_flag,
        }
    finally:
        if shield is not None:
            with contextlib.suppress(Exception):
                await shield.restore_after_capture()


def _find_plan_step(
    plan: RunPlanManager | None,
    *,
    cursor_name: str,
    panel: str = "",
    action_kind: str = "panel",
) -> PlanStep | None:
    if plan is None:
        return None
    steps = plan.list_steps()
    for s in steps:
        if s.cursor == cursor_name and s.action_kind == action_kind and (not panel or s.panel == panel):
            return s
    if panel:
        for s in steps:
            if s.panel == panel:
                return s
    return None


async def detect_auth_wall(cdp: Any, target_url: str) -> tuple[bool, str, str]:
    """Detect HTTP 401/403, login-style redirect path, or password form without reading input values."""
    for ev in reversed(cdp.events.get("Network.responseReceived", [])):
        if ev.get("type") == "Document":
            status = ev.get("response", {}).get("status")
            if status in (401, 403):
                return True, f"HTTP {status} authentication wall", target_url
            break

    cur_href = target_url
    has_pw = False
    with contextlib.suppress(Exception):
        res = await cdp.send(
            "Runtime.evaluate",
            {
                "expression": "({href: String(location.href || ''), hasPassword: document.querySelector('input[type=\"password\"]') !== null})",
                "returnByValue": True,
            },
        )
        val = (res or {}).get("result", {}).get("value") or {}
        if isinstance(val, dict):
            cur_href = str(val.get("href") or target_url)
            has_pw = bool(val.get("hasPassword"))

    from urllib.parse import urlparse

    path_low = (urlparse(cur_href).path or "/").lower()
    login_tokens = ("/login", "/signin", "/sign-in", "/sso", "/auth/login", "/oauth/authorize", "/account/login")
    if any(path_low == tok or path_low.startswith(tok + "/") for tok in login_tokens):
        return True, f"Redirected to login path ({path_low})", cur_href
    if has_pw:
        return True, "Login form (<input type='password'>) detected", cur_href
    return False, "", cur_href


async def run_full_site_inspection(
    *,
    cursor: BrowserCursor,
    url: str,
    policy: AccessPolicy,
    vault: EvidenceVault,
    transcript: TranscriptLogger,
    panels: str | list[str] = "all",
    write_matrix: bool = True,
    controller: RunController | None = None,
    plan: RunPlanManager | None = None,
    event_bus: RunEventBus | None = None,
    shield: Any | None = None,
    is_minimized_fn: Callable[[], bool] | None = None,
    require_non_blank: bool = False,
    narration_fn: Callable[[int, int, str, str], Any] | None = None,
    current_steps: dict[str, str] | None = None,
    read_only_strict: bool = False,
) -> dict[str, Any]:
    """Run all requested DevTools panels across the target URL, storing evidence only via EvidenceVault."""
    assert cursor.cdp is not None
    if panels == "all":
        selected = set(ALL_PANELS)
    else:
        selected = set(panels)
        unknown = selected - set(ALL_PANELS)
        if unknown:
            raise ValueError(f"Unknown panel(s): {sorted(unknown)}")
    matrix = InspectCoverageMatrix(vault.run_dir)
    all_findings: list[dict[str, Any]] = []
    steps_done = 0
    total_planned = max(1, len(selected))

    async def _minimized_now() -> bool:
        if is_minimized_fn is not None:
            return bool(is_minimized_fn())
        if controller is not None and not getattr(cursor, "headless", True) and cursor.cdp is not None:
            is_min, _reason = await is_window_minimized(cursor.cdp, pid=getattr(cursor, "pid", 0))
            return bool(is_min)
        return False

    async def _gate_step(
        label: str,
        *,
        panel: str = "",
        action_kind: str = "panel",
        paint_dependent: bool = False,
    ) -> tuple[bool, PlanStep | None, str]:
        nonlocal steps_done
        step = _find_plan_step(plan, cursor_name=cursor.cursor_name, panel=panel, action_kind=action_kind)
        if step is not None and step.state == StepState.SKIPPED_BY_USER:
            return False, step, step.skip_reason or "Skipped by user"
        if panel and panel not in selected:
            return False, step, "Excluded by user panel selection"

        if paint_dependent and await _minimized_now():
            if plan is not None and step is not None:
                plan.update_step_state(step.id, StepState.DEFERRED, reason="Window minimized; deferred paint step")
            if event_bus is not None:
                event_bus.emit(
                    "window_minimized",
                    cursor=cursor.cursor_name,
                    panel=panel,
                    step_id=step.id if step else "",
                    message=f"{cursor.cursor_name} minimized during paint-dependent step '{panel or label}'; waiting for restore.",
                )
            for _ in range(120):
                if controller is not None and controller.state == ControlState.STOPPED:
                    raise _StopRunSignal()
                await asyncio.sleep(0.05 if is_minimized_fn is not None else 0.25)
                if not await _minimized_now():
                    break
            else:
                return False, step, "Deferred: window remained minimized/occluded"

        if controller is not None:
            step_id = step.id if step is not None else label
            if not await controller.wait_for_step_permission(cursor.cursor_name, step_id, base_delay_s=0.12):
                raise _StopRunSignal()

        steps_done += 1
        if current_steps is not None:
            current_steps[cursor.cursor_name] = panel or label
        if plan is not None and step is not None:
            plan.update_step_state(step.id, StepState.RUNNING)
        if event_bus is not None and event_bus.should_emit_progress(cursor.cursor_name):
            step_num = min(steps_done, total_planned)
            msg = RunEventBus.format_progress_line(
                cursor.cursor_name, step_num, total_planned, panel or label, url
            )
            event_bus.emit("progress", cursor=cursor.cursor_name, panel=panel, step_id=step.id if step else "", message=msg)
            if narration_fn is not None:
                try:
                    res_n = narration_fn(step_num, total_planned, panel or label, url)
                    if asyncio.iscoroutine(res_n):
                        await res_n
                except Exception as exc:  # noqa: BLE001
                    event_bus.emit(
                        "narration_error",
                        cursor=cursor.cursor_name,
                        panel=panel,
                        message=f"MCP narration callback failed: {exc}",
                    )
        return True, step, ""

    def _finish_step(step: PlanStep | None, state: StepState = StepState.DONE, reason: str = "") -> None:
        if plan is not None and step is not None:
            with contextlib.suppress(KeyError):
                plan.update_step_state(step.id, state, reason=reason)

    screenshots: dict[str, Any] = {}
    src_res: dict[str, Any] = {"source_maps": {}, "source_map_contents": {}}
    lh_scores: dict[str, Any] = {}
    not_tested: list[str] = []
    interaction_coverage_pct = 0.0
    network_failure_rate: dict[str, Any] = {}
    stopped = False

    try:
        ok_nav, nav_step, nav_reason = await _gate_step("navigate", action_kind="navigate", paint_dependent=False)
        if not ok_nav:
            if controller is not None and controller.state == ControlState.STOPPED:
                raise _StopRunSignal()
            for p_name in selected:
                if p_name != "Cross-browser diff":
                    matrix.mark_panel(p_name, covered=False, reason=nav_reason or "Navigation skipped by user", skipped_by_user=True)
            matrix.mark_panel("Cross-browser diff", covered=False, reason="Single browser run; compare in multi-browser orchestrator")
            if write_matrix:
                matrix.write_markdown()
            return {
                "browser": cursor.browser_name,
                "cursor": cursor.cursor_name,
                "url": url,
                "stopped": False,
                "findings": all_findings,
                "source_maps": {},
                "source_map_contents": {},
                "screenshots": {},
                "lighthouse_scores": {},
                "coverage": matrix.summary(),
            }

        policy.assert_action_allowed("robots_check", target_url=url)
        meta_res = await collect_robots_and_sitemap(url, vault)
        robots_disallow: tuple[str, ...] = tuple(meta_res.get("robots_disallow", ()))
        domain_failures = await enable_base_domains(cursor.cdp)
        await cursor.navigate(url, policy=policy, robots_disallow=robots_disallow)
        await asyncio.sleep(0.25)

        is_auth_wall, auth_reason, auth_url = await detect_auth_wall(cursor.cdp, url)
        if is_auth_wall and controller is not None:
            controller.request_user_login(url=auth_url, reason=auth_reason)
            if not await controller.wait_for_step_permission(cursor.cursor_name, "awaiting_user_login"):
                raise _StopRunSignal()

        if await _minimized_now():
            if event_bus is not None:
                event_bus.emit(
                    "window_minimized",
                    cursor=cursor.cursor_name,
                    message=f"{cursor.cursor_name} minimized; deferred initial screenshot capture.",
                )
        else:
            screenshots = await capture_screenshots(
                cursor,
                vault,
                url,
                label=cursor.cursor_name,
                shield=shield,
                require_non_blank=require_non_blank,
            )
        _finish_step(nav_step)
        transcript.log(
            agent="inspect",
            cursor=cursor.cursor_name,
            tool="cdp.navigate_and_snapshot",
            args={"url": url},
            result_bytes=json.dumps({"meta": meta_res["evidence_id"], "domain_failures": domain_failures, **screenshots}),
        )

        # Elements + S1 keyboard a11y + S6 content consistency (paint-dependent)
        run_el, el_step, el_reason = await _gate_step("Elements", panel="Elements", paint_dependent=True)
        elem_data: dict[str, Any] = {}
        if run_el:
            elem_res = await collect_elements(cursor.cdp, vault, url, cursor.browser_name)
            kbd_res = await collect_keyboard_a11y(cursor.cdp, vault, url, cursor.browser_name)
            cnt_res = await collect_content_consistency(cursor.cdp, vault, url, cursor.browser_name)
            elem_data = elem_res["data"]
            el_combined = [*elem_res["findings"], *kbd_res["findings"], *cnt_res["findings"]]
            all_findings.extend(el_combined)
            matrix.mark_panel("Elements", covered=True, evidence_ids=(elem_res["evidence_id"],), findings_count=len(el_combined))
            _finish_step(el_step)
        else:
            matrix.mark_panel(
                "Elements",
                covered=False,
                reason=el_reason,
                skipped_by_user=(el_step is not None and el_step.state == StepState.SKIPPED_BY_USER),
            )

        # Console & Issues panel
        run_con, con_step, con_reason = await _gate_step("Console", panel="Console")
        run_iss, iss_step, iss_reason = await _gate_step("Issues panel", panel="Issues panel")
        if run_con or run_iss:
            con_res = collect_console_and_issues(cursor.cdp, vault, url, cursor.browser_name)
            con_findings = [f for f in con_res["findings"] if f["panel"] == "Console"]
            iss_findings = [f for f in con_res["findings"] if f["panel"] == "Issues panel"]
            if run_con:
                all_findings.extend(con_findings)
                matrix.mark_panel("Console", covered=True, evidence_ids=(con_res["evidence_id"],), findings_count=len(con_findings))
                _finish_step(con_step)
            if run_iss:
                all_findings.extend(iss_findings)
                matrix.mark_panel("Issues panel", covered=True, evidence_ids=(con_res["evidence_id"],), findings_count=len(iss_findings))
                _finish_step(iss_step)
        if not run_con:
            matrix.mark_panel("Console", covered=False, reason=con_reason, skipped_by_user=(con_step is not None and con_step.state == StepState.SKIPPED_BY_USER))
        if not run_iss:
            matrix.mark_panel("Issues panel", covered=False, reason=iss_reason, skipped_by_user=(iss_step is not None and iss_step.state == StepState.SKIPPED_BY_USER))

        # Sources
        run_src, src_step, src_reason = await _gate_step("Sources", panel="Sources")
        if run_src:
            src_res = await collect_sources(cursor.cdp, vault, url, cursor.browser_name)
            all_findings.extend(src_res["findings"])
            matrix.mark_panel("Sources", covered=True, evidence_ids=(src_res["evidence_id"],), findings_count=len(src_res["findings"]))
            _finish_step(src_step)
        else:
            matrix.mark_panel("Sources", covered=False, reason=src_reason, skipped_by_user=(src_step is not None and src_step.state == StepState.SKIPPED_BY_USER))

        # Network & Security
        run_net, net_step, net_reason = await _gate_step("Network", panel="Network")
        run_sec, sec_step, sec_reason = await _gate_step("Security", panel="Security")
        if run_net or run_sec:
            net_res = collect_network_and_security(cursor.cdp, vault, url, cursor.browser_name)
            network_failure_rate = dict(net_res.get("network_failure_rate") or {})
            net_findings = [f for f in net_res["findings"] if f["panel"] == "Network"]
            sec_findings = [f for f in net_res["findings"] if f["panel"] == "Security"]
            if run_net:
                all_findings.extend(net_findings)
                matrix.mark_panel("Network", covered=True, evidence_ids=(net_res["evidence_id"],), findings_count=len(net_findings))
                _finish_step(net_step)
            if run_sec:
                all_findings.extend(sec_findings)
                matrix.mark_panel("Security", covered=True, evidence_ids=(net_res["evidence_id"],), findings_count=len(sec_findings))
                _finish_step(sec_step)
        if not run_net:
            matrix.mark_panel("Network", covered=False, reason=net_reason, skipped_by_user=(net_step is not None and net_step.state == StepState.SKIPPED_BY_USER))
        if not run_sec:
            matrix.mark_panel("Security", covered=False, reason=sec_reason, skipped_by_user=(sec_step is not None and sec_step.state == StepState.SKIPPED_BY_USER))

        # Application
        run_app, app_step, app_reason = await _gate_step("Application", panel="Application")
        if run_app:
            app_res = await collect_application(cursor.cdp, vault, url, cursor.browser_name)
            all_findings.extend(app_res["findings"])
            matrix.mark_panel("Application", covered=True, evidence_ids=(app_res["evidence_id"],), findings_count=len(app_res["findings"]))
            _finish_step(app_step)
        else:
            matrix.mark_panel("Application", covered=False, reason=app_reason, skipped_by_user=(app_step is not None and app_step.state == StepState.SKIPPED_BY_USER))

        # Performance / Rendering / Sensors (paint-dependent)
        run_perf, perf_step, perf_reason = await _gate_step("Performance", panel="Performance", paint_dependent=True)
        run_rend, rend_step, rend_reason = await _gate_step("Rendering and layers", panel="Rendering and layers", paint_dependent=True)
        run_sens, sens_step, sens_reason = await _gate_step("Sensors and emulation", panel="Sensors and emulation", paint_dependent=True)
        if run_perf or run_rend or run_sens:
            prs_res = await collect_performance_rendering_sensors(cursor.cdp, vault, url, cursor.browser_name)
            rend_findings = [f for f in prs_res["findings"] if f["panel"] == "Rendering and layers"]
            sens_findings = [f for f in prs_res["findings"] if f["panel"] == "Sensors and emulation"]
            if run_perf:
                matrix.mark_panel("Performance", covered=True, evidence_ids=(prs_res["evidence_id"],))
                _finish_step(perf_step)
            if run_rend:
                all_findings.extend(rend_findings)
                matrix.mark_panel("Rendering and layers", covered=True, evidence_ids=(prs_res["evidence_id"],), findings_count=len(rend_findings))
                _finish_step(rend_step)
            if run_sens:
                all_findings.extend(sens_findings)
                matrix.mark_panel("Sensors and emulation", covered=True, evidence_ids=(prs_res["evidence_id"],), findings_count=len(sens_findings))
                _finish_step(sens_step)
        if not run_perf:
            matrix.mark_panel("Performance", covered=False, reason=perf_reason, skipped_by_user=(perf_step is not None and perf_step.state == StepState.SKIPPED_BY_USER))
        if not run_rend:
            matrix.mark_panel("Rendering and layers", covered=False, reason=rend_reason, skipped_by_user=(rend_step is not None and rend_step.state == StepState.SKIPPED_BY_USER))
        if not run_sens:
            matrix.mark_panel("Sensors and emulation", covered=False, reason=sens_reason, skipped_by_user=(sens_step is not None and sens_step.state == StepState.SKIPPED_BY_USER))

        # Interaction flows & Memory
        run_int, int_step, int_reason = await _gate_step("Interaction flows", panel="Interaction flows")
        run_mem, mem_step, mem_reason = await _gate_step("Memory", panel="Memory")
        if run_int or run_mem:
            try:
                inter_res = await collect_interaction_and_memory(
                    cursor,
                    vault,
                    policy,
                    url,
                    elem_data.get("links", []),
                    transcript,
                    robots_disallow=robots_disallow,
                    read_only_strict=read_only_strict,
                )
                not_tested.extend(inter_res.get("not_tested") or [])
                interaction_coverage_pct = float(inter_res.get("interaction_coverage_pct", 0.0))
                int_findings = [f for f in inter_res["findings"] if f["panel"] == "Interaction flows"]
                mem_findings = [f for f in inter_res["findings"] if f["panel"] == "Memory"]
                if run_int:
                    all_findings.extend(int_findings)
                    matrix.mark_panel("Interaction flows", covered=True, evidence_ids=(inter_res["evidence_id"],), findings_count=len(int_findings))
                    _finish_step(int_step)
                if run_mem:
                    all_findings.extend(mem_findings)
                    matrix.mark_panel("Memory", covered=True, evidence_ids=(inter_res["evidence_id"],), findings_count=len(mem_findings))
                    _finish_step(mem_step)
            except AuthorizationError as err:
                not_tested.append(f"interaction/memory blocked: {err}")
                if run_int:
                    matrix.mark_panel("Interaction flows", covered=False, reason=str(err))
                if run_mem:
                    matrix.mark_panel("Memory", covered=False, reason="Interaction allocation blocked in passive mode")
        if not run_int:
            matrix.mark_panel("Interaction flows", covered=False, reason=int_reason, skipped_by_user=(int_step is not None and int_step.state == StepState.SKIPPED_BY_USER))
        if not run_mem:
            matrix.mark_panel("Memory", covered=False, reason=mem_reason, skipped_by_user=(mem_step is not None and mem_step.state == StepState.SKIPPED_BY_USER))

        # Lighthouse-style
        run_lh, lh_step, lh_reason = await _gate_step("Lighthouse-style", panel="Lighthouse-style")
        if run_lh:
            lh_res = compute_lighthouse_style_scores(all_findings, vault, url)
            lh_scores = lh_res["scores"]
            matrix.mark_panel("Lighthouse-style", covered=True, evidence_ids=(lh_res["evidence_id"],))
            _finish_step(lh_step)
        else:
            matrix.mark_panel("Lighthouse-style", covered=False, reason=lh_reason, skipped_by_user=(lh_step is not None and lh_step.state == StepState.SKIPPED_BY_USER))
        matrix.mark_panel("Cross-browser diff", covered=False, reason="Single browser run; compare in multi-browser orchestrator")

    except _StopRunSignal:
        stopped = True
        if event_bus is not None:
            event_bus.emit("stopped", cursor=cursor.cursor_name, message=f"{cursor.cursor_name} inspection stopped cleanly.")

    if write_matrix:
        matrix.write_markdown()

    return {
        "browser": cursor.browser_name,
        "cursor": cursor.cursor_name,
        "url": url,
        "stopped": stopped,
        "findings": all_findings,
        "source_maps": src_res["source_maps"],
        "source_map_contents": src_res.get("source_map_contents", {}),
        "screenshots": screenshots,
        "lighthouse_scores": lh_scores,
        "not_tested": not_tested,
        "interaction_coverage_pct": interaction_coverage_pct,
        "network_failure_rate": network_failure_rate,
        "coverage": matrix.summary(),
    }
