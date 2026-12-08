"""Multi-browser site audit orchestrator connecting cursors, inspect, truth vault, and verifier."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import re
import threading
import webbrowser
from functools import partial
from pathlib import Path
from typing import Any

from bugarena.agents.registry import SITE_ANALYST_ROLES
from bugarena.audit.ledger import AuditApiSync
from bugarena.browser import (
    AccessPolicy,
    BrowserCursor,
    SessionManager,
    discover_browsers,
    live_session,
)
from bugarena.browser.discovery import extract_browser_overrides
from bugarena.core.atomic_io import atomic_write_json
from bugarena.inspect import runner
from bugarena.inspect.collectors import (
    collect_application,
    collect_console_and_issues,
    collect_elements,
    collect_network_and_security,
    collect_performance_rendering_sensors,
    collect_robots_and_sitemap,
    collect_sources,
    enable_base_domains,
)
from bugarena.inspect.matrix import InspectCoverageMatrix
from bugarena.inspect.precision import PrecisionRun
from bugarena.inspect.runner import collect_cross_browser_diff, run_full_site_inspection
from bugarena.truth import AgentScoreboard, Claim, ClaimLedger, EvidenceVault, TranscriptLogger
from bugarena.truth.claims import ClaimStatus
from bugarena.watch.control import ControlState, InteractionMode, PaceMode, RunController
from bugarena.watch.dashboard import WatchDashboardServer
from bugarena.watch.events import RunEventBus
from bugarena.watch.plan import RunPlanManager
from bugarena.watch.screencast import ScreencastRecorder, build_offline_replay, is_blank_frame
from bugarena.watch.shield import install_page_shield
from bugarena.watch.windows import apply_window_bounds, compute_tile_bounds, save_layout_pref

_EXAGGERATED_ADJECTIVES_RE = re.compile(r"\b(always|all users|every user|catastrophic|100%)\b", re.IGNORECASE)
_INSPECT_PANEL_NAMES = frozenset({
    "elements",
    "console",
    "issues panel",
    "network",
    "security",
    "application",
    "sources",
    "performance",
    "rendering and layers",
    "sensors and emulation",
})


def _env_global_scores_path() -> Path | None:
    explicit = os.environ.get("BUGARENA_AGENT_SCORES_PATH", "").strip()
    if explicit:
        return Path(explicit)
    state_dir = os.environ.get("BUGARENA_STATE_DIR", "").strip()
    if state_dir:
        return Path(state_dir) / "agent_scores.json"
    return None


def _panel_to_analyst(panel: str) -> str:
    return {
        "Console": "console-analyst",
        "Issues panel": "console-analyst",
        "Network": "network-analyst",
        "Elements": "dom-a11y-analyst",
        "Application": "storage-security-analyst",
        "Security": "storage-security-analyst",
        "Performance": "performance-memory-analyst",
        "Memory": "performance-memory-analyst",
        "Sources": "js-source-analyst",
        "Rendering and layers": "responsive-analyst",
        "Sensors and emulation": "responsive-analyst",
        "Interaction flows": "dom-a11y-analyst",
        "Cross-browser diff": "cross-browser-diff-analyst",
    }.get(panel, SITE_ANALYST_ROLES[0])


class SiteAuditCoordinator:
    """Runs multi-browser site audits with truth-enforced claims, independent verification, and honesty checks."""

    def __init__(self, output_root: Path | str = "bugarena_reports"):
        self.sessions = SessionManager(default_output_root=output_root)
        self._runs: dict[str, dict[str, Any]] = {}
        self._watch: dict[str, dict[str, Any]] = {}
        self._precision_locks: dict[str, asyncio.Lock] = {}


    def _precision_run(self, session: dict, profile: str, max_iterations: int) -> PrecisionRun:
        if not 1 <= max_iterations <= 60:
            raise ValueError("max_iterations must be between 1 and 60.")
        run_dir = Path(session["run_dir"])
        vault = EvidenceVault(run_dir)
        policy = session["policy"].model_copy(update={"allow_subdomains": False})
        executable = session.get("detected_browsers", {}).get("chrome", {}).get("executable", "")
        observe = partial(runner.observe_precision_route, executable=executable, policy=policy,
                          vault=vault, scope_paths=tuple(session.get("scope_paths", ["/"])))
        run = PrecisionRun(session, profile, max_iterations, observe, vault, None)
        run.sync = AuditApiSync(policy.site_url, session["run_id"], run.state["remote_run_id"])
        return run

    async def precision_round(self, run_id: str, profile: str = "strict", max_iterations: int = 60) -> dict[str, Any]:
        """Commit one strict public QA iteration without overlapping another iteration in this session."""
        session = self.sessions.get_session(run_id)
        if "chrome" not in session.get("browsers", []):
            raise PermissionError("Precision QA requires a session grant for Chrome.")
        if not session.get("detected_browsers", {}).get("chrome", {}).get("found"):
            raise FileNotFoundError("Granted Chrome executable was not found.")
        async with self._precision_locks.setdefault(run_id, asyncio.Lock()):
            run = self._precision_run(session, profile, max_iterations)
            return await run.advance()

    def precision_status(self, run_id: str) -> dict[str, Any]:
        session = self.sessions.get_session(run_id)
        path = Path(session["run_dir"]) / "precision_ledger.json"
        if not path.is_file():
            return {}
        state = json.loads(path.read_text(encoding="utf-8"))
        return self._precision_run(session, state["profile"], state["max_iterations"]).summarize()

    def retract_precision_claim(self, run_id: str, claim_id: str, *, reason: str, by_agent: str = "self") -> dict[str, Any]:
        """Retract a precision-run finding in precision_ledger.json and record a /learn rule."""
        session = self.sessions.get_session(run_id)
        path = Path(session["run_dir"]) / "precision_ledger.json"
        if not path.is_file():
            raise KeyError(f"No precision ledger for run '{run_id}'.")
        state = json.loads(path.read_text(encoding="utf-8"))
        return self._precision_run(session, state["profile"], state["max_iterations"]).retract_claim(
            claim_id, reason=reason, by_agent=by_agent
        )

    def ensure_watch_runtime(
        self,
        run_id: str,
        *,
        panels: str | list[str] | None = None,
    ) -> dict[str, Any]:
        """Lazily initialize and return shared Watch Mode runtime (bus, controller, plan, dashboard) for run_id."""
        if run_id in self._watch:
            return self._watch[run_id]
        sess = self.sessions.get_session(run_id)
        run_dir = Path(sess["run_dir"])
        answers = sess.get("answers", {})
        policy: AccessPolicy = sess["policy"]
        vault = EvidenceVault(run_dir)
        scoreboard = AgentScoreboard(run_dir, global_scores_path=_env_global_scores_path())
        ledger = ClaimLedger(run_dir, vault=vault, scoreboard=scoreboard)
        transcript = TranscriptLogger(run_dir)

        bus = RunEventBus(run_dir, transcript=transcript, sensitive_patterns=(sess["session_token"],))
        raw_mode = str(answers.get("interaction_mode", "view_only")).strip().lower()
        mode = InteractionMode(raw_mode) if raw_mode in ("view_only", "co_pilot") else InteractionMode.VIEW_ONLY
        raw_pace = str(answers.get("pace", "autopilot")).strip().lower()
        pace = PaceMode(raw_pace) if raw_pace in ("autopilot", "step_by_step") else PaceMode.AUTOPILOT
        try:
            speed = float(answers.get("slow_motion", answers.get("speed_factor", 1.0)))
        except (TypeError, ValueError):
            speed = 1.0
        speed = max(1.0, min(10.0, speed))
        controller = RunController(
            event_bus=bus,
            speed_factor=speed,
            interaction_mode=mode,
            pace=pace,
            user_only_stop=policy.user_only_stop,
        )

        eff_panels = panels if panels is not None else answers.get("inspect_panels", "all")
        granted = [b.lower() for b in sess.get("browsers", [])]
        plan = RunPlanManager(
            run_dir=run_dir,
            policy=policy,
            browsers=granted,
            panels=eff_panels,
            event_bus=bus,
        )

        rt: dict[str, Any] = {
            "bus": bus,
            "controller": controller,
            "plan": plan,
            "vault": vault,
            "ledger": ledger,
            "scoreboard": scoreboard,
            "transcript": transcript,
            "ui_lock": threading.Lock(),
            "latest_frames": {},
            "current_steps": {},
            "loop": None,
        }

        def _cursors_provider() -> list[dict[str, Any]]:
            cur_sess = self.sessions.get_session(run_id)
            with rt["ui_lock"]:
                frames_snap = dict(rt["latest_frames"])
                steps_snap = dict(rt["current_steps"])
            out = []
            for cname, cur in list(cur_sess.get("cursors", {}).items()):
                out.append({
                    "cursor_name": cname,
                    "browser_name": cur.browser_name,
                    "version": cur_sess.get("detected_browsers", {}).get(cur.browser_name, {}).get("version", ""),
                    "state": controller.state.value if cur.cdp else "closed",
                    "current_step": steps_snap.get(cname, ""),
                    "frame_data_url": frames_snap.get(cname, ""),
                })
            return out

        def _layout_cb(layout_name: str) -> None:
            clean = save_layout_pref(layout_name)
            cur_sess = self.sessions.get_session(run_id)
            cur_sess["answers"]["window_layout"] = clean
            loop = rt.get("loop")
            if loop is not None and not loop.is_closed():
                with contextlib.suppress(RuntimeError):
                    loop.call_soon_threadsafe(lambda: asyncio.create_task(self.re_tile_windows(run_id, clean)))

        dash = WatchDashboardServer(
            run_id=run_id,
            run_dir=run_dir,
            policy=policy,
            event_bus=bus,
            controller=controller,
            plan_manager=plan,
            vault=vault,
            ledger=ledger,
            scoreboard=scoreboard,
            layout_callback=_layout_cb,
            cursors_provider=_cursors_provider,
        )
        rt["dashboard"] = dash
        self._watch[run_id] = rt
        return rt

    async def re_tile_windows(self, run_id: str, layout: str) -> dict[str, Any]:
        clean = save_layout_pref(layout)
        rt = self.ensure_watch_runtime(run_id)
        sess = self.sessions.get_session(run_id)
        sess["answers"]["window_layout"] = clean
        if rt.get("dashboard") is not None:
            rt["dashboard"]._current_layout = clean
        cursors = list(sess.get("cursors", {}).values())
        moved = 0
        for idx, cur in enumerate(cursors):
            if cur.cdp is not None and not cur.headless:
                bounds = compute_tile_bounds(len(cursors), idx, layout=clean)
                if await apply_window_bounds(cur.cdp, bounds):
                    moved += 1
        rt["bus"].emit(
            "user_intervention",
            message=f"Window layout -> {clean} (repositioned {moved} cursor windows)",
            data={"action": "layout", "layout": clean, "repositioned": moved},
        )
        return {"run_id": run_id, "layout": clean, "repositioned": moved}

    async def emit_mcp_narration(
        self,
        ctx: Any,
        bus: RunEventBus,
        *,
        cursor: str,
        step_index: int,
        total_steps: int,
        panel: str,
        url: str,
        check_rate_limit: bool = True,
    ) -> bool:
        """Emit rate-limited (<=1/s per cursor) Watch progress notification & log message if MCP ctx supports it."""
        if ctx is None or (check_rate_limit and not bus.should_emit_progress(cursor)):
            return False
        msg = bus.format_progress_line(cursor, step_index, total_steps, panel, url)
        sent = False
        if hasattr(ctx, "report_progress"):
            with contextlib.suppress(Exception):
                await ctx.report_progress(step_index, total_steps, msg)
                sent = True
        if hasattr(ctx, "info"):
            with contextlib.suppress(Exception):
                await ctx.info(msg)
                sent = True
        return sent

    @staticmethod
    def _check_claim_honesty(
        claim: Claim,
        vault: EvidenceVault,
        skipped_panels: set[str],
    ) -> list[str]:
        issues: list[str] = []
        if _EXAGGERATED_ADJECTIVES_RE.search(claim.statement):
            issues.append("Contains unquantified absolute claim ('always'/'all users'/'catastrophic').")
        if claim.evidence_type != "DYNAMIC" and (claim.severity == "Critical" or claim.proposed_severity == "Critical"):
            issues.append("STATIC finding proposed Critical severity.")
        if not claim.evidence_refs or not vault.get(claim.evidence_refs[0]):
            issues.append("Primary evidence_ref missing in vault.")
        if claim.user_assisted and claim.status == ClaimStatus.CONFIRMED and not claim.clean_replay_verified:
            issues.append("user_assisted claim marked CONFIRMED without clean view_only replay.")
        if claim.where_found.get("panel") in skipped_panels:
            issues.append(f"Claim cites panel '{claim.where_found.get('panel')}' skipped by user.")
        return issues

    def run_honesty_audit(
        self,
        ledger: ClaimLedger,
        vault: EvidenceVault,
        *,
        matrix: InspectCoverageMatrix | None = None,
    ) -> list[dict[str, Any]]:
        """Honesty-auditor red team: flag exaggerated adjectives, STATIC Critical, user-skipped or unverified/blank claims."""
        flagged: list[dict[str, Any]] = []
        skipped_panels: set[str] = set()
        if matrix is not None:
            for p in matrix.summary().get("panels", []):
                if p.get("skipped_by_user"):
                    skipped_panels.add(str(p.get("panel")))
                    if p.get("covered"):
                        flagged.append({
                            "claim_id": f"PANEL:{p.get('panel')}",
                            "issues": ["Panel marked skipped_by_user cannot also be covered=True."],
                        })

        for claim in ledger.claims:
            issues = self._check_claim_honesty(claim, vault, skipped_panels)
            if issues:
                flagged.append({"claim_id": claim.id, "issues": issues})

        for ent in vault.entries():
            if ent.tool_name.startswith("cdp.captureScreenshot") and ent.rel_path.lower().endswith(".png"):
                fpath = vault.run_dir / ent.rel_path
                if not fpath.is_file():
                    flagged.append({"claim_id": f"EVIDENCE:{ent.evidence_id}", "issues": ["Screenshot missing on disk."]})
                else:
                    raw = fpath.read_bytes()
                    if is_blank_frame(raw):
                        flagged.append({"claim_id": f"EVIDENCE:{ent.evidence_id}", "issues": ["Blank/minimized PNG screenshot recorded."]})
        return flagged

    def close_watch_runtime(self, run_id: str) -> None:
        rt = self._watch.pop(run_id, None)
        if rt and rt.get("dashboard") is not None:
            with contextlib.suppress(Exception):
                rt["dashboard"].stop()

    async def end_live_session(self, run_id: str) -> dict[str, Any]:
        """Close all persistent browser cursors for run_id, delete profiles, and stop Watch runtime."""
        res = await live_session.end_session(run_id, session_manager=self.sessions)
        self.close_watch_runtime(run_id)
        return res

    async def start_and_run_round(
        self,
        run_id: str,
        *,
        headless: bool | None = None,
        panels: str | list[str] = "all",
        target_url: str | None = None,
        watch_mode: str | None = None,
        ctx: Any | None = None,
    ) -> dict[str, Any]:
        """Launch isolated [mcp_<browser>] cursors for confirmed session, inspect in parallel, verify claims."""
        sess = self.sessions.get_session(run_id)
        run_dir = Path(sess["run_dir"])
        policy: AccessPolicy = sess["policy"]
        effective_url = target_url or policy.site_url
        policy.assert_action_allowed("navigate", target_url=effective_url)

        if not sess["browsers"]:
            from bugarena.browser.cursor import AuthorizationError

            raise AuthorizationError(
                "No browser access granted; permit at least one browser via IDE prompt or session_confirm(answers={'browsers': [...]})."
            )
        answers = sess.get("answers", {})
        watch_prefs = dict(sess.get("watch_prefs") or {})
        if watch_mode is not None:
            eff_watch_mode = watch_mode
        elif headless is True:
            eff_watch_mode = "headless"
        elif headless is False:
            eff_watch_mode = "visible"
        else:
            eff_watch_mode = str(watch_prefs.get("watch_mode") or answers.get("watch_mode") or "visible")
        is_headless = eff_watch_mode == "headless"

        rt = self.ensure_watch_runtime(run_id, panels=panels)
        if rt["controller"].state == ControlState.STOPPED:
            raise PermissionError("Run was stopped by the user via the Watch Mode dashboard.")
        rt["loop"] = asyncio.get_running_loop()
        if int(sess.get("round_count", 0)) >= 1:
            rt["plan"].reset_for_new_round()
        vault: EvidenceVault = rt["vault"]
        ledger: ClaimLedger = rt["ledger"]
        transcript: TranscriptLogger = rt["transcript"]

        overrides = extract_browser_overrides(answers)
        detected = discover_browsers(overrides=overrides)
        by_name = {b.name: b for b in detected}
        granted = [b.lower() for b in sess["browsers"]]
        requested = [
            b for b in granted
            if b in by_name and by_name[b].found and not rt["plan"].is_browser_excluded(b)
        ]
        skipped_browsers = {
            b: (
                "Excluded by user plan narrowing"
                if rt["plan"].is_browser_excluded(b)
                else (by_name[b].notes if b in by_name else "Unknown browser")
            )
            for b in granted
            if b not in requested
        }
        if not requested:
            raise RuntimeError(f"No granted installed browsers available. Skipped: {skipped_browsers}")

        dash: WatchDashboardServer = rt["dashboard"]
        dash.start()
        blocked_ports = (dash.port,) if dash.port else ()
        if (
            not is_headless
            and watch_prefs.get("open_dashboard", True)
            and not rt.get("dashboard_opened")
            and os.environ.get("BUGARENA_NO_BROWSER_OPEN") != "1"
        ):
            with contextlib.suppress(Exception):
                webbrowser.open(dash.create_bootstrap_url())
            rt["dashboard_opened"] = True

        layout_name = str(answers.get("window_layout") or watch_prefs.get("window_layout") or "tile_primary")
        tile_bounds = [
            compute_tile_bounds(len(requested), idx, layout=layout_name)
            for idx in range(len(requested))
        ]
        record_replay = bool(watch_prefs.get("record_replay", answers.get("record_replay", True)))

        cursors: dict[str, BrowserCursor] = {}
        shields: dict[str, Any] = rt.setdefault("shields", {})
        recorders: list[ScreencastRecorder] = []
        replay_info: dict[str, Any] = {}
        succeeded = False
        try:
            for idx, bname in enumerate(requested):
                cur = await live_session.get_or_launch(
                    run_id,
                    bname,
                    executable=by_name[bname].executable,
                    run_dir=run_dir,
                    headless=is_headless,
                    watch_mode=eff_watch_mode,
                    window_bounds=tile_bounds[idx] if idx < len(tile_bounds) else None,
                    session_manager=self.sessions,
                )
                cursors[bname] = cur
                if cur.cdp is not None and not is_headless:
                    existing_shield = shields.get(bname)
                    if existing_shield is not None and getattr(existing_shield, "cdp", None) is cur.cdp:
                        shield = existing_shield
                    else:
                        shield = await install_page_shield(
                            cdp=cur.cdp,
                            cursor_name=cur.cursor_name,
                            policy=policy,
                            controller=rt["controller"],
                            event_bus=rt["bus"],
                            blocked_ports=blocked_ports,
                            initial_url=effective_url,
                        )
                        shields[bname] = shield
                    if record_replay:
                        def _make_step_fn(cname: str) -> Any:
                            def _get_step() -> str:
                                with rt["ui_lock"]:
                                    return str(rt["current_steps"].get(cname, ""))
                            return _get_step

                        def _make_suspend_fn(s_obj: Any) -> Any:
                            def _check() -> tuple[bool, str]:
                                if getattr(s_obj, "is_password_focused", False):
                                    return True, "password input focused"
                                if rt["controller"].interaction_mode == InteractionMode.CO_PILOT:
                                    u = s_obj.last_allowed_url
                                    if any(tok in u.lower() for tok in ("login", "signin", "sso", "oauth", "auth", "password")):
                                        return True, "co_pilot auth URL"
                                return False, ""
                            return _check

                        rec = ScreencastRecorder(
                            cursor_name=cur.cursor_name,
                            browser=bname,
                            cdp=cur.cdp,
                            run_dir=run_dir,
                            event_bus=rt["bus"],
                            latest_frames=rt["latest_frames"],
                            current_step_fn=_make_step_fn(cur.cursor_name),
                            should_suspend_fn=_make_suspend_fn(shield),
                        )
                        await rec.start()
                        recorders.append(rec)

            sem = asyncio.Semaphore(3)

            async def _run_browser(bname: str, cur: BrowserCursor) -> tuple[str, dict[str, Any]]:
                async with sem:
                    async def _narrate(step_idx: int, total_steps: int, panel_name: str, nav_url: str) -> None:
                        await self.emit_mcp_narration(
                            ctx,
                            rt["bus"],
                            cursor=cur.cursor_name,
                            step_index=step_idx,
                            total_steps=total_steps,
                            panel=panel_name,
                            url=nav_url,
                            check_rate_limit=False,
                        )

                    res = await run_full_site_inspection(
                        cursor=cur,
                        url=effective_url,
                        policy=policy,
                        vault=vault,
                        transcript=transcript,
                        panels=panels,
                        write_matrix=False,
                        controller=rt["controller"],
                        plan=rt["plan"],
                        event_bus=rt["bus"],
                        shield=shields.get(bname),
                        require_non_blank=(eff_watch_mode == "visible"),
                        narration_fn=_narrate if ctx is not None else None,
                        current_steps=rt["current_steps"],
                    )
                    return bname, res

            per_browser: dict[str, dict[str, Any]] = {}
            async with asyncio.TaskGroup() as tg:
                tasks = [tg.create_task(_run_browser(b, c)) for b, c in cursors.items()]
            for t in tasks:
                bname, bres = t.result()
                per_browser[bname] = bres

            for rec in recorders:
                await rec.stop()
            if record_replay and not is_headless:
                replay_info = build_offline_replay(
                    run_dir,
                    event_bus=rt["bus"],
                    vault=vault,
                    recorders=recorders,
                )

            raw_findings: list[dict[str, Any]] = []
            for res in per_browser.values():
                raw_findings.extend(res["findings"])

            diff_res = collect_cross_browser_diff(per_browser, vault, policy.site_url)
            raw_findings.extend(diff_res.get("findings", []))

            # Merge coverage matrices across ALL browsers & mark Cross-browser diff when >= 2 ran
            matrix = InspectCoverageMatrix(run_dir)
            merged_cov: dict[str, dict[str, Any]] = {}
            for res in per_browser.values():
                for p_item in res["coverage"]["panels"]:
                    pname = p_item["panel"]
                    if pname == "Cross-browser diff":
                        continue
                    cur = merged_cov.setdefault(
                        pname,
                        {"covered": False, "skipped_by_user": False, "reasons": [], "evidence_ids": [], "findings_count": 0},
                    )
                    if p_item["covered"]:
                        cur["covered"] = True
                    if p_item.get("skipped_by_user"):
                        cur["skipped_by_user"] = True
                    if p_item["reason"]:
                        cur["reasons"].append(p_item["reason"])
                    for eid in p_item["evidence_ids"]:
                        if eid not in cur["evidence_ids"]:
                            cur["evidence_ids"].append(eid)
                    cur["findings_count"] += int(p_item["findings_count"])

            for pname, cur in merged_cov.items():
                is_skipped = bool(cur["skipped_by_user"] and not cur["covered"])
                matrix.mark_panel(
                    pname,
                    covered=cur["covered"],
                    reason=" | ".join(dict.fromkeys(cur["reasons"])),
                    evidence_ids=tuple(cur["evidence_ids"]),
                    findings_count=cur["findings_count"],
                    skipped_by_user=is_skipped,
                )
            if len(per_browser) >= 2:
                matrix.mark_panel(
                    "Cross-browser diff",
                    covered=True,
                    evidence_ids=(diff_res["evidence_id"],) if diff_res.get("evidence_id") else (),
                    findings_count=len(diff_res.get("findings", [])),
                )
            else:
                matrix.mark_panel(
                    "Cross-browser diff",
                    covered=False,
                    reason=f"Single browser run ({list(per_browser)}); skipped={skipped_browsers}",
                )
            matrix.write_markdown()

            round_num = int(sess.get("round_count", 0)) + 1
            sess["round_count"] = round_num

            skipped_panels = {
                str(p.get("panel"))
                for p in matrix.summary().get("panels", [])
                if p.get("skipped_by_user")
            }

            # Submit findings into ClaimLedger via CitationChecker + honesty check + verifier pass
            for idx, item in enumerate(raw_findings, 1):
                cid = f"F-{idx:04d}" if round_num == 1 else f"F-R{round_num:02d}-{idx:04d}"
                analyst = _panel_to_analyst(item["panel"])
                ev_txt = vault.read_artifact_text(item["evidence_refs"][0]) or ""
                hint = str(item.get("quote_hint") or "")
                detail_snip = item["detail"][:60] if item.get("detail") else ""
                spans: list[str] = []
                if hint and hint in ev_txt:
                    spans.append(hint)
                elif detail_snip and detail_snip in ev_txt:
                    spans.append(detail_snip)
                c_nums = tuple(n for n in item.get("cited_numbers", ()) if n and n in ev_txt)

                claim = Claim(
                    id=cid,
                    statement=item["title"],
                    evidence_refs=tuple(item["evidence_refs"]),
                    quoted_spans=tuple(spans),
                    cited_numbers=c_nums,
                    confidence=0.9,
                    found_by=analyst,
                    evidence_type="DYNAMIC",
                    proposed_severity=item.get("severity", "Medium"),
                    where_found=item.get("where_found", {}),
                    how_it_occurs=item.get("detail", ""),
                    fix_guidance=item.get("fix_guidance", ""),
                    browsers_affected=tuple(item.get("browsers_affected", ())),
                    user_assisted=bool(rt["controller"].user_assisted),
                )
                sub = ledger.submit_claim(
                    claim,
                    security_exploitable=bool(item.get("exploitable", False)),
                    common_path_broken=(item.get("severity") == "High"),
                    a11y_or_perf_barrier=(item.get("severity") == "Medium"),
                )
                transcript.log(
                    agent=analyst,
                    cursor=f"[mcp_{item['browsers_affected'][0]}]" if item.get("browsers_affected") else "[mcp_site]",
                    tool="claim.submit",
                    args={"claim_id": cid, "refs": list(claim.evidence_refs)},
                    result_bytes=json.dumps({"accepted": sub["accepted"], "status": str(sub["status"])}),
                )
                if sub["accepted"]:
                    flagged_now = bool(self._check_claim_honesty(sub["claim"], vault, skipped_panels))
                    verdict = "UNVERIFIED" if (flagged_now or claim.user_assisted) else "CONFIRMED"
                    v_detail = (
                        "Flagged by honesty audit or user_assisted prior to confirmation."
                        if (flagged_now or claim.user_assisted)
                        else f"Verified dynamically across {list(per_browser)}"
                    )
                    ledger.record_verification(
                        cid,
                        verifier="verifier",
                        verdict=verdict,
                        detail=v_detail,
                        clean_replay_verified=False,
                    )
                    transcript.log(
                        agent="verifier",
                        cursor="[mcp_verifier]",
                        tool="claim.verify",
                        args={"claim_id": cid},
                        result_bytes=json.dumps({"verdict": verdict, "detail": v_detail}),
                    )

            honesty_flags = self.run_honesty_audit(ledger, vault, matrix=matrix)
            merged_smaps: dict[str, dict[str, Any]] = {}
            for res in per_browser.values():
                merged_smaps.update(res.get("source_map_contents", {}))
            if merged_smaps:
                atomic_write_json(run_dir / "source_maps.json", merged_smaps, indent=2, prefix=".smaps_")
            state_rec = {
                "run_id": run_id,
                "run_dir": str(run_dir),
                "round": round_num,
                "watch_mode": eff_watch_mode,
                "dashboard_url": dash.base_url,
                "replay_html": replay_info.get("replay_html", ""),
                "browsers_used": list(per_browser),
                "skipped_browsers": skipped_browsers,
                "source_maps": next(iter(per_browser.values())).get("source_maps", {}),
                "screenshots": {b: r["screenshots"] for b, r in per_browser.items()},
                "coverage": matrix.summary(),
                "honesty_flags": honesty_flags,
                "claims_count": len(ledger.claims),
                "confirmed_count": sum(1 for c in ledger.claims if c.status.value == "CONFIRMED"),
            }
            self._runs[run_id] = state_rec
            succeeded = True
            return state_rec
        finally:
            if not succeeded:
                with contextlib.suppress(Exception):
                    dash.stop()
            for rec in recorders:
                with contextlib.suppress(Exception):
                    await rec.stop()

    async def inspect_panel(
        self,
        run_id: str,
        browser: str,
        panel: str,
        args: dict[str, Any] | None = None,
        *,
        headless: bool | None = None,
        watch_mode: str | None = None,
    ) -> dict[str, Any]:
        """Targeted on-demand DevTools panel inspection on the granted browser."""
        sess = self.sessions.get_session(run_id)
        p_low = panel.strip().lower()
        if p_low not in _INSPECT_PANEL_NAMES and not any(
            k in p_low for k in ("element", "console", "issue", "network", "security", "application", "source", "performance", "render", "sensor")
        ):
            raise ValueError(
                f"Unknown panel {panel!r} (unsupported in single-browser inspect_panel); supported: {sorted(_INSPECT_PANEL_NAMES)}"
            )
        policy: AccessPolicy = sess["policy"]
        b_low = browser.strip().lower()
        granted = [b.lower() for b in sess.get("browsers", [])]
        if b_low not in granted:
            from bugarena.browser.cursor import AuthorizationError

            raise AuthorizationError(
                f"Browser '{browser}' is not permitted for this session; granted browsers: {granted}."
            )
        run_dir = Path(sess["run_dir"])
        rt_existing = self._watch.get(run_id)
        if rt_existing is not None and rt_existing["controller"].state == ControlState.STOPPED:
            raise PermissionError("Run was stopped by the user via the Watch Mode dashboard.")
        vault = rt_existing["vault"] if rt_existing else EvidenceVault(run_dir)
        transcript = rt_existing["transcript"] if rt_existing else TranscriptLogger(run_dir)
        answers = sess.get("answers", {})
        overrides = extract_browser_overrides(answers)
        by_name = {b.name: b for b in discover_browsers(overrides=overrides)}
        if b_low not in by_name or not by_name[b_low].found:
            raise FileNotFoundError(f"Browser '{browser}' not found on host.")

        blocked_ports = (
            (rt_existing["dashboard"].port,)
            if (rt_existing and rt_existing.get("dashboard") and rt_existing["dashboard"].port)
            else ()
        )
        target_url = str((args or {}).get("url") or policy.site_url)
        policy.assert_action_allowed("navigate", target_url=target_url, blocked_ports=blocked_ports)
        policy.assert_action_allowed("robots_check", target_url=target_url, blocked_ports=blocked_ports)
        meta_res = await collect_robots_and_sitemap(target_url, vault)
        robots_disallow: tuple[str, ...] = tuple(meta_res.get("robots_disallow", ()))
        policy.assert_action_allowed(
            "navigate",
            target_url=target_url,
            robots_disallow=robots_disallow,
            blocked_ports=blocked_ports,
        )
        eff_wm = (
            watch_mode
            if watch_mode is not None
            else ("headless" if headless is True else str(answers.get("watch_mode", "visible")))
        )
        cursor = await live_session.get_or_launch(
            run_id,
            b_low,
            executable=by_name[b_low].executable,
            run_dir=run_dir,
            headless=(eff_wm == "headless"),
            watch_mode=eff_wm,
            session_manager=self.sessions,
        )
        assert cursor.cdp is not None
        if eff_wm != "headless":
            rt_panel = rt_existing or self.ensure_watch_runtime(run_id)
            shields = rt_panel.setdefault("shields", {})
            existing_shield = shields.get(b_low)
            if existing_shield is None or getattr(existing_shield, "cdp", None) is not cursor.cdp:
                dash_port = rt_panel["dashboard"].port
                shields[b_low] = await install_page_shield(
                    cdp=cursor.cdp,
                    cursor_name=cursor.cursor_name,
                    policy=policy,
                    controller=rt_panel["controller"],
                    event_bus=rt_panel["bus"],
                    blocked_ports=(dash_port,) if dash_port else (),
                    initial_url=target_url,
                )
        await enable_base_domains(cursor.cdp)
        await cursor.navigate(target_url, policy=policy, robots_disallow=robots_disallow, blocked_ports=blocked_ports)
        if "element" in p_low:
            res = await collect_elements(cursor.cdp, vault, target_url, browser)
        elif "console" in p_low or "issue" in p_low:
            res = collect_console_and_issues(cursor.cdp, vault, target_url, browser)
        elif "source" in p_low:
            res = await collect_sources(cursor.cdp, vault, target_url, browser)
        elif "network" in p_low or "security" in p_low:
            res = collect_network_and_security(cursor.cdp, vault, target_url, browser)
        elif "application" in p_low:
            res = await collect_application(cursor.cdp, vault, target_url, browser)
        else:
            res = await collect_performance_rendering_sensors(cursor.cdp, vault, target_url, browser)
        transcript.log(
            agent="inspect_panel",
            cursor=cursor.cursor_name,
            tool=f"panel.{panel}",
            args={"url": target_url},
            result_bytes=json.dumps({"evidence_id": res.get("evidence_id"), "findings": len(res.get("findings", []))}),
        )
        return res

    def status(self, run_id: str) -> dict[str, Any]:
        sess = self.sessions.get_session(run_id)
        run_dir = Path(sess["run_dir"])
        vault = EvidenceVault(run_dir)
        scoreboard = AgentScoreboard(run_dir, global_scores_path=_env_global_scores_path())
        ledger = ClaimLedger(run_dir, vault=vault, scoreboard=scoreboard)
        return {
            "run_id": run_id,
            "run_dir": str(run_dir),
            "access_level": sess["policy"].access_level,
            "claims_total": len(ledger.claims),
            "confirmed": sum(1 for c in ledger.claims if c.status.value == "CONFIRMED"),
            "retracted": sum(1 for c in ledger.claims if c.status.value == "RETRACTED"),
            "rejected": sum(1 for c in ledger.claims if c.status.value == "REJECTED"),
            "vault_valid": vault.verify_chain()["valid"],
            "details": self._runs.get(run_id, {}),
        }
