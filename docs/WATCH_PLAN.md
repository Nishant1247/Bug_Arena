# BugArena Watch Mode — Implementation Plan (`docs/WATCH_PLAN.md`)

> **Workflow:** Authored under `superpowers:writing-plans` + `ponytail` ("smallest complete change; reuse existing `EvidenceVault`, `TranscriptLogger`, `AccessPolicy`, `ClaimLedger`, `CDPClient`, `starlette`/`uvicorn`"). Reviewed by ECC `architect` and `security-reviewer` prior to writing `src/bugarena/watch/`.

**Goal:** Replace hidden `--headless=new` site-audit launches with `watch_mode="visible"` non-intrusive per-cursor Chromium windows, anti-throttling background persistence, interactive view-only/co-pilot page shields, authenticated local live Starlette dashboard, editable step plans with honest `skipped_by_user` accounting, screencast replay, and MCP narration/control tools.

**Architecture:** All runtime state revolves around a single append-only, hash-chained `RunEvent` bus (`src/bugarena/watch/events.py`) stored under `<run_dir>/events/run_events.jsonl` plus mirror records into `TranscriptLogger`. `RunController` (`control.py`) and `PlanManager` (`plan.py`) coordinate step execution pauses, speed slow-motion, dependency-aware plan edits, and `session_confirm` scope-widening gates, while `dashboard/` exposes a token-, Host-, Origin-, and CSRF-locked `127.0.0.1` Starlette UI + SSE stream without introducing third-party dependencies.

**Tech Stack:** Python 3.11+, stdlib RFC 6455 `CDPClient`, `starlette` 1.10 + `uvicorn` 0.54 (already in `.venv`), `pydantic` v2, Win32 `ctypes` (`STARTUPINFO SW_SHOWNOACTIVATE`, test-only window/focus enumeration).

---

## Global Constraints (Non-Negotiable Invariants)
- **Precedence:** Safety > Truth Protocol > Watch requirements (`W1`–`W12`) > everything else.
- **No OS Input Automation:** Zero imports of `pyautogui`, `pynput`, or Win32 mouse/keyboard injection anywhere in `src/`. Note: `tests/unit/test_browser_layer.py:21-33` fails if the win32 input API symbol name appears anywhere in `src/**/*.py` (even comments/docstrings). Test-only window/foreground queries live in `src/bugarena/watch/focus.py` (strictly read-only `GetForegroundWindow` / `EnumWindows` / `GetWindowRect`).
- **Zero Unpermitted Scope Widening:** `AccessPolicy` stays frozen; narrowing (excluding URLs/panels/browsers) takes effect immediately; widening (new origins, higher `max_pages`/`max_rps`, `passive -> full_access`, ungranted browsers, disabling `respect_robots_txt`) MUST be rejected (`403`/`PermissionError`) and routed through `SessionManager.amend_session(...)` appending to `scope_and_authorization.md`.
- **Required Safety/Truth Steps Locked:** `auth_gate`, `evidence_scrub`, `evidence_verify`, and `honesty_audit` steps carry `required=True` and cannot be removed, skipped, or reordered past their topological bounds.
- **No Fabricated / Minimized Screenshots:** Evidence screenshots (`capture_screenshots`) MUST execute only while `Browser.getWindowForTarget` reports `windowState != "minimized"` AND `visibilityState == "visible"`, and image bytes differ from blank-frame baseline. Minimized windows mark paint-dependent steps `deferred` with bounded wait / `STOPPED` abort so `TaskGroup` never deadlocks.
- **Dashboard Security (Cross-Port Hardened):** Bind `127.0.0.1:0` with `proxy_headers=False`, `server_header=False`, `access_log=False`. Enforce exact canonical `Host: 127.0.0.1:<port>`, no CORS middleware (`OPTIONS` -> `403`/`405`), exact `Origin: http://127.0.0.1:<port>` + `Sec-Fetch-Site != cross-site` + `Content-Type: application/json` + separate `X-CSRF-Token` on every `POST`. Single-use short-lived bootstrap code (`GET /auth?code=<one_time_code>` -> `HttpOnly; SameSite=Strict` cookie + `303` redirect to `/`), rejecting `?token=` in `/stream` queries (`EventSource` sends same-origin cookie; test/CLI clients use `X-Watch-Token`). Emit strict CSP (`default-src 'none'; script-src 'self' 'nonce-...'; ... frame-ancestors 'none'`), `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`.
- **Backward Compatibility Contracts:** Keep `QUESTIONNAIRE_ITEMS` length `13` (emit the 7 Watch additions under `watch_questions` in `session_prepare`), keep `BrowserCursor.launch(headless: bool = True)` default `True` while setting `site_audit_start` / `site_audit_round` / `inspect_panel` defaults to `watch_mode="visible"` (`headless=None` resolves via `watch_mode`), and preserve `COVERED` / `NOT COVERED` markdown columns in `InspectCoverageMatrix` with optional `SKIPPED_BY_USER` / `DEFERRED` labels (`covered=False`).

---

## Trust Boundaries (Dashboard & Control Plane)
1. **Untrusted Audited Web Page -> Cursor (`BrowserCursor` + `collectors` + `shield`):**
   - Arbitrary page titles, console errors, DOM selectors, URLs, and screencast pixels are untrusted.
   - All text placed into dashboard HTML/SSE or `replay.html` MUST use `textContent` (zero `innerHTML`/`insertAdjacentHTML`/`eval`) and HTML-safe JSON serialization (`<`->`\u003c`, `>`->`\u003e`, `&`->`\u0026`, `\u2028`/`\u2029` escaped). Target URLs assigned to `<a href>` MUST verify `http:`/`https:` scheme.
   - Standalone `replay.html` embeds `<meta http-equiv="Content-Security-Policy">` with explicit SHA-256 script/style hashes (no `'unsafe-inline'`).
   - Shield enforces CDP **`Input.setIgnoreInputEvents(true)`** in `view_only` (zero in-page DOM click unlock) and runs `isTrusted === true` listeners in an **isolated CDP execution world** (`Page.addScriptToEvaluateOnNewDocument` with `worldName` + `Runtime.addBinding`), so target-page JS or `collect_interaction_and_memory`'s synthetic clicks cannot forge/spoof `user_action` or taint evidence. Entering `co_pilot` or triggering trusted user input monotonically sets `user_assisted=True` on subsequent evidence/claims until a clean `view_only` re-navigation.
   - `AccessPolicy.assert_action_allowed` normalizes default ports (`80`/`443`) and blocks the dashboard's own `watch_port`, while `BrowserCursor.navigate` + `shield` check `Page.frameNavigated` and post-nav `window.location.href` to revert/block redirects, popups (`Target.targetCreated`), and credentialed URLs.
2. **Local Browser / User -> Watch Dashboard (`127.0.0.1:<port>`):**
   - Separate secrets: `watch_token` (or `cookie_secret`), `one_time_code` (bootstrap `/auth?code=...`, `<=60s` TTL), and `csrf_token` (JSON/HTML bootstrap only, never cookie/URL).
   - Register all active `watch_token`, `csrf_token`, `cookie_secret`, `code`, and `session_token` values in redaction patterns passed to `scrub_evidence_text` / `_scrub_payload` (updating `_SENSITIVE_DICT_KEYS` in `server.py` for `*token*`, `*csrf*`, `watch_url`, etc.). Never log `watch_open` URLs into `events.jsonl`, `transcript.jsonl`, `REPORT.md`, `report.json`, or `replay.html`.
   - `WatchDashboardServer` runs Uvicorn in a daemon thread tied to `SessionManager` (`run_id`) lifetime; bridges control actions safely across threads via `threading.Lock` + `loop.call_soon_threadsafe`.
3. **MCP Client / Subagent -> `PlanManager` / `ClaimLedger` / `EvidenceVault`:**
   - Wrap `EvidenceVault.record_artifact`, `TranscriptLogger.log`, and `RunEventBus.emit` with `threading.Lock` so concurrent cursors + `ScreencastRecorder` never corrupt hash chains.
   - `ScreencastRecorder` listens via `CDPClient.on_event("Page.screencastFrame")` (sending `Page.screencastFrameAck` immediately without storing base64 frames in `cdp.events`), suspends capture during `co_pilot` password/auth states or off-origin tabs, scrubs URL query params & frame metadata (`drop-on-unredacted`), and writes `replay/frames_manifest.json` + `replay/replay.html` (avoiding `REPORT.pdf` base64 bloat in `_render_html_from_report`).
   - `Claim.user_assisted` blocks `CONFIRMED` in `ClaimLedger.record_verification`, `site_audit.py`, and `verify/verify.py` until cleanly re-verified in `view_only`.
   - All 12 Watch MCP tools enforce `_authorize_v2_tool(run_id, "<tool_name>", session_token)` + strict Pydantic `extra="forbid"` schemas (`tests/unit/test_v2_server_tools.py` updated cleanly to `38` tools).

---

## Module Decomposition (`src/bugarena/watch/`)

| Module | Responsibility | Key Interfaces |
| :--- | :--- | :--- |
| `events.py` | Hash-chained `RunEvent` model & append-only `RunEventBus` (`events/run_events.jsonl`), SSE subscriber fan-out, rate-limited MCP progress formatter (`<=1/s` per cursor) | `RunEvent`, `RunEventBus.emit(...)`, `poll(since_seq)`, `subscribe()` |
| `windows.py` | Visible-mode launch flags, `STARTUPINFO(SW_SHOWNOACTIVATE)` on Win32, multi-cursor side-by-side tiling (`Browser.setWindowBounds`), `.bugarena/user_prefs.json` layout persistence, banner + title + SVG favicon injection, `Emulation.setFocusEmulationEnabled(true)`, `Browser.getWindowForTarget` minimized detection | `ANTI_THROTTLE_FLAGS`, `launch_watch_window(...)`, `apply_window_layout(...)`, `is_window_minimized(...)`, `inject_watch_chrome(...)` |
| `focus.py` | Read-only OS window/foreground inspection helpers (`Win32 ctypes`: `GetForegroundWindow`, `EnumWindows` by PID, window rect visibility) for diagnostics and `@pytest.mark.watch` tests; never performs OS input | `get_foreground_hwnd()`, `enumerate_pid_windows(pid)`, `is_window_visible_on_screen(pid)` |
| `shield.py` | View-only overlay (`pointer-events` capture + pause CTA + empirical `Input.setIgnoreInputEvents` probe), co-pilot `isTrusted` listener logging `user_action` + flagging post-action evidence `user_assisted`, origin lock via navigation check/revert, temporary DOM shield removal during clean screenshot capture | `InputMode`, `install_page_shield(...)`, `remove_shield_for_capture(...)`, `poll_user_actions(...)`, `check_origin_lock(...)` |
| `screencast.py` | Bounded CDP `Page.startScreencast` receiver (FPS cap, JPEG quality, total MB cap, blank-frame hash detector), `scrub_evidence_text` metadata redaction & drop-on-unredacted safety rule, standalone zero-external-JS `replay/replay.html` + `replay/frames/` writer + `EvidenceVault` registration | `ScreencastRecorder`, `is_blank_frame(...)`, `build_offline_replay(...)` |
| `plan.py` | `PlanStep` schema (id, cursor, panel, rationale, `estimated_seconds`, dependencies, `required`, state), default site plan builder, dependency-aware `plan_edit` (remove/skip/reorder/narrow), re-authorization guard on scope widening, `plan-optimizer` redundant-step proposals + `.bugarena/user_prefs.json` persistence | `PlanStep`, `StepState`, `RunPlanManager`, `propose_plan_optimizations(...)` |
| `control.py` | Thread/async-safe `RunController` state machine (`RUNNING`, `PAUSED`, `STEPPING`, `STOPPED`) shared by dashboard & MCP tools; step-boundary await gate (`wait_for_step_permission`), slow-motion multiplier `1.0x..10.0x`, `view_only`/`co_pilot` toggle | `ControlState`, `RunController` |
| `dashboard/` | `__init__.py`, `app.py` (Starlette + SSE `/stream`, REST `/api/state`, `/api/control`, `/api/plan`, strict `Host`/`Origin`/token/CSRF middleware), `static_html.py` (self-contained dark-mode SPA using safe `textContent` DOM updates, zero external CDN dependencies) | `WatchDashboardServer.start()`, `stop()`, `url_with_token` |

---

## Integration Touchpoints
1. **`src/bugarena/browser/cursor.py`:** Add `watch_mode: Literal["visible", "headless"] = "visible"` (preserving backward compatibility when explicit `headless=True` is passed, while changing site-audit defaults to `watch_mode="visible"` / `headless=False`), apply `ANTI_THROTTLE_FLAGS` & `STARTUPINFO` in visible mode, inject `[mcp_<browser>]` title prefix + top banner, add redirect re-validation inside `BrowserCursor.navigate`.
2. **`src/bugarena/browser/questionnaire.py`:** Extend `QUESTIONNAIRE_ITEMS` with the 7 Watch Mode questions (Section 3.8: `watch_mode`, `interaction_mode`, `open_dashboard`, `window_layout`, `pace`, `record_replay`, `review_plan_first`) -> total `20` questions cleanly structured & defaulted.
3. **`src/bugarena/inspect/runner.py` & `site_audit.py`:**
   - Integrate `RunPlanManager`, `RunController`, `RunEventBus`, `ScreencastRecorder`, `shield.py`, and `WatchDashboardServer`.
   - Enforce step boundaries (pause/step/slow-mo/minimized defer/skip-by-user), remove shield temporarily for evidence screenshots (`visibilityState == "visible"` + non-blank frame hash verification), mark `user_assisted` after co-pilot input, record skipped steps in `InspectCoverageMatrix` as `SKIPPED_BY_USER` (never `COVERED`), and write `replay/replay.html` on run completion.
4. **`src/bugarena/reporting/v2_report.py` & `truth/claims.py` & `verify/pack.py`:**
   - Add `## Run Controls & User Interventions` section to `REPORT.md` & `report.json`; `Claim.user_assisted: bool = False` forcing verifier clean replay before `CONFIRMED`.
   - `run_honesty_audit` verifies coverage & intervention log consistency (skipped steps never reported tested/no-bugs; screenshots taken while minimized/hidden rejected).
   - Register `replay/frames/` & `replay/replay.html` hashes in `EvidenceVault` (`manifest.jsonl`) and include in `verify/README.txt` + `verify/verify.py`.
5. **`src/bugarena/server.py`:**
   - Add Watch Mode MCP tools: `watch_open`, `run_pause`, `run_resume`, `run_step`, `run_stop`, `run_speed`, `plan_get`, `plan_edit`, `run_mode`, `run_note`, `window_layout`, `run_events` (all `async`, using `to_thread` where blocking, `_authorize_v2_tool`, `_scrub_payload` never leaking tokens).
   - Emit coalesced MCP `ctx.report_progress` / `ctx.info` narration lines (`[mcp_chrome] step 14/62 ...`, `<=1/s` per cursor).

---

## Review Focus (Top 5 Spec Failure Modes to Test Explicitly)
1. **Window Minimized During Audit Step:** Paint-dependent steps (`screenshot`, `Rendering`, `Performance` paint) MUST transition to `deferred`, zero screenshots stored, and resume upon restore.
2. **Untrusted XSS & Token Leakage in Dashboard/Replay:** Malicious `<script>` inside target page `<title>` / console log / URL MUST escape cleanly in dashboard HTML, SSE events, and `replay.html`, while `watch_token` never appears in `events.jsonl`, `transcript.jsonl`, `REPORT.md`, or MCP tool returns (except explicit `watch_open`).
3. **Host Header / Origin Spoofing / Missing CSRF on Dashboard POST:** Requests with bad `Host`, foreign `Origin`, missing `watch_token`, or missing CSRF token MUST fail `401`/`403` before touching `RunController` or `PlanManager`.
4. **Co-Pilot Input -> Unverified Claim Isolation:** Simulated trusted user input in `co_pilot` mode MUST flag subsequent evidence `user_assisted`; honesty audit/verifier MUST block `CONFIRMED` until verified cleanly in `view_only`.
5. **Covered-Window Throttling Regression:** Live `@pytest.mark.watch` test covering each visible browser with a foreground window MUST achieve `>= 90%` expected 100ms timer ticks and unbroken screencast frames without stealing focus after launch.
