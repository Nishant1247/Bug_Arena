---
name: bugarena-live-session-guard
description: "Use this skill before touching src/bugarena/browser/*, src/bugarena/watch/*,
or src/bugarena/inspect/site_audit.py. It documents the one-persistent-browser-per-session
contract and the zero-credential-retention rule so Watch Mode never regresses to launching
a new Chromium window per round/panel call, and so login credentials/cookies/tokens are
never written to the vault, transcript, or report."
license: Proprietary. LICENSE.txt has complete terms
---

# BugArena Live Session Guard

This skill is a standing architectural and security contract for Watch Mode and live browser sessions in BugArena.

## Non-Negotiable Rules

1. **One Persistent Browser Per `(run_id, browser_name)`**
   - Exactly one `BrowserCursor` may be live per `(run_id, browser_name)` at a time, obtained **only** through `src/bugarena/browser/live_session.py`'s `get_or_launch(...)`.
   - Never call `BrowserCursor.launch()` directly from `src/bugarena/inspect/site_audit.py` or any new audit/inspect module.
   - Every launch through `live_session.get_or_launch(...)` must pass a `dedicated_profile` directory scoped to `run_id` under `run_dir` so the Chromium profile and any user login session survive across rounds and `inspect_panel` calls.

2. **Single Teardown Path (`end_session`)**
   - A `BrowserCursor` is closed **only** by `live_session.end_session(run_id)` (triggered by `run_stop`, genuine session end, or process exit), never by an individual `site_audit_round`, `inspect_panel`, or detector call's own `finally` block.
   - When `live_session.end_session(run_id)` runs, it must close the cursor, unregister it from `SessionManager` (so `browser_cursor_list` never reports a closed window as connected), and delete the `dedicated_profile` directory on disk.

3. **Zero Credential & Secret Retention**
   - Every collector that reads headers, cookies, storage, or form state must scrub via `_SENSITIVE_HEADER_KEYS` / `_scrub_headers` / `scrub_evidence_text` (from `src/bugarena/inspect/collector_common.py` and `src/bugarena/core/redaction.py`) before anything is written to `EvidenceVault`, `TranscriptLogger`, or a report.
   - Never read `<input type="password">` `.value` via `Runtime.evaluate` or DOM snapshots into any persisted artifact.

4. **User-Controlled Login Handoff**
   - Any new login-handling code must pause (`RunController.request_user_login` -> `"awaiting_user_login"`) and hand control to the MCP user in the existing visible browser window, never auto-fill or store credentials, and must rely on `live_session.end_session(run_id)`'s profile-directory deletion as the sole cleanup path.

5. **PR / Commit Traceability**
   - Link to `docs/skills/bugarena-live-session-guard/SKILL.md` in the PR or commit description for any change touching `src/bugarena/browser/*`, `src/bugarena/watch/*`, or `src/bugarena/inspect/site_audit.py`.
