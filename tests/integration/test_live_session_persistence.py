"""Integration and regression tests for persistent live browser sessions (Part A)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from bugarena.browser import BrowserCursor, BrowserInstall, live_session
from bugarena.inspect import site_audit as sa_mod
from bugarena.inspect.site_audit import SiteAuditCoordinator
from bugarena.services.watch_service import handle_run_stop


def _fake_cursor_factory(
    *,
    pid_counter: list[int],
    launch_records: list[dict[str, object]],
    close_records: list[int],
):
    async def _fake_launch(
        *,
        browser_name: str,
        executable: str,
        headless: bool = True,
        watch_mode: str | None = None,
        window_bounds: dict[str, int] | None = None,
        dedicated_profile: Path | None = None,
        mediated_network: bool = False,
        timeout_seconds: float = 12.0,
    ) -> BrowserCursor:
        pid_counter[0] += 1
        pid = 40000 + pid_counter[0]
        launch_records.append({
            "browser_name": browser_name,
            "executable": executable,
            "dedicated_profile": dedicated_profile,
            "pid": pid,
        })
        pdir = Path(dedicated_profile) if dedicated_profile else Path(f"/tmp/fake_{pid}")
        pdir.mkdir(parents=True, exist_ok=True)
        (pdir / "Cookies").write_text("session=synthetic", encoding="utf-8")

        fake_cdp = SimpleNamespace(
            events={},
            send=AsyncMock(return_value={"result": {"value": {"state": "complete", "href": "https://example.test/"}}}),
            close=AsyncMock(),
            on_event=lambda *_a, **_kw: None,
        )
        cur = BrowserCursor(
            browser_name=browser_name,
            port=9222 + pid_counter[0],
            profile_dir=pdir,
            pid=pid,
            headless=headless,
            cdp=fake_cdp,  # type: ignore[arg-type]
            _proc=None,
            _cleanup_profile=dedicated_profile is None,
        )

        async def _fake_close() -> None:
            close_records.append(pid)
            cur.cdp = None

        cur.close = _fake_close  # type: ignore[method-assign]
        return cur

    return _fake_launch


@pytest.mark.asyncio
async def test_site_audit_round_reuses_same_cursor_and_pid_across_rounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_exe = tmp_path / "chrome.exe"
    fake_exe.write_text("stub", encoding="utf-8")

    pid_counter = [0]
    launch_records: list[dict[str, object]] = []
    close_records: list[int] = []

    monkeypatch.setattr(
        BrowserCursor,
        "launch",
        staticmethod(_fake_cursor_factory(pid_counter=pid_counter, launch_records=launch_records, close_records=close_records)),
    )
    monkeypatch.setattr(
        sa_mod,
        "discover_browsers",
        lambda overrides=None: [BrowserInstall(name="chrome", executable=str(fake_exe), found=True, version="130.0")],
    )
    monkeypatch.setattr(
        "bugarena.browser.questionnaire.discover_browsers",
        lambda overrides=None: [BrowserInstall(name="chrome", executable=str(fake_exe), found=True, version="130.0")],
    )

    async def _fake_inspect(**kwargs):
        cur = kwargs["cursor"]
        assert cur.cdp is not None
        return {
            "browser": cur.browser_name,
            "cursor": cur.cursor_name,
            "url": kwargs["url"],
            "stopped": False,
            "findings": [],
            "source_maps": {},
            "source_map_contents": {},
            "screenshots": {},
            "lighthouse_scores": {},
            "coverage": {"panels": [{"panel": "Elements", "covered": True, "skipped_by_user": False, "reason": "", "evidence_ids": [], "findings_count": 0}]},
        }

    monkeypatch.setattr(sa_mod, "run_full_site_inspection", _fake_inspect)
    monkeypatch.setenv("BUGARENA_NO_BROWSER_OPEN", "1")

    coord = SiteAuditCoordinator(output_root=tmp_path)
    conf = coord.sessions.session_confirm({
        "site_url": "https://example.test",
        "authorization": "own",
        "access_level": "full_access",
        "browsers": ["chrome"],
        "watch_mode": "headless",
    })
    run_id = conf["run_id"]
    token = conf["session_token"]

    try:
        # Call site_audit_round three times in a row (regression check: old behavior launched 3 times)
        await coord.start_and_run_round(run_id, headless=True)
        await coord.start_and_run_round(run_id, headless=True)
        await coord.start_and_run_round(run_id, headless=True)

        assert len(launch_records) == 1, f"Expected 1 browser launch across 3 rounds, got {len(launch_records)}"
        assert launch_records[0]["dedicated_profile"] is not None
        profile_path = Path(str(launch_records[0]["dedicated_profile"]))
        assert profile_path.exists()
        assert close_records == [], "No cursor should be closed between rounds"

        listed = coord.sessions.browser_cursor_list(run_id)
        assert len(listed["cursors"]) == 1
        assert listed["cursors"][0]["pid"] == launch_records[0]["pid"]
        assert listed["cursors"][0]["state"] == "connected"

        # Now call run_stop: closes the cursor, removes it from browser_cursor_list, deletes profile
        await handle_run_stop(coord, run_id, reason="done", session_token=token)
        assert close_records == [launch_records[0]["pid"]]
        assert not profile_path.exists()
        assert coord.sessions.browser_cursor_list(run_id)["cursors"] == []
    finally:
        await live_session.end_session(run_id, session_manager=coord.sessions)


@pytest.mark.asyncio
async def test_inspect_panel_reuses_live_cursor_without_closing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_exe = tmp_path / "chrome.exe"
    fake_exe.write_text("stub", encoding="utf-8")

    pid_counter = [0]
    launch_records: list[dict[str, object]] = []
    close_records: list[int] = []

    monkeypatch.setattr(
        BrowserCursor,
        "launch",
        staticmethod(_fake_cursor_factory(pid_counter=pid_counter, launch_records=launch_records, close_records=close_records)),
    )
    monkeypatch.setattr(
        sa_mod,
        "discover_browsers",
        lambda overrides=None: [BrowserInstall(name="chrome", executable=str(fake_exe), found=True, version="130.0")],
    )
    monkeypatch.setattr(
        "bugarena.browser.questionnaire.discover_browsers",
        lambda overrides=None: [BrowserInstall(name="chrome", executable=str(fake_exe), found=True, version="130.0")],
    )
    monkeypatch.setattr(sa_mod, "collect_robots_and_sitemap", AsyncMock(return_value={"robots_disallow": (), "evidence_id": "ev_meta"}))
    monkeypatch.setattr(sa_mod, "enable_base_domains", AsyncMock(return_value=[]))
    monkeypatch.setattr(sa_mod, "collect_elements", AsyncMock(return_value={"evidence_id": "ev_el", "findings": []}))
    monkeypatch.setattr(sa_mod, "collect_console_and_issues", lambda *a, **kw: {"evidence_id": "ev_con", "findings": []})

    coord = SiteAuditCoordinator(output_root=tmp_path)
    conf = coord.sessions.session_confirm({
        "site_url": "https://example.test",
        "authorization": "own",
        "access_level": "full_access",
        "browsers": ["chrome"],
        "watch_mode": "headless",
    })
    run_id = conf["run_id"]

    try:
        await coord.inspect_panel(run_id, "chrome", "elements", headless=True)
        await coord.inspect_panel(run_id, "chrome", "console", headless=True)
        assert len(launch_records) == 1
        assert close_records == []
        assert len(coord.sessions.browser_cursor_list(run_id)["cursors"]) == 1
    finally:
        await coord.end_live_session(run_id)
        assert close_records == [launch_records[0]["pid"]]
        assert not Path(str(launch_records[0]["dedicated_profile"])).exists()
