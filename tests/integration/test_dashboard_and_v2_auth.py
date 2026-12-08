"""Tests for Watch Dashboard local-only binding, single-use/TTL bootstrap, and v2 tool auth (Part B)."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from bugarena import rpc_worker as srv
from bugarena.browser.cursor import AccessPolicy
from bugarena.watch.control import RunController
from bugarena.watch.dashboard import app as dash_app_mod
from bugarena.watch.dashboard.app import WatchDashboardServer
from bugarena.watch.events import RunEventBus
from bugarena.watch.plan import RunPlanManager


def _make_dashboard(tmp_path: Path) -> WatchDashboardServer:
    run_dir = tmp_path / "run_b"
    run_dir.mkdir(parents=True, exist_ok=True)
    policy = AccessPolicy.from_answers({
        "site_url": "https://example.test",
        "authorization": "own",
        "access_level": "full_access",
    })
    bus = RunEventBus(run_dir)
    ctrl = RunController(event_bus=bus)
    pm = RunPlanManager(run_dir=run_dir, policy=policy, browsers=["chrome"], event_bus=bus)
    return WatchDashboardServer(
        run_id="run_b",
        run_dir=run_dir,
        policy=policy,
        event_bus=bus,
        controller=ctrl,
        plan_manager=pm,
    )


def test_dashboard_binds_loopback_only_and_bootstrap_single_use_and_ttl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dash = _make_dashboard(tmp_path)
    base = dash.start()
    try:
        assert base.startswith("http://127.0.0.1:")
        assert "0.0.0.0" not in base

        # 1. Single-use: first consumption succeeds, replay fails with 403
        boot_url = dash.create_bootstrap_url(ttl_seconds=60.0)
        code = parse_qs(urlparse(boot_url).query)["code"][0]
        with httpx.Client(follow_redirects=False, trust_env=False) as client:
            r1 = client.get(f"{base}/auth", params={"code": code})
            assert r1.status_code == 303
            set_cookie = r1.headers.get("set-cookie", "")
            assert "ba_watch_session=" in set_cookie
            assert "httponly" in set_cookie.lower()
            assert "samesite=strict" in set_cookie.lower()

            r2 = client.get(f"{base}/auth", params={"code": code})
            assert r2.status_code == 403

        # 2. TTL expiry: advance monotonic clock past TTL
        fake_now = [1000.0]
        monkeypatch.setattr(dash_app_mod.time, "monotonic", lambda: fake_now[0])
        boot_url_exp = dash.create_bootstrap_url(ttl_seconds=10.0)
        exp_code = parse_qs(urlparse(boot_url_exp).query)["code"][0]
        fake_now[0] = 1015.0  # past 10s TTL
        with httpx.Client(follow_redirects=False, trust_env=False) as client:
            r_exp = client.get(f"{base}/auth", params={"code": exp_code})
            assert r_exp.status_code == 403
    finally:
        dash.stop()


@pytest.mark.asyncio
async def test_all_21_v2_tools_reject_missing_or_wrong_session_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BUGARENA_NO_BROWSER_OPEN", "1")
    conf = await srv.session_confirm({
        "site_url": "https://example.test",
        "authorization": "own",
        "access_level": "full_access",
        "browsers": [],
        "output_dir": str(tmp_path),
    })
    run_id = conf["run_id"]
    wrong_token = "wrong-token-for-someone-elses-run"

    calls = [
        ("site_audit_start", lambda tok: srv.site_audit_start("https://example.test", run_id, session_token=tok)),
        ("site_audit_round", lambda tok: srv.site_audit_round(run_id, session_token=tok)),
        ("site_audit_status", lambda tok: srv.site_audit_status(run_id, session_token=tok)),
        ("browser_cursor_list", lambda tok: srv.browser_cursor_list(run_id, session_token=tok)),
        ("inspect_panel", lambda tok: srv.inspect_panel(run_id, "chrome", "elements", session_token=tok)),
        ("project_audit_start", lambda tok: srv.project_audit_start(str(tmp_path), site_run_id=run_id, session_token=tok)),
        ("report_build", lambda tok: srv.report_build(run_id, session_token=tok)),
        ("verify_pack_build", lambda tok: srv.verify_pack_build(run_id, session_token=tok)),
        ("claim_retract", lambda tok: srv.claim_retract(run_id, "F-0001", "reason", session_token=tok)),
        ("watch_open", lambda tok: srv.watch_open(run_id, open_browser=False, session_token=tok)),
        ("run_pause", lambda tok: srv.run_pause(run_id, session_token=tok)),
        ("run_resume", lambda tok: srv.run_resume(run_id, session_token=tok)),
        ("run_step", lambda tok: srv.run_step(run_id, session_token=tok)),
        ("run_stop", lambda tok: srv.run_stop(run_id, session_token=tok)),
        ("run_speed", lambda tok: srv.run_speed(run_id, 2.0, session_token=tok)),
        ("plan_get", lambda tok: srv.plan_get(run_id, session_token=tok)),
        ("plan_edit", lambda tok: srv.plan_edit(run_id, {"action": "pause"}, session_token=tok)),
        ("run_mode", lambda tok: srv.run_mode(run_id, "co_pilot", session_token=tok)),
        ("run_note", lambda tok: srv.run_note(run_id, "hello", session_token=tok)),
        ("window_layout", lambda tok: srv.window_layout(run_id, "tile_primary", session_token=tok)),
        ("run_events", lambda tok: srv.run_events(run_id, session_token=tok)),
    ]
    assert len(calls) == 21
    for tool_name, fn in calls:
        with pytest.raises(PermissionError, match="Invalid session_token"):
            await fn("")
        with pytest.raises(PermissionError, match="Invalid session_token"):
            await fn(wrong_token)
