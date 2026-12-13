"""Tests for Watch Mode Phase W3: visible windows, tiling layout, identity, anti-throttle, focus checks."""

from __future__ import annotations

import asyncio
import http.server
import os
import subprocess
import tempfile
import threading
from pathlib import Path

import pytest

from bugarena.browser import AccessPolicy, AuthorizationError, BrowserCursor, discover_browsers
from bugarena.watch.focus import (
    enumerate_pid_windows,
    get_foreground_hwnd,
    has_display,
    is_window_visible_on_screen,
)
from bugarena.watch.windows import (
    ANTI_THROTTLE_FLAGS,
    build_launch_args,
    compute_tile_bounds,
    load_layout_pref,
    save_layout_pref,
)


def test_build_launch_args_and_tile_layout_and_prefs(tmp_path: Path):
    args_vis = build_launch_args(
        profile_dir=tmp_path / "p",
        headless=False,
        window_bounds={"left": 10, "top": 20, "width": 600, "height": 500},
    )
    for flag in ANTI_THROTTLE_FLAGS:
        assert flag in args_vis
    assert "--headless=new" not in args_vis
    assert "--disable-gpu" not in args_vis
    assert "--window-position=10,20" in args_vis
    assert "--window-size=600,500" in args_vis

    args_head = build_launch_args(profile_dir=tmp_path / "p2", headless=True)
    assert "--headless=new" in args_head
    assert "--disable-gpu" in args_head

    # Side-by-side tiling across 2 monitors / cascade
    mons = [
        {"left": 0, "top": 0, "right": 1920, "bottom": 1040, "primary": True},
        {"left": 1920, "top": 0, "right": 3840, "bottom": 1040, "primary": False},
    ]
    b0 = compute_tile_bounds(2, 0, layout="tile_primary", monitor_rects=mons)
    b1 = compute_tile_bounds(2, 1, layout="tile_primary", monitor_rects=mons)
    assert b0["left"] == 0 and b1["left"] == b0["width"]
    assert b0["width"] + b1["width"] <= 1920

    sec = compute_tile_bounds(2, 0, layout="secondary", monitor_rects=mons)
    assert sec["left"] >= 1920

    cas0 = compute_tile_bounds(2, 0, layout="cascade", monitor_rects=mons)
    cas1 = compute_tile_bounds(2, 1, layout="cascade", monitor_rects=mons)
    assert cas1["left"] > cas0["left"] and cas1["top"] > cas0["top"]

    pref_path = tmp_path / "user_prefs.json"
    save_layout_pref("secondary", prefs_path=pref_path)
    assert load_layout_pref(prefs_path=pref_path) == "secondary"


def test_access_policy_normalizes_default_ports_and_blocks_watch_port():
    pol = AccessPolicy.from_answers({"site_url": "https://example.com:443/app", "authorization": "own"})
    pol.assert_action_allowed("navigate", target_url="https://example.com/other")
    with pytest.raises(AuthorizationError):
        pol.assert_action_allowed("navigate", target_url="http://127.0.0.1:51234/", blocked_ports={51234})


def _owns_foreground(pid: int) -> bool:
    foreground = get_foreground_hwnd()
    return any(w["hwnd"] == foreground for w in enumerate_pid_windows(pid))


@pytest.mark.watch
@pytest.mark.asyncio
async def test_live_visible_windows_survive_app_switching_and_no_focus_theft(tmp_path: Path):
    if not has_display():
        pytest.skip("No interactive display attached.")
    installed = [b for b in discover_browsers() if b.found]
    if not installed:
        pytest.skip("No Chromium browsers installed.")

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b"<html><head><title>App Page</title></head><body>"
                b"<h1>Audit Target</h1>"
                b"<script>window.__ticks=0;setInterval(()=>{window.__ticks++;},100);</script>"
                b"</body></html>"
            )

        def log_message(self, *args) -> None:
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{port}/"
        policy = AccessPolicy.from_answers({"site_url": url, "authorization": "own", "access_level": "full_access"})

        for idx, b in enumerate(installed):
            bounds = compute_tile_bounds(len(installed), idx, layout="tile_primary")
            cur = await BrowserCursor.launch(
                browser_name=b.name,
                executable=b.executable,
                watch_mode="visible",
                window_bounds=bounds,
            )
            cover_proc = None
            cov_prof = Path(tempfile.mkdtemp(prefix="w3_cov_"))
            try:
                assert cur.headless is False
                await cur.navigate(url, policy=policy)
                # Check title prefix and visible non-minimized OS window on Windows
                title = (
                    await cur.cdp.send("Runtime.evaluate", {"expression": "document.title", "returnByValue": True})
                )["result"]["value"]
                assert title.startswith(f"[mcp_{b.name}]"), f"Expected prefix on {title!r}"

                if os.name == "nt":
                    assert cur.pid
                    wins = [w for w in enumerate_pid_windows(cur.pid) if w["title"]]
                    assert wins, f"Expected visible titled OS window for {b.name} (pid={cur.pid})"
                    assert all(not w["minimized"] for w in wins)

                # Launch second plain window in foreground covering the audited window (W2 test)
                cov_args = [
                    b.executable,
                    f"--user-data-dir={cov_prof}",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--new-window",
                    "--start-maximized",
                    "about:blank",
                ]
                cover_proc = await asyncio.to_thread(
                    subprocess.Popen, cov_args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
                if os.name == "nt":
                    async with asyncio.timeout(10):
                        while not is_window_visible_on_screen(cover_proc.pid) or _owns_foreground(cur.pid):
                            await asyncio.sleep(0.1)
                else:
                    await asyncio.sleep(1.0)

                res0 = await cur.cdp.send("Runtime.evaluate", {"expression": "window.__ticks", "returnByValue": True})
                t0 = int(res0["result"]["value"])
                # Users can switch between other apps. Only the watched browser
                # taking focus is a failure, including during the sampling period.
                res_dom = await cur.cdp.send("Runtime.evaluate", {"expression": "document.visibilityState", "returnByValue": True})
                assert res_dom["result"]["value"] == "visible"
                loop = asyncio.get_running_loop()
                stop = loop.time() + 2.5
                while (remaining := stop - loop.time()) > 0:
                    if os.name == "nt":
                        assert not _owns_foreground(cur.pid), f"{b.name} stole focus during CDP work"
                    await asyncio.sleep(min(remaining, 0.1))
                res1 = await cur.cdp.send("Runtime.evaluate", {"expression": "window.__ticks", "returnByValue": True})
                ticks = int(res1["result"]["value"]) - t0

                assert ticks >= 22, f"{b.name} throttled while covered: {ticks}/25 ticks ({ticks * 4}%)"
                if os.name == "nt":
                    assert not _owns_foreground(cur.pid), f"{b.name} stole focus during CDP work"
                    assert is_window_visible_on_screen(cover_proc.pid)
            finally:
                if cover_proc is not None:
                    await asyncio.to_thread(
                        subprocess.run,
                        ["taskkill", "/PID", str(cover_proc.pid), "/T", "/F"],
                        check=False,
                        capture_output=True,
                    )
                import shutil
                shutil.rmtree(cov_prof, ignore_errors=True)
                await cur.close()
    finally:
        srv.shutdown()
        srv.server_close()
