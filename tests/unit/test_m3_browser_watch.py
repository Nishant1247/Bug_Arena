"""Milestone M3 regression & unit tests for bugarena.browser and bugarena.watch."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import shutil
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest

from bugarena.browser import cdp as cdp_mod
from bugarena.browser import cursor as cursor_mod
from bugarena.browser import discovery as discovery_mod
from bugarena.browser.cursor import AccessPolicy, BrowserCursor
from bugarena.browser.discovery import discover_browsers, extract_browser_overrides
from bugarena.browser.questionnaire import SessionManager
from bugarena.core.hashing import canonical_json_hash
from bugarena.watch import windows as windows_mod
from bugarena.watch.control import RunController
from bugarena.watch.dashboard.app import WatchDashboardServer
from bugarena.watch.dashboard.static_html import DASHBOARD_JS
from bugarena.watch.events import RunEventBus
from bugarena.watch.plan import RunPlanManager
from bugarena.watch.screencast import (
    ScreencastRecorder,
    build_offline_replay,
    sanitize_frame_metadata,
)
from bugarena.watch.shield import PageShield
from bugarena.watch.windows import save_layout_pref


def _ws_server_frame(opcode: int, payload: bytes) -> bytes:
    header = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        header.append(n)
    elif n <= 0xFFFF:
        header.append(126)
        header.extend(struct.pack("!H", n))
    else:
        header.append(127)
        header.extend(struct.pack("!Q", n))
    return bytes(header) + payload


async def _ws_read_client_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    b1, b2 = await reader.readexactly(2)
    opcode = b1 & 0x0F
    masked = (b2 & 0x80) != 0
    length = b2 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    mask = await reader.readexactly(4) if masked else b""
    data = await reader.readexactly(length)
    if masked:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, data


def test_core_dedup_cursor_colors_atomic_prefs_events_and_screencast_whsec(tmp_path: Path) -> None:
    assert windows_mod._CURSOR_COLORS is cursor_mod._CURSOR_COLORS

    prefs_path = tmp_path / "user_prefs.json"
    prefs_path.write_text(json.dumps({"never_run_panels": ["Console"]}), encoding="utf-8")
    assert save_layout_pref("cascade", prefs_path=prefs_path) == "cascade"
    raw_bytes = prefs_path.read_bytes()
    assert b"\r\n" not in raw_bytes
    saved = json.loads(raw_bytes.decode("utf-8"))
    assert saved["layout"] == "cascade"
    assert saved["never_run_panels"] == ["Console"]

    bus = RunEventBus(tmp_path)
    bus.register_sensitive("my_secret_pattern_123")
    ev = bus.emit(
        "probe",
        message="leak my_secret_pattern_123",
        data={"csrf_val": "csrf_abc", "auth_hdr": "xyz", "code": "1234", "empty_token": ""},
    )
    assert ev.data["csrf_val"] == "[REDACTED]"
    assert ev.data["auth_hdr"] == "[REDACTED]"
    assert ev.data["code"] == "[REDACTED]"
    assert ev.data["empty_token"] == ""
    assert "my_secret_pattern_123" not in ev.message
    body = ev.model_dump()
    assert canonical_json_hash(body, exclude_keys=("entry_hash",)) == ev.entry_hash
    assert bus.verify_chain()["valid"] is True

    clean, leaked, reason = sanitize_frame_metadata(
        url="https://example.com/hook?secret=1",
        title="Webhook whsec_1234567890abcdef123456 leaked",
    )
    assert leaked is True
    assert "whsec" in reason or clean["title"] == "[REDACTED_SECRET]"


def test_extract_browser_overrides_normalizes_and_excludes_project_path() -> None:
    answers = {
        "site_url": "https://example.com",
        "project_path": "/some/repo",
        "Chrome_Path": "  C:/Browsers/chrome.exe  ",
        "brave_path": "",
        "helium_path": None,
        "edge_path": "/usr/bin/edge",
    }
    res = extract_browser_overrides(answers, extra={"Brave": "/opt/brave", "firefox_path": "/opt/ff"})
    assert res == {
        "chrome": "C:/Browsers/chrome.exe",
        "edge": "/usr/bin/edge",
        "brave": "/opt/brave",
        "firefox": "/opt/ff",
    }
    assert "project" not in res


@pytest.mark.asyncio
async def test_cdp_client_close_cancels_handler_tasks_and_survives_malformed_frames() -> None:
    handler_started = asyncio.Event()
    handler_cancelled = False

    async def _handle_conn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            headers: dict[str, str] = {}
            while True:
                line = await reader.readline()
                if line in (b"\r\n", b"\n", b""):
                    break
                if b":" in line:
                    k, v = line.decode("latin1").split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            key = headers["sec-websocket-key"]
            accept = base64.b64encode(hashlib.sha1(key.encode("ascii") + cdp_mod._WS_MAGIC).digest()).decode("ascii")
            writer.write(
                (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("ascii")
            )
            await writer.drain()

            opcode, raw = await _ws_read_client_frame(reader)
            assert opcode == 0x1
            req = json.loads(raw.decode("utf-8"))

            # Send malformed JSON, non-dict JSON, unhashable id, slow event, then valid RPC reply
            writer.write(_ws_server_frame(0x1, b"{not valid json"))
            writer.write(_ws_server_frame(0x1, b"null"))
            writer.write(_ws_server_frame(0x1, b"[1, 2, 3]"))
            writer.write(_ws_server_frame(0x1, b'{"id": []}'))
            writer.write(_ws_server_frame(0x1, json.dumps({"method": "Test.slowEvent", "params": {}}).encode("utf-8")))
            await writer.drain()
            await asyncio.sleep(0.05)
            writer.write(
                _ws_server_frame(0x1, json.dumps({"id": req["id"], "result": {"ok": True}}).encode("utf-8"))
            )
            await writer.drain()
            await asyncio.sleep(0.2)
        finally:
            writer.close()

    server = await asyncio.start_server(_handle_conn, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    client = cdp_mod.CDPClient(f"ws://127.0.0.1:{port}/devtools/page/1")

    async def _slow_handler(_params: dict[str, Any]) -> None:
        nonlocal handler_cancelled
        handler_started.set()
        try:
            await asyncio.sleep(30.0)
        except asyncio.CancelledError:
            handler_cancelled = True
            raise

    client.on_event("Test.slowEvent", _slow_handler)
    try:
        await client.connect()
        res = await client.send("Runtime.evaluate", {"expression": "1+1"})
        assert res == {"ok": True}
        await asyncio.wait_for(handler_started.wait(), timeout=2.0)
        assert len(client.handler_errors) >= 3
        assert any("malformed_json" in e for e in client.handler_errors)
        assert any("non_dict_frame" in e for e in client.handler_errors)
        assert client._handler_tasks
        await client.close()
        assert handler_cancelled is True
        assert len(client._handler_tasks) == 0
    finally:
        await client.close()
        server.close()
        await server.wait_closed()


def test_discover_browsers_explicit_missing_override_does_not_fallback(tmp_path: Path) -> None:
    fake_sys_chrome = tmp_path / "sys_chrome.exe"
    fake_sys_chrome.write_text("exe", encoding="utf-8")
    valid_brave = tmp_path / "custom_brave.exe"
    valid_brave.write_text("exe", encoding="utf-8")
    missing_chrome = tmp_path / "nonexistent_chrome.exe"

    with (
        patch.object(shutil, "which", return_value=str(fake_sys_chrome)),
        patch.object(discovery_mod, "_windows_registry_path", return_value=str(fake_sys_chrome)),
        patch.object(discovery_mod, "_candidate_paths", return_value=[str(fake_sys_chrome)]),
    ):
        found = {
            b.name: b
            for b in discover_browsers(overrides={"chrome": str(missing_chrome), "brave": str(valid_brave)})
        }

    assert found["chrome"].found is False
    assert found["chrome"].executable == ""
    assert "not found" in found["chrome"].notes.lower()
    assert found["brave"].found is True
    assert Path(found["brave"].executable) == valid_brave.resolve()


def test_session_manager_acl_tools_denied_locking_and_lru_eviction(tmp_path: Path) -> None:
    mgr = SessionManager(default_output_root=tmp_path, max_sessions=4)

    # tools_denied without all_tool_names must deny only denied tools
    c_denied = mgr.session_confirm(
        {"site_url": "https://example.com", "tools_denied": ["verify_pack_build"]}
    )
    assert mgr.is_tool_allowed(c_denied["run_id"], "verify_pack_build") is False
    assert mgr.is_tool_allowed(c_denied["run_id"], "agent_scoreboard") is True

    # Explicit tools_allowed=[] must fail closed
    c_empty = mgr.session_confirm({"site_url": "https://example.com", "tools_allowed": []})
    assert mgr.is_tool_allowed(c_empty["run_id"], "agent_scoreboard") is False

    # Concurrent session_confirm calls and bounded LRU eviction
    def _create(idx: int) -> str:
        return mgr.session_confirm({"run_id": f"r_{idx}", "site_url": "https://example.com"})["run_id"]

    with ThreadPoolExecutor(max_workers=4) as pool:
        created = list(pool.map(_create, range(6)))
    assert len(created) == 6
    assert len(mgr._sessions) == 4

    with pytest.raises(ValueError, match="already exists"):
        mgr.session_confirm({"run_id": created[-1], "site_url": "https://example.com"})

    # Promote oldest surviving session and confirm next insert evicts the LRU one, not promoted one
    oldest = next(iter(mgr._sessions.keys()))
    mgr.get_session(oldest)
    mgr.session_confirm({"run_id": "r_fresh", "site_url": "https://example.com"})
    assert oldest in mgr._sessions
    assert len(mgr._sessions) == 4


@pytest.mark.asyncio
async def test_browser_cursor_navigate_stalled_runtime_eval_bounded_and_timeout_contract(tmp_path: Path) -> None:
    class _StallThenLoadCDP:
        def __init__(self) -> None:
            self.events: dict[str, list[dict[str, Any]]] = {"Page.loadEventFired": []}
            self.eval_calls = 0

        async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
            # Intentionally NO timeout= kwarg to match existing test mock signatures
            if method == "Page.navigate":
                return {"frameId": "1"}
            if method == "Runtime.evaluate":
                self.eval_calls += 1
                if self.eval_calls == 1:
                    await asyncio.sleep(5.0)
                return {"result": {"value": {"state": "complete", "href": "http://127.0.0.1:8080/"}}}
            return {}

    cdp = _StallThenLoadCDP()
    cur = BrowserCursor(browser_name="chrome", port=9222, profile_dir=tmp_path, cdp=cdp)  # type: ignore[arg-type]
    policy = AccessPolicy.from_answers({"site_url": "http://127.0.0.1:8080", "authorization": "own"})
    res = await cur.navigate("http://127.0.0.1:8080/", policy=policy, readiness_timeout=1.5)
    assert res == {"frameId": "1"}
    assert cdp.eval_calls >= 2

    class _NeverLoadsCDP:
        def __init__(self) -> None:
            self.events: dict[str, list[dict[str, Any]]] = {"Page.loadEventFired": []}

        async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
            if method == "Page.navigate":
                return {"frameId": "1"}
            return {"result": {"value": {"state": "loading", "href": "about:blank"}}}

    cur2 = BrowserCursor(browser_name="chrome", port=9223, profile_dir=tmp_path, cdp=_NeverLoadsCDP())  # type: ignore[arg-type]
    with pytest.raises(TimeoutError):
        await cur2.navigate("http://127.0.0.1:8080/", policy=policy, readiness_timeout=0.05)


@pytest.mark.asyncio
async def test_watch_dashboard_security_headers_on_all_errors_and_deferred_socket(tmp_path: Path) -> None:
    bus = RunEventBus(tmp_path)
    ctrl = RunController(event_bus=bus)
    pol = AccessPolicy.from_answers({"site_url": "https://example.com", "authorization": "own"})
    pm = RunPlanManager(
        run_dir=tmp_path,
        policy=pol,
        browsers=["chrome"],
        panels=["Elements"],
        event_bus=bus,
        user_prefs_path=tmp_path / "user_prefs.json",
    )
    dash = WatchDashboardServer(
        run_id="run_m3_dash",
        run_dir=tmp_path,
        policy=pol,
        event_bus=bus,
        controller=ctrl,
        plan_manager=pm,
    )
    assert dash.port == 0
    assert dash._socket is None

    dash_fixed = WatchDashboardServer(
        run_id="run_m3_hdrs",
        run_dir=tmp_path,
        policy=pol,
        event_bus=bus,
        controller=ctrl,
        plan_manager=pm,
        port=45679,
    )
    host_hdr = f"127.0.0.1:{dash_fixed.port}"
    origin_hdr = f"http://{host_hdr}"
    required_hdrs = {
        "content-security-policy",
        "referrer-policy",
        "x-content-type-options",
        "x-frame-options",
        "cache-control",
    }

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=dash_fixed.app), base_url=origin_hdr) as client:
        responses = [
            await client.get("/api/state", headers={"Host": host_hdr}),  # 401
            await client.get("/api/state", headers={"Host": host_hdr, "X-Watch-Token": "wrong"}),  # 403
            await client.get("/api/state", headers={"Host": host_hdr, "X-Watch-Token": dash_fixed.watch_token, "Origin": "http://evil.test"}),  # 403
            await client.post("/api/control", json={"action": "pause"}, headers={"Host": host_hdr, "X-Watch-Token": dash_fixed.watch_token, "Origin": "http://evil.test"}),  # 403
            await client.post("/api/control", content="x=1", headers={"Host": host_hdr, "X-Watch-Token": dash_fixed.watch_token, "Origin": origin_hdr, "Content-Type": "text/plain"}),  # 415
            await client.post("/api/control", json={"action": "pause"}, headers={"Host": host_hdr, "X-Watch-Token": dash_fixed.watch_token, "Origin": origin_hdr}),  # 403 missing csrf
            await client.put("/api/control", headers={"Host": host_hdr, "X-Watch-Token": dash_fixed.watch_token}),  # 405
        ]
        assert [r.status_code for r in responses] == [401, 403, 403, 403, 415, 403, 405]
        for r in responses:
            assert required_hdrs.issubset({k.lower() for k in r.headers})

    # Confirm start() binds and stop() releases cleanly for port=0
    url = dash.start()
    try:
        assert url.startswith("http://127.0.0.1:")
        assert dash.port > 0
        async with httpx.AsyncClient() as live:
            unauth = await live.get(f"{url}/api/state")
            assert unauth.status_code == 401
            assert required_hdrs.issubset({k.lower() for k in unauth.headers})
    finally:
        dash.stop()
    assert dash._socket is None


@pytest.mark.asyncio
async def test_watch_dashboard_layout_state_and_static_html_control_sync(tmp_path: Path) -> None:
    bus = RunEventBus(tmp_path)
    ctrl = RunController(event_bus=bus)
    pol = AccessPolicy.from_answers({"site_url": "https://example.com", "authorization": "own"})
    pm = RunPlanManager(
        run_dir=tmp_path,
        policy=pol,
        browsers=["chrome"],
        panels=["Elements"],
        event_bus=bus,
        user_prefs_path=tmp_path / "user_prefs.json",
    )
    dash = WatchDashboardServer(
        run_id="run_m3_ui",
        run_dir=tmp_path,
        policy=pol,
        event_bus=bus,
        controller=ctrl,
        plan_manager=pm,
        port=45680,
    )
    host_hdr = f"127.0.0.1:{dash.port}"
    origin_hdr = f"http://{host_hdr}"

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=dash.app), base_url=origin_hdr) as client:
        st0 = await client.get("/api/state", headers={"Host": host_hdr, "X-Watch-Token": dash.watch_token})
        assert st0.status_code == 200
        assert st0.json()["layout"] == "tile_primary"

        lay_res = await client.post(
            "/api/layout",
            json={"layout": "cascade"},
            headers={
                "Host": host_hdr,
                "Origin": origin_hdr,
                "X-Watch-Token": dash.watch_token,
                "X-CSRF-Token": dash.csrf_token,
            },
        )
        assert lay_res.status_code == 200
        st1 = await client.get("/api/state", headers={"Host": host_hdr, "X-Watch-Token": dash.watch_token})
        assert st1.json()["layout"] == "cascade"

    assert "function renderControls(s)" in DASHBOARD_JS
    assert "renderControls(s);" in DASHBOARD_JS
    for control_id in ("sel-speed", "sel-mode", "sel-layout"):
        assert control_id in DASHBOARD_JS
    assert "document.activeElement" in DASHBOARD_JS
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
        assert sink not in DASHBOARD_JS


@pytest.mark.asyncio
async def test_page_shield_isolated_world_uses_grant_universal_access_spelling(tmp_path: Path) -> None:
    sent: list[tuple[str, dict[str, Any] | None]] = []

    class _FakeCDP:
        def on_event(self, method: str, handler: Any, *, store: bool = True) -> None:
            pass

        async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
            sent.append((method, params))
            if method == "Page.getFrameTree":
                return {"frameTree": {"frame": {"id": "root-1", "url": "http://127.0.0.1:8080/"}}}
            if method == "Page.createIsolatedWorld":
                return {"executionContextId": 7}
            return {}

    bus = RunEventBus(tmp_path)
    ctrl = RunController(event_bus=bus)
    policy = AccessPolicy.from_answers({"site_url": "http://127.0.0.1:8080/", "authorization": "own"})
    shield = PageShield(cdp=_FakeCDP(), cursor_name="[mcp_chrome]", policy=policy, controller=ctrl, event_bus=bus)  # type: ignore[arg-type]
    await shield.attach()
    iso_calls = [p for m, p in sent if m == "Page.createIsolatedWorld"]
    assert len(iso_calls) == 1
    assert iso_calls[0] is not None
    assert "grantUniversalAccess" in iso_calls[0]
    assert iso_calls[0]["grantUniversalAccess"] is False
    assert "grantUniveralAccess" not in iso_calls[0]


def test_run_plan_manager_reorder_window_and_bidirectional_dependencies(tmp_path: Path) -> None:
    pol = AccessPolicy.from_answers({"site_url": "https://example.com", "authorization": "own"})
    pm = RunPlanManager(
        run_dir=tmp_path,
        policy=pol,
        browsers=["chrome"],
        panels=["Elements", "Console", "Network", "Memory"],
        user_prefs_path=tmp_path / "prefs.json",
    )
    steps = pm.list_steps()
    el_idx = next(i for i, s in enumerate(steps) if s.panel == "Elements")
    con_idx = next(i for i, s in enumerate(steps) if s.panel == "Console")
    net_idx = next(i for i, s in enumerate(steps) if s.panel == "Network")
    mem_idx = next(i for i, s in enumerate(steps) if s.panel == "Memory")
    con_id = steps[con_idx].id
    el_id = steps[el_idx].id
    mem_id = steps[mem_idx].id
    scrub_idx = next(i for i, s in enumerate(steps) if s.action_kind == "evidence_scrub")

    # 1. Forward move (idx < target_index) lands at exact target_index without off-by-one error
    res = pm.apply_edit("reorder", step_id=con_id, target_index=net_idx, reason="swap console after network")
    assert res["applied"] is True
    assert pm.list_steps()[net_idx].id == con_id

    # 2. Moving outside authorized collection window raises PermissionError
    with pytest.raises(PermissionError):
        pm.apply_edit("reorder", step_id=con_id, target_index=0)
    with pytest.raises(PermissionError):
        pm.apply_edit("reorder", step_id=con_id, target_index=scrub_idx)

    # 3. Moving dependent child (Memory) before its parent (Elements) raises ValueError
    cur_el_idx = next(i for i, s in enumerate(pm.list_steps()) if s.id == el_id)
    with pytest.raises(ValueError, match="parent"):
        pm.apply_edit("reorder", step_id=mem_id, target_index=cur_el_idx)

    # 4. Moving parent (Elements) AFTER its dependent child (Memory) raises ValueError
    cur_mem_idx = next(i for i, s in enumerate(pm.list_steps()) if s.id == mem_id)
    with pytest.raises(ValueError, match="dependent"):
        pm.apply_edit("reorder", step_id=el_id, target_index=cur_mem_idx)


@pytest.mark.asyncio
async def test_screencast_recorder_nonblocking_async_writes_order_rollback_and_stop_drain(tmp_path: Path) -> None:
    class _FakeCDP:
        def on_event(self, method: str, handler: Any, *, store: bool = True) -> None:
            pass

        async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
            return {}

    bus = RunEventBus(tmp_path)
    latest: dict[str, str] = {}
    rec = ScreencastRecorder(
        cursor_name="[mcp_chrome]",
        browser="chrome",
        cdp=_FakeCDP(),  # type: ignore[arg-type]
        run_dir=tmp_path,
        event_bus=bus,
        latest_frames=latest,
        max_fps=100.0,
    )
    rec._running = True

    orig_write_bytes = Path.write_bytes
    gate = threading.Event()
    write_calls = 0

    def _slow_first_write(self_path: Path, data: bytes) -> int:
        nonlocal write_calls
        write_calls += 1
        if "0001.jpg" in self_path.name:
            gate.wait(timeout=2.0)
        return orig_write_bytes(self_path, data)

    jpg1 = b"\xff\xd8\xff\xe0" + os.urandom(256) + b"\xff\xd9"
    jpg2 = b"\xff\xd8\xff\xe0" + os.urandom(256) + b"\xff\xd9"

    with patch.object(Path, "write_bytes", _slow_first_write):
        t0 = time.monotonic()
        t1 = asyncio.create_task(
            rec._on_frame_event({"data": base64.b64encode(jpg1).decode("ascii"), "metadata": {"url": "https://ex.test/1", "title": "1"}, "sessionId": 1})
        )
        await asyncio.sleep(0.02)
        t2 = asyncio.create_task(
            rec._on_frame_event({"data": base64.b64encode(jpg2).decode("ascii"), "metadata": {"url": "https://ex.test/2", "title": "2"}, "sessionId": 2})
        )
        await t2
        # Frame 2 completes while Frame 1 is still blocked on worker thread -> event loop was NOT blocked!
        assert (time.monotonic() - t0) < 1.0
        gate.set()
        await rec.stop()
        await t1

    assert [f["seq"] for f in rec.recorded_frames] == [1, 2]
    assert latest["[mcp_chrome]"] == f"data:image/jpeg;base64,{base64.b64encode(jpg2).decode('ascii')}"
    replay = build_offline_replay(tmp_path, event_bus=bus, recorders=[rec])
    assert replay["total_frames"] == 2

    # Verify OSError during frame write rolls back _total_bytes
    rec2 = ScreencastRecorder(
        cursor_name="[mcp_chrome]",
        browser="chrome",
        cdp=_FakeCDP(),  # type: ignore[arg-type]
        run_dir=tmp_path / "err_run",
        event_bus=bus,
        max_fps=100.0,
    )
    rec2._running = True
    with patch.object(Path, "write_bytes", side_effect=OSError("disk full")):
        await rec2._on_frame_event(
            {"data": base64.b64encode(jpg1).decode("ascii"), "metadata": {"url": "https://ex.test/", "title": "Err"}, "sessionId": 3}
        )
    assert rec2._total_bytes == 0
    assert rec2.dropped_reasons.get("write_error") == 1
