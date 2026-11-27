"""Tests for Watch Mode Phase W4: view-only shield, isolated-world co-pilot isTrusted, and origin lock."""

from __future__ import annotations

import asyncio
import http.server
import json
import threading
from pathlib import Path
from typing import Any

import pytest

from bugarena.browser import AccessPolicy, BrowserCursor, discover_browsers
from bugarena.watch.control import InteractionMode, RunController
from bugarena.watch.events import RunEventBus
from bugarena.watch.shield import PageShield, install_page_shield


class _FakeCDP:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.handlers: dict[str, list[Any]] = {}
        self.events: dict[str, list[dict[str, Any]]] = {}

    def on_event(self, method: str, handler: Any, *, store: bool = True) -> None:
        self.handlers.setdefault(method, []).append(handler)

    async def send(self, method: str, params: dict[str, Any] | None = None, *, timeout: float = 15.0) -> dict[str, Any]:
        p = dict(params or {})
        self.calls.append((method, p))
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "F1", "url": "https://example.com/start"}}}
        if method == "Page.createIsolatedWorld":
            return {"executionContextId": 42}
        return {}

    async def emit_event(self, method: str, params: dict[str, Any]) -> None:
        for h in list(self.handlers.get(method, ())):
            r = h(params)
            if asyncio.iscoroutine(r):
                await r


@pytest.mark.asyncio
async def test_shield_unit_view_only_binding_forgery_resistance_and_origin_lock(tmp_path: Path):
    bus = RunEventBus(tmp_path)
    ctrl = RunController(event_bus=bus, interaction_mode=InteractionMode.VIEW_ONLY)
    pol = AccessPolicy.from_answers({"site_url": "https://example.com/start", "authorization": "own"})
    cdp = _FakeCDP()

    shield = await install_page_shield(
        cdp=cdp,  # type: ignore[arg-type]
        cursor_name="[mcp_chrome]",
        policy=pol,
        controller=ctrl,
        event_bus=bus,
        blocked_ports=(55555,),
    )
    assert isinstance(shield, PageShield)
    # Must enforce Input.setIgnoreInputEvents(True) in view_only
    assert ("Input.setIgnoreInputEvents", {"ignore": True}) in cdp.calls
    # Isolated world created so target page JS cannot tamper with listener
    assert any(m == "Page.createIsolatedWorld" for m, _ in cdp.calls)

    # Binding callback ignores events without trusted=True
    await cdp.emit_event(
        "Runtime.bindingCalled",
        {"name": "__ba_watch_user_action", "payload": json.dumps({"kind": "click", "trusted": False})},
    )
    assert ctrl.user_assisted is False

    # Co-pilot + trusted=True logs user_action and flags controller.user_assisted
    ctrl.set_mode(InteractionMode.CO_PILOT)
    await shield.sync_mode(InteractionMode.CO_PILOT)
    assert ("Input.setIgnoreInputEvents", {"ignore": False}) in cdp.calls
    await cdp.emit_event(
        "Runtime.bindingCalled",
        {"name": "__ba_watch_user_action", "payload": json.dumps({"kind": "click", "trusted": True, "target": "BUTTON#pay"})},
    )
    assert ctrl.user_assisted is True
    assert any(e.kind == "user_action" and "BUTTON#pay" in e.message for e in bus.poll())

    # Origin lock reverts top-level off-origin navigation and closes off-origin popups
    await cdp.emit_event(
        "Page.frameNavigated",
        {"frame": {"id": "F1", "url": "http://127.0.0.1:55555/dashboard"}},
    )
    assert ("Page.navigate", {"url": "https://example.com/start"}) in cdp.calls
    assert any(e.kind == "origin_lock_reverted" for e in bus.poll())

    await cdp.emit_event(
        "Target.targetCreated",
        {"targetInfo": {"targetId": "POP1", "type": "page", "openerId": "F1", "url": "https://evil.org/phish"}},
    )
    assert ("Target.closeTarget", {"targetId": "POP1"}) in cdp.calls


@pytest.mark.watch
@pytest.mark.asyncio
async def test_live_shield_view_only_blocks_pointer_and_copilot_detects_trusted_click(tmp_path: Path):
    installed = [b for b in discover_browsers() if b.found]
    if not installed:
        pytest.skip("No Chromium browsers installed.")

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(
                b'<html><body><script>window.__clicks=0;</script>'
                b'<button id="btn" style="position:fixed;left:10px;top:50px;width:120px;height:40px;" '
                b'onclick="window.__clicks++">Act</button></body></html>'
            )

        def log_message(self, *args) -> None:
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        target = installed[0]
        url = f"http://127.0.0.1:{port}/"
        pol = AccessPolicy.from_answers({"site_url": url, "authorization": "own", "access_level": "full_access"})
        bus = RunEventBus(tmp_path)
        ctrl = RunController(event_bus=bus, interaction_mode=InteractionMode.VIEW_ONLY)

        cur = await BrowserCursor.launch(browser_name=target.name, executable=target.executable, watch_mode="visible")
        try:
            await cur.navigate(url, policy=pol)
            shield = await install_page_shield(
                cdp=cur.cdp,  # type: ignore[arg-type]
                cursor_name=cur.cursor_name,
                policy=pol,
                controller=ctrl,
                event_bus=bus,
            )
            # In view_only: pointer click blocked (0 clicks)
            await cur.cdp.send("Input.dispatchMouseEvent", {"type": "mousePressed", "x": 40, "y": 65, "button": "left", "clickCount": 1})
            await cur.cdp.send("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": 40, "y": 65, "button": "left", "clickCount": 1})
            c1 = (await cur.cdp.send("Runtime.evaluate", {"expression": "window.__clicks", "returnByValue": True}))["result"]["value"]
            assert c1 == 0

            # Switch to co_pilot -> synthetic trusted input goes through and sets user_assisted
            ctrl.set_mode(InteractionMode.CO_PILOT)
            await shield.sync_mode(InteractionMode.CO_PILOT)
            await asyncio.sleep(0.1)
            await cur.cdp.send("Input.dispatchMouseEvent", {"type": "mousePressed", "x": 40, "y": 65, "button": "left", "clickCount": 1})
            await cur.cdp.send("Input.dispatchMouseEvent", {"type": "mouseReleased", "x": 40, "y": 65, "button": "left", "clickCount": 1})
            await asyncio.sleep(0.2)
            c2 = (await cur.cdp.send("Runtime.evaluate", {"expression": "window.__clicks", "returnByValue": True}))["result"]["value"]
            assert c2 >= 1
            assert ctrl.user_assisted is True
            assert any(e.kind == "user_action" for e in bus.poll())
        finally:
            await cur.close()
    finally:
        srv.shutdown()
        srv.server_close()
