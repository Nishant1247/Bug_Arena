"""Tests for Watch Mode Phase W5: Dashboard security, auth exchange, XSS/CSP, and MCP tools."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from bugarena.browser.cursor import AccessPolicy
from bugarena.truth import AgentScoreboard, ClaimLedger, EvidenceVault
from bugarena.watch.control import ControlState, InteractionMode, RunController
from bugarena.watch.dashboard import WatchDashboardServer
from bugarena.watch.events import RunEventBus
from bugarena.watch.plan import RunPlanManager


def _make_server(tmp_path: Path) -> tuple[WatchDashboardServer, RunEventBus, RunController, RunPlanManager]:
    bus = RunEventBus(tmp_path)
    ctrl = RunController(event_bus=bus)
    pol = AccessPolicy.from_answers({"site_url": "https://example.com", "authorization": "own"})
    pm = RunPlanManager(
        run_dir=tmp_path,
        policy=pol,
        browsers=["chrome"],
        panels=["Elements", "Console"],
        event_bus=bus,
        user_prefs_path=tmp_path / "user_prefs.json",
    )
    vault = EvidenceVault(tmp_path)
    sb = AgentScoreboard(tmp_path, global_scores_path=tmp_path / "gscores.json")
    ledger = ClaimLedger(tmp_path, vault=vault, scoreboard=sb)
    srv = WatchDashboardServer(
        run_id="run_test_w5",
        run_dir=tmp_path,
        policy=pol,
        event_bus=bus,
        controller=ctrl,
        plan_manager=pm,
        vault=vault,
        ledger=ledger,
        scoreboard=sb,
        port=45678,
    )
    return srv, bus, ctrl, pm


@pytest.mark.asyncio
async def test_dashboard_security_host_origin_csrf_auth_csp_and_xss(tmp_path: Path):
    srv, bus, ctrl, _pm = _make_server(tmp_path)
    host_hdr = f"127.0.0.1:{srv.port}"
    origin_hdr = f"http://{host_hdr}"

    # Seed untrusted XSS payloads from target page title / console text
    xss_payload = "<script>window.__pwn=1</script><img src=x onerror=alert(1)>"
    bus.emit("step_start", cursor="[mcp_chrome]", panel="Console", message=f"title={xss_payload}")

    transport = httpx.ASGITransport(app=srv.app)
    async with httpx.AsyncClient(transport=transport, base_url=origin_hdr) as client:
        # 1. Unauthenticated API & stream requests -> 401
        assert (await client.get("/api/state", headers={"Host": host_hdr})).status_code == 401
        assert (await client.get("/stream", headers={"Host": host_hdr})).status_code == 401

        # 2. Wrong X-Watch-Token -> 403
        assert (
            await client.get("/api/state", headers={"Host": host_hdr, "X-Watch-Token": "wrong"})
        ).status_code == 403

        # 3. Query-string ?token= rejected -> 403
        assert (
            await client.get(f"/stream?token={srv.watch_token}", headers={"Host": host_hdr})
        ).status_code == 403

        # 4. Bad Host (DNS rebinding defence) -> 403
        assert (
            await client.get("/api/state", headers={"Host": "evil.attacker:45678", "X-Watch-Token": srv.watch_token})
        ).status_code == 403
        assert (
            await client.get("/api/state", headers={"Host": f"127.0.0.1:{srv.port + 1}", "X-Watch-Token": srv.watch_token})
        ).status_code == 403

        # 5. OPTIONS / CORS preflight blocked
        opt_res = await client.options("/api/control", headers={"Host": host_hdr, "Origin": origin_hdr})
        assert opt_res.status_code in (403, 405)
        assert "access-control-allow-origin" not in {k.lower() for k in opt_res.headers}

        # 6. Single-use bootstrap code exchange sets HttpOnly SameSite=Strict cookie and 303 strips code from URL
        boot_url = srv.create_bootstrap_url()
        code = parse_qs(urlparse(boot_url).query)["code"][0]
        auth_res = await client.get(f"/auth?code={code}", headers={"Host": host_hdr}, follow_redirects=False)
        assert auth_res.status_code == 303
        assert auth_res.headers["location"] == "/"
        set_cookie = auth_res.headers.get("set-cookie", "")
        assert "httponly" in set_cookie.lower() and "samesite=strict" in set_cookie.lower()

        # Reuse of single-use code MUST fail
        reuse_res = await client.get(f"/auth?code={code}", headers={"Host": host_hdr}, follow_redirects=False)
        assert reuse_res.status_code in (401, 403)

        # Cookie works for / and CSP + Referrer-Policy headers are strict (no unsafe-inline scripts)
        home = await client.get("/", headers={"Host": host_hdr})
        assert home.status_code == 200
        csp = home.headers.get("content-security-policy", "")
        assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp
        assert "frame-ancestors 'none'" in csp
        assert home.headers.get("referrer-policy") == "no-referrer"
        assert home.headers.get("x-frame-options") == "DENY"

        # Static app.js contains zero unsafe DOM sinks
        app_js = (await client.get("/static/app.js", headers={"Host": host_hdr})).text
        for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"):
            assert sink not in app_js

        # 7. POST without Origin / with foreign Origin / cross-site Sec-Fetch-Site -> 403
        valid_csrf = {"Host": host_hdr, "X-CSRF-Token": srv.csrf_token, "Content-Type": "application/json"}
        assert (await client.post("/api/control", json={"action": "pause"}, headers=valid_csrf)).status_code == 403
        assert (
            await client.post("/api/control", json={"action": "pause"}, headers={**valid_csrf, "Origin": "http://127.0.0.1:3000"})
        ).status_code == 403
        assert (
            await client.post("/api/control", json={"action": "pause"}, headers={**valid_csrf, "Origin": "null"})
        ).status_code == 403
        assert (
            await client.post(
                "/api/control",
                json={"action": "pause"},
                headers={**valid_csrf, "Origin": origin_hdr, "Sec-Fetch-Site": "cross-site"},
            )
        ).status_code == 403

        # 8. POST without X-CSRF-Token or wrong Content-Type -> 403 / 415
        assert (
            await client.post(
                "/api/control",
                json={"action": "pause"},
                headers={"Host": host_hdr, "Origin": origin_hdr},
            )
        ).status_code == 403
        assert (
            await client.post(
                "/api/control",
                content="action=pause",
                headers={"Host": host_hdr, "Origin": origin_hdr, "X-CSRF-Token": srv.csrf_token, "Content-Type": "application/x-www-form-urlencoded"},
            )
        ).status_code == 415

        # 9. Valid authenticated control & plan actions succeed; widening is rejected (403)
        post_hdrs = {"Host": host_hdr, "Origin": origin_hdr, "X-CSRF-Token": srv.csrf_token}
        res_pause = await client.post("/api/control", json={"action": "pause"}, headers=post_hdrs)
        assert res_pause.status_code == 200
        assert ctrl.state == ControlState.PAUSED

        res_mode = await client.post("/api/control", json={"action": "mode", "mode": "co_pilot"}, headers=post_hdrs)
        assert res_mode.status_code == 200
        assert ctrl.interaction_mode == InteractionMode.CO_PILOT

        res_widen = await client.post("/api/plan", json={"action": "widen_origin", "url": "https://other.example"}, headers=post_hdrs)
        assert res_widen.status_code == 403

        # Watch secret tokens MUST NOT appear in RunEventBus events
        all_ev_json = json.dumps([e.model_dump() for e in bus.poll()])
        assert srv.watch_token not in all_ev_json
        assert srv.csrf_token not in all_ev_json
        assert code not in all_ev_json


@pytest.mark.asyncio
async def test_live_dashboard_uvicorn_sse_all_12_mcp_tools_and_narration(tmp_path: Path):
    from bugarena import rpc_worker as srv

    conf = await srv.session_confirm({
        "site_url": "https://example.com",
        "authorization": "own",
        "browsers": ["chrome"],
        "output_dir": str(tmp_path / "reports"),
    })
    rid = conf["run_id"]
    tok = conf["session_token"]

    # Reject wrong token on Watch MCP tool
    with pytest.raises(PermissionError):
        await srv.run_pause(rid, session_token="bad-token")

    # Open dashboard live server (no desktop browser launch)
    opened = await srv.watch_open(rid, open_browser=False, session_token=tok)
    assert opened["dashboard_base_url"].startswith("http://127.0.0.1:")
    assert "/auth?code=" in opened["dashboard_url"]

    rt = srv._SITE_COORDINATOR.ensure_watch_runtime(rid)
    dash = rt["dashboard"]
    try:
        # Exercise live HTTP auth + SSE stream over loopback TCP
        async with httpx.AsyncClient() as client:
            auth_r = await client.get(opened["dashboard_url"], follow_redirects=False)
            assert auth_r.status_code == 303
            cookies = auth_r.cookies

            async with client.stream("GET", f"{dash.base_url}/stream", cookies=cookies) as stream:
                assert stream.status_code == 200
                lines_seen: list[str] = []
                # Emit control + note via MCP tools while listening on SSE
                await srv.run_pause(rid, reason="inspect check", session_token=tok)
                await srv.run_note(rid, "checking checkout banner", session_token=tok)
                async for line in stream.aiter_lines():
                    if line.startswith("data:"):
                        lines_seen.append(line)
                    if len(lines_seen) >= 2:
                        break
                assert any("pause" in ln or "checking checkout banner" in ln for ln in lines_seen)

        # Remaining Watch MCP tools
        await srv.run_step(rid, session_token=tok)
        await srv.run_resume(rid, session_token=tok)
        spd = await srv.run_speed(rid, 3.0, session_token=tok)
        assert spd["speed_factor"] == 3.0

        plan_res = await srv.plan_get(rid, session_token=tok)
        assert len(plan_res["steps"]) >= 4
        con_step = next(s for s in plan_res["steps"] if s["panel"] == "Console")
        edit_res = await srv.plan_edit(rid, {"action": "skip", "step_id": con_step["id"], "reason": "skip console"}, session_token=tok)
        assert edit_res["results"][0]["applied"] is True

        mode_res = await srv.run_mode(rid, "co_pilot", session_token=tok)
        assert mode_res["interaction_mode"] == "co_pilot"
        assert mode_res["user_assisted"] is True

        lay_res = await srv.window_layout(rid, "cascade", session_token=tok)
        assert lay_res["layout"] == "cascade"

        evs = await srv.run_events(rid, since=0, session_token=tok)
        assert len(evs["events"]) >= 4
        assert dash.watch_token not in json.dumps(evs)

        # MCP narration emission rate-limit check
        sent_progress: list[tuple[int, int, str]] = []
        sent_info: list[str] = []

        class _FakeCtx:
            async def report_progress(self, cur: int, tot: int, msg: str) -> None:
                sent_progress.append((cur, tot, msg))

            async def info(self, msg: str) -> None:
                sent_info.append(msg)

        ctx = _FakeCtx()
        assert await srv._SITE_COORDINATOR.emit_mcp_narration(
            ctx, rt["bus"], cursor="[mcp_chrome]", step_index=1, total_steps=5, panel="Elements", url="https://example.com"
        ) is True
        assert await srv._SITE_COORDINATOR.emit_mcp_narration(
            ctx, rt["bus"], cursor="[mcp_chrome]", step_index=2, total_steps=5, panel="Console", url="https://example.com"
        ) is False
        assert len(sent_progress) == 1 and "[mcp_chrome] step 1/5 Elements collector" in sent_progress[0][2]
        assert len(sent_info) == 1

        stop_res = await srv.run_stop(rid, reason="done", session_token=tok)
        assert stop_res["controller"]["state"] == "STOPPED"
    finally:
        dash.stop()
