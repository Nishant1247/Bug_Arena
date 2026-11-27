"""Integration tests (unit + live @pytest.mark.watch) for Phase W7 Truth/Safety & Watch wiring."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from bugarena.browser.questionnaire import WATCH_QUESTIONNAIRE_ITEMS, SessionManager
from bugarena.inspect.matrix import InspectCoverageMatrix
from bugarena.inspect.runner import run_full_site_inspection
from bugarena.inspect.site_audit import SiteAuditCoordinator
from bugarena.reporting import build_v2_report_bundle
from bugarena.truth import AgentScoreboard, Claim, ClaimLedger, EvidenceVault, TranscriptLogger
from bugarena.verify import build_verify_pack
from bugarena.watch.control import ControlState, InteractionMode, RunController
from bugarena.watch.events import RunEventBus
from bugarena.watch.plan import RunPlanManager, ScopeWideningError
from bugarena.watch.screencast import ScreencastRecorder, build_offline_replay


class _InspectFakeCDP:
    def __init__(self, *, visible_sequence: list[str] | None = None) -> None:
        self.sent: list[tuple[str, dict[str, Any] | None]] = []
        self.events: dict[str, list[dict[str, Any]]] = {"Page.loadEventFired": [{}]}
        self.handlers: dict[str, list[Any]] = {}
        self._vis_seq = list(visible_sequence or ["visible"])

    def on_event(self, method: str, handler: Any, *, store: bool = True) -> None:
        self.handlers.setdefault(method, []).append(handler)

    async def send(self, method: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        self.sent.append((method, params))
        if method == "Page.captureScreenshot":
            raw = b"\x89PNG\r\n\x1a\n" + os.urandom(512)
            return {"data": base64.b64encode(raw).decode("ascii")}
        if method == "Runtime.evaluate":
            expr = str((params or {}).get("expression") or "")
            if "visibilityState" in expr:
                val = self._vis_seq.pop(0) if len(self._vis_seq) > 1 else self._vis_seq[0]
                return {"result": {"value": val}}
            if "location.href" in expr:
                return {"result": {"value": "http://127.0.0.1:8765/"}}
            return {"result": {"value": {}}}
        if method == "Network.getCookies":
            return {"cookies": []}
        return {}


class _FakeCursor:
    def __init__(self, cdp: _InspectFakeCDP) -> None:
        self.browser_name = "chrome"
        self.cursor_name = "[mcp_chrome]"
        self.cdp = cdp
        self.pid = 0

    async def navigate(self, url: str, **kwargs: Any) -> None:
        await self.cdp.send("Page.navigate", {"url": url})


def test_questionnaire_watch_questions_and_amend_session(tmp_path: Path) -> None:
    mgr = SessionManager(default_output_root=tmp_path)
    prep = mgr.session_prepare(user_hint="http://127.0.0.1:8765")
    assert len(prep["questions"]) == 13
    assert len(WATCH_QUESTIONNAIRE_ITEMS) == 7
    assert len(prep["watch_questions"]) == 7

    conf = mgr.session_confirm(
        {
            "run_id": "run_w7_q",
            "site_url": "http://127.0.0.1:8765",
            "browsers": ["chrome"],
            "access_level": "passive",
            "watch_mode": "visible",
            "interaction_mode": "view_only",
            "window_layout": "secondary",
            "pace": "autopilot",
            "slow_motion": 1.0,
        },
    )
    sess = mgr.get_session(conf["run_id"])
    assert sess["watch_prefs"]["watch_mode"] == "visible"
    assert sess["watch_prefs"]["window_layout"] == "secondary"

    plan = RunPlanManager(
        run_dir=sess["run_dir"],
        policy=sess["policy"],
        browsers=["chrome"],
        panels=["Elements"],
        user_prefs_path=tmp_path / "prefs.json",
    )
    with pytest.raises(ScopeWideningError):
        plan.apply_edit("widen_origin", reason="widen")

    amended = mgr.amend_session(
        conf["run_id"],
        scope_paths=["/", "/admin"],
        reason="User approved /admin path",
    )
    assert "/admin" in amended["scope_paths"]


def test_runner_skips_user_skipped_and_defers_minimized(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_w7_runner"
    run_dir.mkdir()
    vault = EvidenceVault(run_dir)
    transcript = TranscriptLogger(run_dir)
    bus = RunEventBus(run_dir, transcript=transcript)
    mgr = SessionManager(default_output_root=tmp_path)
    conf = mgr.session_confirm(
        {
            "run_id": "run_w7_runner",
            "site_url": "http://127.0.0.1:8765",
            "browsers": ["chrome"],
            "access_level": "passive",
        },
    )
    policy = mgr.get_session(conf["run_id"])["policy"]
    controller = RunController(event_bus=bus, interaction_mode=InteractionMode.VIEW_ONLY)
    plan = RunPlanManager(
        run_dir=run_dir,
        policy=policy,
        browsers=["chrome"],
        panels=["Elements", "Console", "Network", "Performance"],
        event_bus=bus,
        user_prefs_path=tmp_path / "prefs.json",
    )
    net_step = next(s for s in plan.list_steps() if s.panel == "Network")
    plan.apply_edit("skip", step_id=net_step.id, reason="user disabled network")

    cdp = _InspectFakeCDP()
    cursor = _FakeCursor(cdp)
    calls = {"min_checks": 0}

    def _is_minimized() -> bool:
        calls["min_checks"] += 1
        return calls["min_checks"] <= 2

    res = asyncio.run(
        run_full_site_inspection(
            cursor=cursor,  # type: ignore[arg-type]
            url="http://127.0.0.1:8765/",
            policy=policy,
            vault=vault,
            transcript=transcript,
            panels=["Elements", "Console", "Network", "Performance"],
            controller=controller,
            plan=plan,
            event_bus=bus,
            is_minimized_fn=_is_minimized,
        )
    )
    by_panel = {p["panel"]: p for p in res["coverage"]["panels"]}
    assert by_panel["Network"]["skipped_by_user"] is True
    assert by_panel["Network"]["covered"] is False
    assert "Network" in res["coverage"]["skipped_by_user"]
    events = bus.poll(since_seq=0)
    assert any(ev.kind == "window_minimized" for ev in events)
    assert calls["min_checks"] >= 3

    # Stopped controller aborts cleanly without executing panels
    ctrl_stop = RunController(event_bus=bus)
    ctrl_stop.stop(reason="user stopped early")
    assert ctrl_stop.state == ControlState.STOPPED
    res_stop = asyncio.run(
        run_full_site_inspection(
            cursor=cursor,  # type: ignore[arg-type]
            url="http://127.0.0.1:8765/",
            policy=policy,
            vault=vault,
            transcript=transcript,
            panels=["Elements"],
            controller=ctrl_stop,
            plan=plan,
            event_bus=bus,
        )
    )
    assert res_stop.get("stopped") is True


def test_truth_user_assisted_honesty_report_and_verify_pack(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_w7_truth"
    run_dir.mkdir()
    vault = EvidenceVault(run_dir)
    transcript = TranscriptLogger(run_dir)
    scoreboard = AgentScoreboard(run_dir)
    ledger = ClaimLedger(run_dir, vault=vault, scoreboard=scoreboard)
    bus = RunEventBus(run_dir, transcript=transcript)

    (run_dir / "scope_and_authorization.md").write_text("# Scope\nAuthorized\n", encoding="utf-8")
    matrix = InspectCoverageMatrix(run_dir)
    matrix.mark_panel("Elements", covered=True)
    matrix.mark_panel("Network", covered=False, reason="User skipped step", skipped_by_user=True)
    matrix.write_markdown()

    ev = vault.record_artifact(
        json.dumps({"finding": "Header missing X-Frame-Options"}),
        ext=".json",
        tool_name="collect.network",
        args_summary="http://127.0.0.1:8765/",
    )

    c_assist = Claim(
        id="C-0001",
        statement="Header missing X-Frame-Options after user click",
        severity="Medium",
        severity_justification="Missing clickjacking header observed in response",
        confidence=0.85,
        origin="chrome",
        evidence_type="DYNAMIC",
        evidence_refs=(ev.evidence_id,),
        quoted_spans=("Header missing X-Frame-Options",),
        found_by="network_analyst",
        user_assisted=True,
    )
    sub = ledger.submit_claim(c_assist)
    assert sub["accepted"] is True
    verified = ledger.record_verification(
        "C-0001",
        verifier="verifier",
        verdict="CONFIRMED",
        detail="Attempted verify without clean view_only replay",
    )
    assert verified.status.value != "CONFIRMED"

    # Also build replay with 1 valid frame and confirm verify.py checks BOTH manifest + tamper detection
    cdp = _InspectFakeCDP()
    rec = ScreencastRecorder(
        cursor_name="[mcp_chrome]",
        browser="chrome",
        cdp=cdp,  # type: ignore[arg-type]
        run_dir=run_dir,
        event_bus=bus,
    )
    rec._running = True
    fake_jpg = b"\xff\xd8\xff\xe0" + os.urandom(512) + b"\xff\xd9"
    asyncio.run(
        rec._on_frame_event(
            {
                "data": base64.b64encode(fake_jpg).decode("ascii"),
                "metadata": {"url": "http://127.0.0.1:8765/", "title": "Home"},
                "sessionId": 1,
            }
        )
    )
    build_offline_replay(run_dir, event_bus=bus, vault=vault, recorders=[rec])
    bus.emit("user_intervention", message="User paused and skipped Network")

    coord = SiteAuditCoordinator(output_root=tmp_path)
    flags = coord.run_honesty_audit(ledger, vault, matrix=matrix)
    assert isinstance(flags, list)

    rep = build_v2_report_bundle(
        run_dir,
        formats=["md"],
        event_bus=bus,
        extra_watch_summary={"watch_mode": "visible", "interaction_mode": "view_only"},
    )
    md_text = Path(rep["report_md"]).read_text(encoding="utf-8")
    assert "## Run Controls & User Interventions" in md_text
    assert "replay/replay.html" in md_text
    report_json = json.loads(Path(rep["report_json"]).read_text(encoding="utf-8"))
    assert report_json["watch_summary"]["watch_mode"] == "visible"

    build_verify_pack(run_dir)
    res_ok = subprocess.run(
        [sys.executable, str(run_dir / "verify" / "verify.py")],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert res_ok.returncode == 0, res_ok.stdout + res_ok.stderr

    # Tamper a replay frame file on disk -> verify.py must detect hash mismatch and exit non-zero
    frame_file = next((run_dir / "replay" / "frames").glob("*.jpg"))
    frame_file.write_bytes(b"TAMPERED_BYTES")
    res_bad = subprocess.run(
        [sys.executable, str(run_dir / "verify" / "verify.py")],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert res_bad.returncode != 0


@pytest.mark.watch
def test_watch_mode_e2e_visible_run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """End-to-end visible Watch Mode run on a local HTTP fixture with dashboard, replay & verify.py."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    monkeypatch.setenv("BUGARENA_NO_BROWSER_OPEN", "1")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = (
                b"<!DOCTYPE html><html><head><title>Watch Fixture</title></head>"
                b"<body><h1>Hello Watch</h1><img src='/missing.png'></body></html>"
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()
    url = f"http://127.0.0.1:{srv.server_port}/"

    coord = SiteAuditCoordinator(output_root=tmp_path)
    try:
        prep = coord.sessions.session_prepare(user_hint=url)
        found = [b["name"] for b in prep["detected_browsers"] if b["found"]]
        if not found:
            pytest.skip("No Chromium browser installed on host")
        target_browser = found[0]
        conf = coord.sessions.session_confirm(
            {
                "run_id": "run_w7_live",
                "site_url": url,
                "browsers": [target_browser],
                "access_level": "passive",
                "watch_mode": "visible",
                "open_dashboard": True,
                "record_replay": True,
            },
        )
        res = asyncio.run(
            coord.start_and_run_round(
                run_id=conf["run_id"],
                target_url=url,
                panels=["Elements", "Console"],
            )
        )
        run_dir = Path(res["run_dir"])
        assert res["watch_mode"] == "visible"
        assert (run_dir / "replay" / "replay.html").is_file()
        assert (run_dir / "replay" / "frames_manifest.json").is_file()
        rep = build_v2_report_bundle(run_dir, formats=["md"])
        build_verify_pack(run_dir)
        assert Path(rep["report_md"]).is_file()
        chk = subprocess.run(
            [sys.executable, str(run_dir / "verify" / "verify.py")],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        assert chk.returncode == 0, chk.stdout + chk.stderr
    finally:
        rt = coord._watch.get("run_w7_live") if hasattr(coord, "_watch") else None
        if rt and rt.get("dashboard") is not None:
            rt["dashboard"].stop()
        srv.shutdown()
        srv.server_close()
