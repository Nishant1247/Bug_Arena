"""Regression tests (TDD Red->Green) for Phase W8 audit & cold-verifier hardening findings."""

from __future__ import annotations

import asyncio
import json
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

from bugarena.browser.cursor import AccessPolicy
from bugarena.inspect.matrix import InspectCoverageMatrix
from bugarena.reporting import build_v2_report_bundle
from bugarena.truth import AgentScoreboard, Claim, ClaimLedger, EvidenceVault, TranscriptLogger
from bugarena.truth.claims import ClaimStatus
from bugarena.verify import build_verify_pack
from bugarena.watch.control import InteractionMode, RunController
from bugarena.watch.events import RunEventBus
from bugarena.watch.screencast import build_offline_replay, is_blank_frame, sanitize_frame_metadata
from bugarena.watch.shield import PageShield


def _solid_white_png(width: int = 800, height: int = 600) -> bytes:
    """Build a valid solid-white zlib-compressed PNG (2-3 KB, high compressed byte entropy)."""
    row = b"\x00" + b"\xff\xff\xff" * width
    idat = zlib.compress(row * height, level=6)

    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def test_pass1_solid_white_png_blank_detection_and_userinfo_strip() -> None:
    solid = _solid_white_png(200, 200)
    assert len(solid) > 64
    assert is_blank_frame(solid) is True

    meta, leaked, _ = sanitize_frame_metadata(url="https://alice:topsecret123@example.test/login?code=abc", title="Ok")
    assert leaked is False
    assert "alice" not in meta["url"]
    assert "topsecret123" not in meta["url"]
    assert "?" not in meta["url"]


def test_pass1_claims_report_replay_lf_and_verify_pack(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_w8_truth"
    run_dir.mkdir()
    vault = EvidenceVault(run_dir)
    sb = AgentScoreboard(run_dir)
    ledger = ClaimLedger(run_dir, vault=vault, scoreboard=sb)
    transcript = TranscriptLogger(run_dir)
    bus = RunEventBus(run_dir, transcript=transcript)
    bus.register_sensitive("SECRET_KEY_XYZ")
    assert "SECRET_KEY_XYZ" in bus.get_sensitive_patterns()

    (run_dir / "scope_and_authorization.md").write_text("# Scope\nOK\n", encoding="utf-8")
    matrix = InspectCoverageMatrix(run_dir)
    matrix.mark_panel("Elements", covered=True)
    matrix.mark_panel("Security", covered=False, reason="User skipped Security", skipped_by_user=True)
    matrix.write_markdown()

    ev = vault.record_artifact(
        json.dumps({"issue": "Sample defect proof"}),
        ext=".json",
        tool_name="collect.console",
        args_summary="http://127.0.0.1/",
    )

    # submit_claim must strip caller-injected CONFIRMED + clean_replay_verified=True
    submitted = ledger.submit_claim(
        Claim(
            id="F-0001",
            statement="User-assisted defect proof",
            evidence_refs=(ev.evidence_id,),
            quoted_spans=("Sample defect proof",),
            confidence=0.9,
            found_by="console-analyst",
            status=ClaimStatus.CONFIRMED,
            verified_by="fake-self",
            user_assisted=True,
            clean_replay_verified=True,
        )
    )
    assert submitted["accepted"] is True
    assert ledger.get("F-0001").status == ClaimStatus.PROPOSED  # type: ignore[union-attr]
    assert ledger.get("F-0001").clean_replay_verified is False  # type: ignore[union-attr]

    # Log user note & control event so v2_report must capture both with step_id
    bus.emit("note", cursor="[user]", step_id="S-007", message="Checked homepage layout manually")
    bus.emit("control", cursor="[mcp_chrome]", step_id="S-008", message="Paused before checkout")

    rep_info = build_offline_replay(run_dir, event_bus=bus, vault=vault)
    # Disk bytes must strictly match LF (no CRLF drift vs EvidenceVault artifacts)
    assert b"\r\n" not in Path(rep_info["replay_html"]).read_bytes()
    assert b"\r\n" not in Path(rep_info["frames_manifest"]).read_bytes()

    rep = build_v2_report_bundle(
        run_dir,
        formats=["md"],
        event_bus=bus,
        extra_watch_summary={"watch_mode": "visible"},
    )
    md_text = Path(rep["report_md"]).read_text(encoding="utf-8")
    rj = json.loads(Path(rep["report_json"]).read_text(encoding="utf-8"))
    assert "Checked homepage layout manually" in md_text
    assert "Paused before checkout" in md_text
    assert "S-007" in md_text
    assert "coverage_matrix" in rj
    assert rj["coverage_matrix"]["Security"]["status"] == "SKIPPED_BY_USER"

    build_verify_pack(run_dir)
    # Now simulate forged claims.json marking user_assisted F-0001 CONFIRMED without clean_replay_verified
    claims_path = run_dir / "verify" / "claims.json"
    cdata = json.loads(claims_path.read_text(encoding="utf-8"))
    cdata["claims"][0]["status"] = "CONFIRMED"
    cdata["claims"][0]["verified_by"] = "verifier"
    cdata["claims"][0]["clean_replay_verified"] = False
    claims_path.write_text(json.dumps(cdata, indent=2), encoding="utf-8")

    # Also update report.json count to isolate verify.py user_assisted check
    rj["confirmed_count"] = 1
    Path(rep["report_json"]).write_text(json.dumps(rj, indent=2), encoding="utf-8")
    Path(rep["report_md"]).write_text(md_text + "\n### F-0001\n", encoding="utf-8")

    chk = subprocess.run(
        [sys.executable, str(run_dir / "verify" / "verify.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert chk.returncode != 0
    assert "user_assisted" in chk.stdout.lower()


class _ModeFakeCDP:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any] | None]] = []
        self.handlers: dict[str, list[Any]] = {}

    def on_event(self, method: str, handler: Any, *, store: bool = True) -> None:
        self.handlers.setdefault(method, []).append(handler)

    async def send(self, method: str, params: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        self.sent.append((method, params))
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "root", "url": "http://127.0.0.1:8765/"}}}
        if method == "Page.createIsolatedWorld":
            return {"executionContextId": 42}
        if method == "Runtime.evaluate" and "document.activeElement" in str((params or {}).get("expression") or ""):
            return {"result": {"value": False}}
        return {}


def test_pass2_shield_live_mode_callback_and_isolated_context_guard(tmp_path: Path) -> None:
    policy = AccessPolicy(site_url="http://127.0.0.1:8765/", allowed_origin="http://127.0.0.1:8765", authorization="own")
    bus = RunEventBus(tmp_path / "run_w8_shield")
    ctrl = RunController(event_bus=bus, interaction_mode=InteractionMode.VIEW_ONLY)
    cdp = _ModeFakeCDP()
    shield = PageShield(
        cdp=cdp,  # type: ignore[arg-type]
        cursor_name="[mcp_chrome]",
        policy=policy,
        controller=ctrl,
        event_bus=bus,
        blocked_ports=(9999,),
    )

    async def _run() -> None:
        await shield.attach()
        # Switching to CO_PILOT must invoke sync_mode immediately
        ctrl.set_mode(InteractionMode.CO_PILOT)
        await asyncio.sleep(0.05)
        ignores = [p["ignore"] for m, p in cdp.sent if m == "Input.setIgnoreInputEvents" and p]
        assert ignores == [True, False]

        # Spoofed binding from main-world contextId (99 != 42) must be ignored
        await cdp.handlers["Runtime.bindingCalled"][0](
            {
                "name": "__ba_watch_user_action",
                "executionContextId": 99,
                "payload": json.dumps({"kind": "click", "trusted": True}),
            }
        )
        ctrl.clear_user_assisted()
        # Switching back to VIEW_ONLY clears mode immediately
        ctrl.set_mode(InteractionMode.VIEW_ONLY)
        await asyncio.sleep(0.05)
        ignores_after = [p["ignore"] for m, p in cdp.sent if m == "Input.setIgnoreInputEvents" and p]
        assert ignores_after[-1] is True

    asyncio.run(_run())
    # Spoofed main-world context 99 should not trigger user_action event
    assert not any(ev.kind == "user_action" for ev in bus.poll(since_seq=0))


def test_pass2_shield_closes_blocked_port_popup_on_info_changed(tmp_path: Path) -> None:
    policy = AccessPolicy(site_url="http://127.0.0.1:8765/", allowed_origin="http://127.0.0.1:8765", authorization="own")
    bus = RunEventBus(tmp_path / "run_w8_popup")
    ctrl = RunController(event_bus=bus, interaction_mode=InteractionMode.VIEW_ONLY)
    cdp = _ModeFakeCDP()
    shield = PageShield(
        cdp=cdp,  # type: ignore[arg-type]
        cursor_name="[mcp_chrome]",
        policy=policy,
        controller=ctrl,
        event_bus=bus,
        blocked_ports=(9999,),
    )

    async def _run() -> None:
        await shield.attach()
        assert "Target.targetInfoChanged" in cdp.handlers
        # Same-origin popup opens, then navigates to blocked dashboard port 9999
        await cdp.handlers["Target.targetCreated"][0](
            {"targetInfo": {"targetId": "pop-1", "type": "page", "openerId": "root", "url": "http://127.0.0.1:8765/pop"}}
        )
        await cdp.handlers["Target.targetInfoChanged"][0](
            {"targetInfo": {"targetId": "pop-1", "type": "page", "openerId": "root", "url": "http://127.0.0.1:9999/"}}
        )

    asyncio.run(_run())
    assert any(m == "Target.closeTarget" and (p or {}).get("targetId") == "pop-1" for m, p in cdp.sent)


def test_pass3_narration_skip_navigate_and_empty_note_400(tmp_path: Path) -> None:
    from bugarena.inspect.runner import run_full_site_inspection
    from bugarena.inspect.site_audit import SiteAuditCoordinator
    from bugarena.watch.plan import RunPlanManager

    policy = AccessPolicy(site_url="http://127.0.0.1:8765/", allowed_origin="http://127.0.0.1:8765", authorization="own")
    run_dir = tmp_path / "run_w8_nav"
    run_dir.mkdir()
    vault = EvidenceVault(run_dir)
    transcript = TranscriptLogger(run_dir)
    bus = RunEventBus(run_dir, transcript=transcript)
    ctrl = RunController(event_bus=bus)
    plan = RunPlanManager(
        run_dir=run_dir,
        policy=policy,
        browsers=["chrome"],
        panels=["Elements"],
        event_bus=bus,
        user_prefs_path=tmp_path / "prefs.json",
    )
    nav_step = next(s for s in plan.list_steps() if s.action_kind == "navigate")
    plan.apply_edit("skip", step_id=nav_step.id, reason="User skipped navigation")

    class _NoNavCursor:
        browser_name = "chrome"
        cursor_name = "[mcp_chrome]"
        cdp = _ModeFakeCDP()
        pid = 0
        headless = True
        navigated = False

        async def navigate(self, url: str, **kwargs: Any) -> None:
            self.navigated = True

    cur = _NoNavCursor()
    res = asyncio.run(
        run_full_site_inspection(
            cursor=cur,  # type: ignore[arg-type]
            url="http://127.0.0.1:8765/",
            policy=policy,
            vault=vault,
            transcript=transcript,
            panels=["Elements"],
            controller=ctrl,
            plan=plan,
            event_bus=bus,
        )
    )
    assert cur.navigated is False
    assert "Elements" in res["coverage"]["skipped_by_user"]

    # Narration test via emit_mcp_narration check_rate_limit=False
    coord = SiteAuditCoordinator(output_root=tmp_path)
    seen_msgs: list[str] = []

    class _Ctx:
        async def report_progress(self, step: int, total: int, msg: str) -> None:
            seen_msgs.append(msg)

        async def info(self, msg: str) -> None:
            seen_msgs.append(msg)

    sent = asyncio.run(
        coord.emit_mcp_narration(
            _Ctx(),
            bus,
            cursor="[mcp_chrome]",
            step_index=1,
            total_steps=3,
            panel="Elements",
            url="http://127.0.0.1:8765/",
            check_rate_limit=False,
        )
    )
    assert sent is True
    assert any("Elements" in m for m in seen_msgs)

