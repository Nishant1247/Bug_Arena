"""Tests for Phase W6 ScreencastRecorder and offline replay bundle."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import pytest  # noqa: F401

from bugarena.truth import EvidenceVault, TranscriptLogger
from bugarena.watch.events import RunEventBus
from bugarena.watch.screencast import (
    ScreencastRecorder,
    build_offline_replay,
    is_blank_frame,
    sanitize_frame_metadata,
)


class _FakeCDP:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any] | None]] = []
        self.handlers: dict[str, list[Any]] = {}

    def on_event(self, method: str, handler: Any, *, store: bool = True) -> None:
        self.handlers.setdefault(method, []).append((handler, store))

    async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.sent.append((method, params))
        return {}

    async def emit(self, method: str, params: dict[str, Any]) -> None:
        for handler, _store in list(self.handlers.get(method, [])):
            res = handler(params)
            if asyncio.iscoroutine(res):
                await res


def _fake_jpeg(seed: bytes = b"") -> bytes:
    body = seed or os.urandom(512)
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01" + body + b"\xff\xda\x00\x08" + body + b"\xff\xd9"


def test_blank_frame_and_metadata_redaction() -> None:
    assert is_blank_frame(b"")
    assert is_blank_frame(b"\xff\xd8" + b"\x00" * 512 + b"\xff\xd9")
    real = _fake_jpeg(os.urandom(768))
    assert not is_blank_frame(real)
    known = {hashlib.sha256(real).hexdigest()}
    assert is_blank_frame(real, known_blank_hashes=known)

    meta, has_leak, _ = sanitize_frame_metadata(
        url="https://example.test/app?token=supersecret&page=2",
        title="Checkout",
    )
    assert has_leak is False
    assert "?" not in meta["url"]
    assert "supersecret" not in meta["url"]

    meta_bearer, has_leak_bearer, _ = sanitize_frame_metadata(
        url="https://example.test/home",
        title="Authorization: Bearer raw_session_leak_12345678",
    )
    assert "raw_session_leak_12345678" not in meta_bearer["title"]
    assert has_leak_bearer is False

    _, has_leak_bad, _ = sanitize_frame_metadata(
        url="https://example.test/home",
        title="Webhook whsec_1234567890abcdef123456 leaked",
    )
    assert has_leak_bad is True


def test_screencast_recorder_caps_acks_and_suspension(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_w6"
    run_dir.mkdir()
    vault = EvidenceVault(run_dir)
    bus = RunEventBus(run_dir, transcript=TranscriptLogger(run_dir))
    bus.register_sensitive("LIVE_COOKIE_9988")
    cdp = _FakeCDP()
    latest: dict[str, str] = {}
    suspended = {"flag": False, "reason": ""}

    rec = ScreencastRecorder(
        cursor_name="[mcp_chrome]",
        browser="chrome",
        cdp=cdp,
        run_dir=run_dir,
        event_bus=bus,
        latest_frames=latest,
        current_step_fn=lambda: "console",
        should_suspend_fn=lambda: (suspended["flag"], suspended["reason"]),
        max_fps=100.0,
        max_frames=2,
        max_mb=0.05,
    )

    async def _exercise() -> None:
        await rec.start()
        assert cdp.handlers["Page.screencastFrame"][0][1] is False
        assert any(m == "Page.startScreencast" for m, _ in cdp.sent)

        # Frame 1: real frame accepted, acked, stored, query stripped
        f1 = _fake_jpeg(os.urandom(600))
        await cdp.emit(
            "Page.screencastFrame",
            {
                "data": base64.b64encode(f1).decode("ascii"),
                "metadata": {"url": "https://example.test/p?secret=LIVE_COOKIE_9988", "title": "Home"},
                "sessionId": 1,
            },
        )
        # Frame 2: blank frame dropped, still acked
        await cdp.emit(
            "Page.screencastFrame",
            {
                "data": base64.b64encode(b"\xff\xd8" + b"\x00" * 128 + b"\xff\xd9").decode("ascii"),
                "metadata": {"url": "https://example.test/blank", "title": "Blank"},
                "sessionId": 2,
            },
        )
        # Frame 3: suspended while co-pilot types in password field, still acked
        suspended["flag"] = True
        suspended["reason"] = "password field focused in co_pilot"
        await cdp.emit(
            "Page.screencastFrame",
            {
                "data": base64.b64encode(_fake_jpeg(os.urandom(600))).decode("ascii"),
                "metadata": {"url": "https://example.test/login", "title": "Login"},
                "sessionId": 3,
            },
        )
        suspended["flag"] = False
        # Frame 4: wait past 10ms interval -> accepted (frame #2 stored)
        await asyncio.sleep(0.02)
        f4 = _fake_jpeg(os.urandom(600))
        await cdp.emit(
            "Page.screencastFrame",
            {
                "data": base64.b64encode(f4).decode("ascii"),
                "metadata": {"url": "https://example.test/two", "title": "Two"},
                "sessionId": 4,
            },
        )
        # Frame 5: exceeds max_frames=2 -> dropped & screencast_dropped emitted
        await asyncio.sleep(0.02)
        await cdp.emit(
            "Page.screencastFrame",
            {
                "data": base64.b64encode(_fake_jpeg(os.urandom(600))).decode("ascii"),
                "metadata": {"url": "https://example.test/three", "title": "Three"},
                "sessionId": 5,
            },
        )
        await rec.stop()

    asyncio.run(_exercise())

    acks = [p for m, p in cdp.sent if m == "Page.screencastFrameAck"]
    assert [a["sessionId"] for a in acks if a] == [1, 2, 3, 4, 5]
    assert len(rec.recorded_frames) == 2
    assert rec.frames_dropped >= 3
    assert latest["[mcp_chrome]"].startswith("data:image/jpeg;base64,")
    assert any(ev.kind == "screencast_dropped" for ev in bus.poll(since_seq=0))

    bus.emit("user_note", message="Check </script><img src=x onerror=alert(1)> payload")
    replay_info = build_offline_replay(run_dir, event_bus=bus, vault=vault, recorders=[rec])
    manifest_path = Path(replay_info["frames_manifest"])
    replay_html_path = Path(replay_info["replay_html"])
    assert manifest_path.is_file()
    assert replay_html_path.is_file()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert len(manifest["frames"]) == 2
    for item in manifest["frames"]:
        fpath = run_dir / item["rel_path"]
        assert fpath.is_file()
        assert hashlib.sha256(fpath.read_bytes()).hexdigest() == item["sha256"]
        assert "?" not in item["url"]

    html_text = replay_html_path.read_text(encoding="utf-8")
    assert 'http-equiv="Content-Security-Policy"' in html_text
    assert "'unsafe-inline'" not in html_text
    assert not re.search(r"<script[^>]+src=", html_text, re.IGNORECASE)
    assert "</script><img" not in html_text
    assert "\\u003c/script\\u003e" in html_text
    assert ".innerHTML" not in html_text
    assert vault.verify_chain()["valid"] is True
