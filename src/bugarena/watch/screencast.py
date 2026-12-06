"""Bounded CDP screencast recorder and self-contained offline replay builder."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import re
import struct
import threading
import time
import zlib
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit, urlunsplit

from bugarena.core.atomic_io import atomic_write_json, atomic_write_text
from bugarena.core.redaction import redact_sensitive_value
from bugarena.truth import EvidenceVault
from bugarena.watch.dashboard.static_html import html_safe_json
from bugarena.watch.events import RunEventBus

if TYPE_CHECKING:
    from bugarena.browser.cdp import CDPClient

_UNREDACTED_SECRET_RE = re.compile(
    r"(?:Bearer\s+[A-Za-z0-9._\-]{8,}"
    r"|(?:sk|xai|ghp|gho|ghs)_[A-Za-z0-9_\-]{8,}"
    r"|(?:sk|xai)-[A-Za-z0-9_\-]{16,}"
    r"|whsec_[A-Za-z0-9_\-]{12,}"
    r"|xox[bpa]-[A-Za-z0-9_\-]{10,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{20,}"
    r"|eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})"
)

_SAFE_FRAME_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\.(?:jpg|jpeg|png)$")


def _is_uniform_png(data: bytes) -> bool:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return False
    pos = 8
    idat_parts: list[bytes] = []
    ihdr_body = b""
    while pos + 8 <= len(data):
        try:
            length = struct.unpack(">I", data[pos : pos + 4])[0]
        except struct.error:
            return False
        tag = data[pos + 4 : pos + 8]
        body_end = pos + 8 + length
        if body_end + 4 > len(data):
            return False
        if tag == b"IHDR":
            ihdr_body = data[pos + 8 : body_end]
        elif tag == b"IDAT":
            idat_parts.append(data[pos + 8 : body_end])
        elif tag == b"IEND":
            break
        pos = body_end + 4
    if len(ihdr_body) < 8 or not idat_parts:
        return False
    w, h = struct.unpack(">II", ihdr_body[:8])
    if w < 16 or h < 16:
        return False
    try:
        raw_pixels = zlib.decompress(b"".join(idat_parts))
    except zlib.error:
        return True
    if not raw_pixels:
        return True
    stride = max(1, len(raw_pixels) // 16384)
    sample = raw_pixels[::stride]
    return len(set(sample)) <= 4


def is_blank_frame(
    data: bytes,
    known_blank_hashes: set[str] | frozenset[str] = frozenset(),
) -> bool:
    """Return True when encoded frame bytes represent an empty, uniform, or known-blank image."""
    if len(data) < 64:
        return True
    digest = hashlib.sha256(data).hexdigest()
    if digest in known_blank_hashes:
        return True
    if _is_uniform_png(data):
        return True
    sample = data[24:min(len(data), 4096)]
    if len(set(sample)) <= 4:
        return True
    sos = data.find(b"\xff\xda")
    if sos != -1:
        eoi = data.rfind(b"\xff\xd9")
        scan = data[sos + 2 : eoi if eoi > sos + 2 else len(data)]
        if len(scan) < 48 or len(set(scan[:2048])) <= 4:
            return True
    return False


def _strip_query_url(raw_url: str) -> str:
    txt = str(raw_url or "").strip()
    if not txt:
        return ""
    try:
        parts = urlsplit(txt)
    except ValueError:
        return "[REDACTED_URL]"
    if parts.scheme in ("http", "https"):
        host = parts.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        netloc = f"{host}:{parts.port}" if parts.port is not None else host
        return urlunsplit((parts.scheme, netloc, parts.path, "", ""))
    return txt.split("?", 1)[0].split("#", 1)[0]


def sanitize_frame_metadata(
    *,
    url: str = "",
    title: str = "",
    extra: dict[str, Any] | None = None,
    registered_secrets: tuple[str, ...] = (),
) -> tuple[dict[str, Any], bool, str]:
    """Strip query strings, scrub registered secrets, and detect residual secret tokens."""
    patterns = [p for p in registered_secrets if p and len(p) >= 6]
    clean_url = redact_sensitive_value(
        _strip_query_url(url),
        sensitive_patterns=patterns,
        key_pattern=None,
    )
    clean_title = redact_sensitive_value(
        str(title or ""),
        sensitive_patterns=patterns,
        key_pattern=None,
    )
    clean_extra = redact_sensitive_value(
        {str(k): v for k, v in (extra or {}).items()},
        sensitive_patterns=patterns,
        key_pattern=None,
    )

    check_blob = "\n".join(
        [clean_url, clean_title, *(str(v) for v in clean_extra.values())]
    )
    if _UNREDACTED_SECRET_RE.search(check_blob):
        return (
            {"url": clean_url, "title": "[REDACTED_SECRET]", "extra": {}},
            True,
            "unredacted secret pattern in frame metadata",
        )
    return {"url": clean_url, "title": clean_title, "extra": clean_extra}, False, ""


class ScreencastRecorder:
    """Captures bounded JPEG screencast frames over CDP with secret/privacy suspension guards."""

    def __init__(
        self,
        *,
        cursor_name: str,
        browser: str,
        cdp: CDPClient,
        run_dir: Path | str,
        event_bus: RunEventBus | None = None,
        latest_frames: dict[str, str] | None = None,
        current_step_fn: Callable[[], str] | None = None,
        should_suspend_fn: Callable[[], tuple[bool, str]] | None = None,
        max_fps: float = 2.0,
        max_frames: int = 200,
        max_mb: float = 10.0,
        known_blank_hashes: set[str] | None = None,
    ):
        self.cursor_name = cursor_name
        self.browser = browser.lower()
        self.cdp = cdp
        self.run_dir = Path(run_dir).resolve()
        self.frames_dir = self.run_dir / "replay" / "frames"
        self.frames_dir.mkdir(parents=True, exist_ok=True)
        self.event_bus = event_bus
        self.latest_frames = latest_frames
        self._current_step_fn = current_step_fn
        self._should_suspend_fn = should_suspend_fn
        self.max_fps = max(0.2, float(max_fps))
        self.max_frames = max(1, int(max_frames))
        self.max_bytes = max(1024, int(float(max_mb) * 1024 * 1024))
        self.known_blank_hashes: set[str] = set(known_blank_hashes or ())

        self._lock = threading.Lock()
        self._running = False
        self._handler_registered = False
        self._last_accept_ts = 0.0
        self._total_bytes = 0
        self._reserved_frames = 0
        self._latest_seq = 0
        self._active_writes: set[asyncio.Task[Any]] = set()
        self.frames_dropped = 0
        self.dropped_reasons: dict[str, int] = {}
        self.recorded_frames: list[dict[str, Any]] = []
        self._cap_notified = False
        safe_browser = re.sub(r"[^a-z0-9_-]", "", self.browser) or "browser"
        existing_max = 0
        for p in self.frames_dir.glob(f"{safe_browser}_*.jpg"):
            m = re.match(rf"^{re.escape(safe_browser)}_(\d+)\.jpg$", p.name)
            if m:
                existing_max = max(existing_max, int(m.group(1)))
        self._seq_offset = existing_max

    async def start(self, *, quality: int = 60, max_width: int = 1280, max_height: int = 720) -> None:
        if self._running:
            return
        if not self._handler_registered:
            self.cdp.on_event("Page.screencastFrame", self._on_frame_event, store=False)
            self._handler_registered = True
        try:
            with contextlib.suppress(Exception):
                await self.cdp.send("Page.enable")
            await self.cdp.send(
                "Page.startScreencast",
                {
                    "format": "jpeg",
                    "quality": max(20, min(90, int(quality))),
                    "maxWidth": int(max_width),
                    "maxHeight": int(max_height),
                    "everyNthFrame": 1,
                },
            )
            self._running = True
        except Exception as exc:
            self._running = False
            if self.event_bus is not None:
                self.event_bus.emit(
                    "screencast_error",
                    cursor=self.cursor_name,
                    message=f"Page.startScreencast failed: {exc}",
                    data={"browser": self.browser, "error": str(exc)},
                )
            raise

    async def stop(self) -> None:
        if self._running:
            self._running = False
            with contextlib.suppress(Exception):
                await self.cdp.send("Page.stopScreencast")
        loop = asyncio.get_running_loop()
        with self._lock:
            pending = [t for t in self._active_writes if not t.done() and t.get_loop() is loop]
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

    def _record_drop(self, reason: str, *, emit: bool = False) -> None:
        self.frames_dropped += 1
        self.dropped_reasons[reason] = self.dropped_reasons.get(reason, 0) + 1
        if emit and self.event_bus is not None:
            self.event_bus.emit(
                "screencast_dropped",
                cursor=self.cursor_name,
                message=f"Screencast frame dropped ({reason})",
                data={
                    "browser": self.browser,
                    "reason": reason,
                    "frames_dropped": self.frames_dropped,
                },
            )

    async def _on_frame_event(self, params: dict[str, Any]) -> None:
        session_id = params.get("sessionId")
        if session_id is not None:
            try:
                await self.cdp.send("Page.screencastFrameAck", {"sessionId": session_id})
            except Exception as exc:  # noqa: BLE001
                if self.event_bus is not None:
                    self.event_bus.emit(
                        "screencast_error",
                        cursor=self.cursor_name,
                        message=f"Page.screencastFrameAck failed: {exc}",
                        data={"browser": self.browser, "error": str(exc)},
                    )
                return
        if not self._running:
            return

        if self._should_suspend_fn is not None:
            susp, reason = self._should_suspend_fn()
            if susp:
                with self._lock:
                    self._record_drop(f"suspended:{reason or 'sensitive'}", emit=False)
                return

        b64 = str(params.get("data") or "")
        if not b64:
            with self._lock:
                self._record_drop("empty_payload")
            return
        try:
            raw_bytes = base64.b64decode(b64, validate=False)
        except Exception:  # noqa: BLE001
            with self._lock:
                self._record_drop("invalid_base64")
            return

        if is_blank_frame(raw_bytes, self.known_blank_hashes):
            with self._lock:
                self._record_drop("blank_frame")
            return

        md = params.get("metadata") or {}
        reg_secrets = (
            self.event_bus.get_sensitive_patterns()
            if self.event_bus is not None and hasattr(self.event_bus, "get_sensitive_patterns")
            else ()
        )
        clean_meta, has_leak, leak_reason = sanitize_frame_metadata(
            url=str(md.get("url") or ""),
            title=str(md.get("title") or ""),
            registered_secrets=reg_secrets,
        )
        if has_leak:
            with self._lock:
                self._record_drop(leak_reason or "metadata_secret", emit=True)
            return

        now = time.monotonic()
        sha = hashlib.sha256(raw_bytes).hexdigest()
        frame_len = len(raw_bytes)
        with self._lock:
            min_interval = 1.0 / self.max_fps
            if self._last_accept_ts and (now - self._last_accept_ts) < min_interval:
                self._record_drop("fps_cap")
                return

            if self._reserved_frames >= self.max_frames:
                emit_now = not self._cap_notified
                self._cap_notified = True
                self._record_drop("max_frames", emit=emit_now)
                return

            if (self._total_bytes + frame_len) > self.max_bytes:
                emit_now = not self._cap_notified
                self._cap_notified = True
                self._record_drop("max_mb", emit=emit_now)
                return

            self._last_accept_ts = now
            self._reserved_frames += 1
            seq = self._seq_offset + self._reserved_frames
            safe_browser = re.sub(r"[^a-z0-9_-]", "", self.browser) or "browser"
            fname = f"{safe_browser}_{seq:04d}.jpg"
            fpath = self.frames_dir / fname
            self._total_bytes += frame_len
            step_id = self._current_step_fn() if self._current_step_fn else ""
            rec = {
                "seq": seq,
                "cursor": self.cursor_name,
                "browser": self.browser,
                "step_id": step_id,
                "url": clean_meta["url"],
                "title": clean_meta["title"],
                "rel_path": f"replay/frames/{fname}",
                "sha256": sha,
                "bytes": frame_len,
                "ts": datetime.now(UTC).isoformat(),
            }

        cur_task = asyncio.current_task()
        if cur_task is not None:
            with self._lock:
                self._active_writes.add(cur_task)
        try:
            await asyncio.to_thread(fpath.write_bytes, raw_bytes)
        except OSError as exc:
            with self._lock:
                self._total_bytes = max(0, self._total_bytes - frame_len)
                self._record_drop("write_error")
            if self.event_bus is not None:
                self.event_bus.emit(
                    "screencast_error",
                    cursor=self.cursor_name,
                    message=f"Failed to write screencast frame {fname}: {exc}",
                    data={"browser": self.browser, "error": str(exc)},
                )
            return
        finally:
            if cur_task is not None:
                with self._lock:
                    self._active_writes.discard(cur_task)

        with self._lock:
            self.recorded_frames.append(rec)
            self.recorded_frames.sort(key=lambda item: int(item["seq"]))
            if self.latest_frames is not None and seq >= self._latest_seq:
                self._latest_seq = seq
                self.latest_frames[self.cursor_name] = f"data:image/jpeg;base64,{b64}"


def _csp_sha256(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode("ascii") + "'"


_REPLAY_CSS = """
body{margin:0;background:#0b1120;color:#f3f4f6;font:13px system-ui,-apple-system,sans-serif;padding:16px}
.bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;background:#111827;border:1px solid #1f2937;border-radius:10px;padding:10px 14px;margin-bottom:12px}
button{background:#1e293b;color:#f3f4f6;border:1px solid #334155;border-radius:6px;padding:6px 10px;cursor:pointer}
.layout{display:grid;grid-template-columns:2fr 1fr;gap:12px}
.panel{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:12px}
img.stage{width:100%;max-height:70vh;object-fit:contain;background:#020617;border-radius:6px;display:block}
.ev{font:12px ui-monospace,monospace;padding:5px 0;border-bottom:1px solid #1f2937}
.muted{color:#9ca3af;font-size:12px}
input[type=range]{flex:1;min-width:180px}
""".strip()

_REPLAY_JS = """
const data = JSON.parse(document.getElementById("replay-data").textContent || "{}");
const frames = Array.isArray(data.frames) ? data.frames : [];
const events = Array.isArray(data.events) ? data.events : [];
const img = document.getElementById("stage");
const meta = document.getElementById("frame-meta");
const slider = document.getElementById("scrubber");
const logBox = document.getElementById("event-log");
const counter = document.getElementById("counter");
let idx = 0;
let timer = null;

function renderFrame(i) {
  if (!frames.length) {
    meta.textContent = "No replay frames recorded.";
    counter.textContent = "0 / 0";
    return;
  }
  idx = Math.max(0, Math.min(frames.length - 1, i));
  slider.value = String(idx);
  const f = frames[idx];
  if (typeof f.frame_src === "string" && /^frames\\/[A-Za-z0-9_.-]+$/.test(f.frame_src)) {
    img.src = f.frame_src;
  }
  meta.textContent = (f.cursor || "") + " | " + (f.step_id || "") + " | " + (f.url || "") + " | " + (f.ts || "");
  counter.textContent = (idx + 1) + " / " + frames.length;
}

function renderEvents() {
  logBox.replaceChildren();
  events.forEach((ev) => {
    const row = document.createElement("div");
    row.className = "ev";
    row.textContent = "[" + (ev.seq ?? "") + "] " + (ev.kind || "") + " " + (ev.cursor || "") + ": " + (ev.message || "");
    logBox.appendChild(row);
  });
}

slider.max = String(Math.max(0, frames.length - 1));
slider.addEventListener("input", () => renderFrame(Number(slider.value) || 0));
document.getElementById("btn-prev").addEventListener("click", () => renderFrame(idx - 1));
document.getElementById("btn-next").addEventListener("click", () => renderFrame(idx + 1));
document.getElementById("btn-play").addEventListener("click", () => {
  if (timer) { clearInterval(timer); timer = null; return; }
  timer = setInterval(() => {
    if (idx + 1 >= frames.length) { clearInterval(timer); timer = null; return; }
    renderFrame(idx + 1);
  }, 600);
});
renderFrame(0);
renderEvents();
""".strip()


def build_offline_replay(
    run_dir: Path | str,
    *,
    event_bus: RunEventBus | None = None,
    vault: EvidenceVault | None = None,
    recorders: Sequence[ScreencastRecorder] = (),
) -> dict[str, Any]:
    """Assemble replay/frames_manifest.json and standalone CSP-hardened replay/replay.html."""
    rdir = Path(run_dir).resolve()
    replay_dir = rdir / "replay"
    frames_dir = replay_dir / "frames"
    frames_dir.mkdir(parents=True, exist_ok=True)

    frames: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    total_dropped = 0
    dropped_reasons: dict[str, int] = {}

    for rec in recorders:
        total_dropped += rec.frames_dropped
        for k, v in rec.dropped_reasons.items():
            dropped_reasons[k] = dropped_reasons.get(k, 0) + v
        for item in rec.recorded_frames:
            rp = str(item.get("rel_path") or "")
            if rp and rp not in seen_paths and (rdir / rp).is_file():
                seen_paths.add(rp)
                copy_item = dict(item)
                copy_item["frame_src"] = "frames/" + Path(rp).name
                frames.append(copy_item)

    if not frames:
        for idx, jpg in enumerate(sorted(frames_dir.glob("*.jpg")), start=1):
            if not _SAFE_FRAME_NAME_RE.match(jpg.name):
                continue
            raw = jpg.read_bytes()
            frames.append(
                {
                    "seq": idx,
                    "cursor": "",
                    "browser": "",
                    "step_id": "",
                    "url": "",
                    "title": "",
                    "rel_path": f"replay/frames/{jpg.name}",
                    "frame_src": f"frames/{jpg.name}",
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                    "ts": "",
                }
            )

    manifest = {
        "schema": "bugarena.replay.v1",
        "generated_at": datetime.now(UTC).isoformat(),
        "total_frames": len(frames),
        "frames_dropped": total_dropped,
        "dropped_reasons": dropped_reasons,
        "frames": frames,
    }
    manifest_path = atomic_write_json(
        replay_dir / "frames_manifest.json",
        manifest,
        indent=2,
        prefix=".manifest_",
    )

    raw_events = (
        [ev.model_dump() for ev in event_bus.poll(since_seq=0)]
        if event_bus is not None
        else []
    )
    payload_json = html_safe_json({"frames": frames, "events": raw_events, "stats": manifest})
    style_hash = _csp_sha256(_REPLAY_CSS)
    script_hash = _csp_sha256(_REPLAY_JS)
    csp = (
        "default-src 'none'; "
        "img-src 'self' data:; "
        f"style-src {style_hash}; "
        f"script-src {script_hash}; "
        "connect-src 'none'; "
        "frame-ancestors 'none'"
    )
    replay_html = (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">"
        "<title>BugArena Watch Replay</title>"
        f"<style>{_REPLAY_CSS}</style></head><body>"
        "<div class='bar'>"
        "<strong>BugArena Offline Replay</strong>"
        "<button id='btn-prev'>Prev</button>"
        "<button id='btn-play'>Play / Pause</button>"
        "<button id='btn-next'>Next</button>"
        "<input id='scrubber' type='range' min='0' max='0' value='0'>"
        "<span id='counter' class='muted'>0 / 0</span>"
        "</div>"
        "<div class='layout'>"
        "<div class='panel'><img id='stage' class='stage' alt='Replay frame'><div id='frame-meta' class='muted'></div></div>"
        "<div class='panel'><strong>Run Events</strong><div id='event-log'></div></div>"
        "</div>"
        f"<script type='application/json' id='replay-data'>{payload_json}</script>"
        f"<script>{_REPLAY_JS}</script>"
        "</body></html>"
    )
    replay_html_path = atomic_write_text(
        replay_dir / "replay.html",
        replay_html,
        encoding="utf-8",
        newline="\n",
        prefix=".replay_",
    )

    if vault is not None:
        vault.record_artifact(
            manifest_path.read_text(encoding="utf-8"),
            ext=".json",
            tool_name="watch.replay_manifest",
            args_summary="replay/frames_manifest.json",
        )
        vault.record_artifact(
            replay_html,
            ext=".html",
            tool_name="watch.replay_html",
            args_summary="replay/replay.html",
        )

    return {
        "replay_dir": str(replay_dir),
        "frames_manifest": str(manifest_path),
        "replay_html": str(replay_html_path),
        "total_frames": len(frames),
        "frames_dropped": total_dropped,
    }
