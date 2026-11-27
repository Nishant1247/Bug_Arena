"""Hash-chained append-only RunEvent bus bridging transcripts, SSE dashboard, MCP narration, and replay."""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, ConfigDict, Field

from bugarena.truth.vault import scrub_evidence_text

if TYPE_CHECKING:
    from bugarena.truth.transcript import TranscriptLogger

_SENSITIVE_KEY_RE = re.compile(r"(token|secret|password|passwd|api_key|apikey|csrf|cookie|auth|code)", re.IGNORECASE)


def _canonical_event_hash(payload_without_hash: dict[str, Any]) -> str:
    encoded = json.dumps(payload_without_hash, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _scrub_text_and_patterns(
    text: str,
    *,
    base_dir: Path | str | None,
    sensitive_patterns: tuple[str, ...],
) -> str:
    scrubbed, _ = scrub_evidence_text(text, base_dir=base_dir)
    for pat in sensitive_patterns:
        if pat and len(pat) >= 6:
            scrubbed = scrubbed.replace(pat, "[REDACTED_SECRET]")
    return scrubbed


def _scrub_obj(
    obj: Any,
    *,
    base_dir: Path | str | None,
    sensitive_patterns: tuple[str, ...],
) -> Any:
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if isinstance(k, str) and _SENSITIVE_KEY_RE.search(k):
                out[k] = "[REDACTED]" if v else v
            else:
                out[k] = _scrub_obj(v, base_dir=base_dir, sensitive_patterns=sensitive_patterns)
        return out
    if isinstance(obj, (list, tuple)):
        return [_scrub_obj(item, base_dir=base_dir, sensitive_patterns=sensitive_patterns) for item in obj]
    if isinstance(obj, str):
        return _scrub_text_and_patterns(obj, base_dir=base_dir, sensitive_patterns=sensitive_patterns)
    return obj


class RunEvent(BaseModel):
    """Immutable hash-chained telemetry event in events/run_events.jsonl."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    seq: int = Field(ge=1)
    timestamp: str
    kind: str
    cursor: str = ""
    panel: str = ""
    step_id: str = ""
    message: str = ""
    data: dict[str, Any] = Field(default_factory=dict)
    user_assisted: bool = False
    prev_hash: str = "GENESIS"
    entry_hash: str = ""


class RunEventBus:
    """Thread-safe append-only RunEvent bus with SHA-256 chaining and async SSE fan-out."""

    def __init__(
        self,
        run_dir: Path | str,
        *,
        transcript: TranscriptLogger | None = None,
        sensitive_patterns: tuple[str, ...] = (),
    ):
        self.run_dir = Path(run_dir).resolve()
        self.events_path = self.run_dir / "events" / "run_events.jsonl"
        self.events_path.parent.mkdir(parents=True, exist_ok=True)
        self._transcript = transcript
        self._lock = threading.Lock()
        self._sensitive_patterns: list[str] = [p for p in sensitive_patterns if p]
        self._events: list[RunEvent] = []
        self._subscribers: list[tuple[asyncio.AbstractEventLoop | None, asyncio.Queue[RunEvent]]] = []
        self._last_progress_ts: dict[str, float] = {}
        self._load()

    def register_sensitive(self, *secrets_list: str) -> None:
        with self._lock:
            for item in secrets_list:
                if item and item not in self._sensitive_patterns:
                    self._sensitive_patterns.append(item)

    def get_sensitive_patterns(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._sensitive_patterns)

    def _load(self) -> None:
        if not self.events_path.is_file():
            return
        for raw_ln in self.events_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if raw_ln.strip():
                self._events.append(RunEvent.model_validate_json(raw_ln))

    def emit(
        self,
        kind: str,
        *,
        cursor: str = "",
        panel: str = "",
        step_id: str = "",
        message: str = "",
        data: dict[str, Any] | None = None,
        user_assisted: bool = False,
        mirror_transcript: bool = True,
    ) -> RunEvent:
        with self._lock:
            patterns = tuple(self._sensitive_patterns)
            clean_msg = _scrub_text_and_patterns(message, base_dir=self.run_dir, sensitive_patterns=patterns)
            clean_data = _scrub_obj(data or {}, base_dir=self.run_dir, sensitive_patterns=patterns)
            seq = len(self._events) + 1
            prev_hash = self._events[-1].entry_hash if self._events else "GENESIS"
            body: dict[str, Any] = {
                "seq": seq,
                "timestamp": datetime.now(UTC).isoformat(timespec="seconds"),
                "kind": kind,
                "cursor": cursor,
                "panel": panel,
                "step_id": step_id,
                "message": clean_msg,
                "data": clean_data,
                "user_assisted": bool(user_assisted),
                "prev_hash": prev_hash,
            }
            entry_hash = _canonical_event_hash(body)
            ev = RunEvent(**body, entry_hash=entry_hash)
            with self.events_path.open("a", encoding="utf-8") as fh:
                fh.write(ev.model_dump_json() + "\n")
            self._events.append(ev)
            subs = list(self._subscribers)

        if mirror_transcript and self._transcript is not None:
            self._transcript.log(
                agent=f"watch.{kind}",
                cursor=cursor or "[watch]",
                tool=f"event.{kind}",
                args={"step_id": step_id, "panel": panel, "message": clean_msg, "user_assisted": user_assisted},
                result_bytes=ev.model_dump_json(),
            )

        def _safe_put(target_q: asyncio.Queue[RunEvent], item: RunEvent) -> None:
            try:
                target_q.put_nowait(item)
            except asyncio.QueueFull:
                pass

        prune: list[asyncio.Queue[RunEvent]] = []
        for loop, q in subs:
            if loop is not None:
                if loop.is_closed():
                    prune.append(q)
                    continue
                try:
                    loop.call_soon_threadsafe(_safe_put, q, ev)
                except RuntimeError:
                    prune.append(q)
            else:
                _safe_put(q, ev)
        if prune:
            with self._lock:
                self._subscribers = [(lp, sub_q) for lp, sub_q in self._subscribers if sub_q not in prune]
        return ev

    def poll(self, *, since_seq: int = 0) -> list[RunEvent]:
        with self._lock:
            return [e for e in self._events if e.seq > since_seq]

    def verify_chain(self) -> dict[str, Any]:
        with self._lock:
            expected_prev = "GENESIS"
            errors: list[str] = []
            for idx, ev in enumerate(self._events, 1):
                if ev.seq != idx:
                    errors.append(f"Sequence mismatch at {idx}: got {ev.seq}")
                if ev.prev_hash != expected_prev:
                    errors.append(f"Chain break at seq {idx}")
                body = ev.model_dump()
                body.pop("entry_hash", None)
                if _canonical_event_hash(body) != ev.entry_hash:
                    errors.append(f"Hash mismatch at seq {idx}")
                expected_prev = ev.entry_hash
            return {"valid": not errors, "count": len(self._events), "errors": errors}

    def subscribe(self, loop: asyncio.AbstractEventLoop | None = None) -> asyncio.Queue[RunEvent]:
        q: asyncio.Queue[RunEvent] = asyncio.Queue(maxsize=500)
        with self._lock:
            self._subscribers.append((loop, q))
        return q

    def unsubscribe(self, q: asyncio.Queue[RunEvent]) -> None:
        with self._lock:
            self._subscribers = [(lp, sub_q) for lp, sub_q in self._subscribers if sub_q is not q]

    def should_emit_progress(self, cursor: str, *, min_interval_s: float = 1.0, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else now
        key = cursor or "_global"
        with self._lock:
            prev = self._last_progress_ts.get(key)
            if prev is not None and (ts - prev) < min_interval_s:
                return False
            self._last_progress_ts[key] = ts
            return True

    @staticmethod
    def format_progress_line(
        cursor: str,
        step_index: int,
        total_steps: int,
        panel: str,
        url: str,
    ) -> str:
        return f"{cursor} step {step_index}/{total_steps} {panel} collector on {url}"
