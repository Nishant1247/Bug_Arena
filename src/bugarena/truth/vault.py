"""SHA-256 hash-chained EvidenceVault with automatic PII, cookie, and secret redaction."""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict

from bugarena.core.atomic_io import (
    atomic_write_bytes,
    atomic_write_json,
    atomic_write_text,
)
from bugarena.core.hashing import canonical_json_hash
from bugarena.core.redaction import scrub_evidence_text
from bugarena.sandbox.security import (
    SecurityViolationError,
    validate_safe_path,
)

_VAULT_LOCKS_GUARD = threading.Lock()
_VAULT_LOCKS: dict[Path, threading.RLock] = {}


def _get_vault_lock(manifest_path: Path) -> threading.RLock:
    resolved = manifest_path.resolve()
    with _VAULT_LOCKS_GUARD:
        lock = _VAULT_LOCKS.get(resolved)
        if lock is None:
            lock = threading.RLock()
            _VAULT_LOCKS[resolved] = lock
        return lock


def _canonical_entry_hash(payload_without_hash: dict[str, Any]) -> str:
    return canonical_json_hash(payload_without_hash)


class EvidenceEntry(BaseModel):
    """Immutable hash-chained entry stored in evidence/manifest.jsonl."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    evidence_id: str
    sha256: str
    tool_name: str
    args_summary: str
    timestamp: str
    prev_hash: str
    entry_hash: str
    rel_path: str
    byte_size: int
    mime_type: str = "text/plain"


class EvidenceVault:
    """Append-only artifact vault enforcing SHA-256 hash chaining and evidence scrubbing."""

    def __init__(self, run_dir: Path | str):
        self.run_dir = Path(run_dir).resolve()
        self.evidence_dir = self.run_dir / "evidence"
        self.raw_dir = self.evidence_dir / "raw"
        self.manifest_path = self.evidence_dir / "manifest.jsonl"
        self.redactions_path = self.evidence_dir / "redactions.json"
        self._lock = threading.RLock()
        self._path_lock = _get_vault_lock(self.manifest_path)
        self._entries_cache: list[EvidenceEntry] = []
        self._index_cache: dict[str, EvidenceEntry] = {}
        self._manifest_offset: int = 0
        self._manifest_stat: tuple[int, int] | None = None
        self._redactions_cache: list[dict[str, str]] | None = None
        self._redactions_stat: tuple[int, int] | None = None
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        with self._lock, self._path_lock:
            if not self.redactions_path.exists():
                atomic_write_text(self.redactions_path, "[]", prefix=".red_")

    def _sync_manifest_locked(self) -> None:
        if not self.manifest_path.is_file():
            self._entries_cache = []
            self._index_cache = {}
            self._manifest_offset = 0
            self._manifest_stat = None
            return

        st = self.manifest_path.stat()
        cur_stat = (st.st_size, st.st_mtime_ns)
        if self._manifest_stat == cur_stat:
            return

        if self._manifest_stat is not None and st.st_size > self._manifest_offset:
            try:
                with self.manifest_path.open("rb") as fh:
                    fh.seek(self._manifest_offset)
                    tail_bytes = fh.read()
                tail_entries: list[EvidenceEntry] = []
                for ln in tail_bytes.decode("utf-8").splitlines():
                    if ln.strip():
                        tail_entries.append(EvidenceEntry.model_validate_json(ln))
                if not any(ent.evidence_id in self._index_cache for ent in tail_entries):
                    for ent in tail_entries:
                        self._entries_cache.append(ent)
                        self._index_cache[ent.evidence_id] = ent
                    self._manifest_offset += len(tail_bytes)
                    self._manifest_stat = cur_stat
                    return
            except (OSError, UnicodeDecodeError, ValueError):
                pass

        raw_bytes = self.manifest_path.read_bytes()
        entries: list[EvidenceEntry] = []
        index: dict[str, EvidenceEntry] = {}
        for ln in raw_bytes.decode("utf-8").splitlines():
            if ln.strip():
                ent = EvidenceEntry.model_validate_json(ln)
                entries.append(ent)
                index[ent.evidence_id] = ent
        self._entries_cache = entries
        self._index_cache = index
        self._manifest_offset = len(raw_bytes)
        self._manifest_stat = cur_stat

    def entries(self) -> list[EvidenceEntry]:
        """Load all recorded manifest entries in chronological order."""
        with self._lock, self._path_lock:
            self._sync_manifest_locked()
            return list(self._entries_cache)

    def get(self, evidence_id: str) -> EvidenceEntry | None:
        """Lookup one evidence entry by ID."""
        with self._lock, self._path_lock:
            self._sync_manifest_locked()
            return self._index_cache.get(evidence_id)

    def record_artifact(
        self,
        data: bytes | str,
        *,
        ext: str = ".txt",
        tool_name: str,
        args_summary: str = "",
        mime_type: str = "text/plain",
        is_binary: bool = False,
        base_dir: Path | str | None = None,
    ) -> EvidenceEntry:
        """Scrub text artifacts if non-binary, write under evidence/raw/, and append manifest entry."""
        with self._lock, self._path_lock:
            self._sync_manifest_locked()
            next_num = len(self._entries_cache) + 1
            ev_id = f"EV-{next_num:04d}"
            safe_ext = ext if ext.startswith(".") else f".{ext}"
            rel_path = f"evidence/raw/{ev_id}{safe_ext}"
            target = validate_safe_path(self.run_dir, rel_path)
            target.parent.mkdir(parents=True, exist_ok=True)

            redactions: list[dict[str, str]] = []
            if is_binary or safe_ext.lower() in (".png", ".jpg", ".jpeg", ".webp", ".pdf"):
                raw_bytes = data.encode("utf-8") if isinstance(data, str) else bytes(data)
            else:
                raw_text = data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data
                scrubbed_text, redactions = scrub_evidence_text(raw_text, base_dir=base_dir)
                raw_bytes = scrubbed_text.encode("utf-8")

            atomic_write_bytes(target, raw_bytes, prefix=f".{ev_id}_")
            if redactions:
                self._append_redactions_locked(ev_id, redactions)
            file_sha = hashlib.sha256(raw_bytes).hexdigest()
            prev_hash = self._entries_cache[-1].entry_hash if self._entries_cache else "GENESIS"
            ts = datetime.now(UTC).isoformat(timespec="seconds")

            body: dict[str, Any] = {
                "evidence_id": ev_id,
                "sha256": file_sha,
                "tool_name": tool_name,
                "args_summary": scrub_evidence_text(args_summary, base_dir=base_dir)[0][:240],
                "timestamp": ts,
                "prev_hash": prev_hash,
                "rel_path": rel_path,
                "byte_size": len(raw_bytes),
                "mime_type": mime_type,
            }
            entry_hash = _canonical_entry_hash(body)
            entry = EvidenceEntry(**body, entry_hash=entry_hash)

            with self.manifest_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(entry.model_dump_json() + "\n")
                fh.flush()

            st = self.manifest_path.stat()
            self._entries_cache.append(entry)
            self._index_cache[entry.evidence_id] = entry
            self._manifest_offset = st.st_size
            self._manifest_stat = (st.st_size, st.st_mtime_ns)
            return entry

    def _append_redactions_locked(self, evidence_id: str, redactions: list[dict[str, str]]) -> None:
        if self.redactions_path.is_file():
            st = self.redactions_path.stat()
            cur_stat = (st.st_size, st.st_mtime_ns)
            if self._redactions_cache is None or self._redactions_stat != cur_stat:
                loaded = json.loads(self.redactions_path.read_text(encoding="utf-8"))
                self._redactions_cache = list(loaded) if isinstance(loaded, list) else []
        else:
            self._redactions_cache = []

        ts = datetime.now(UTC).isoformat(timespec="seconds")
        for r in redactions:
            self._redactions_cache.append({"evidence_id": evidence_id, "timestamp": ts, **r})
        atomic_write_json(self.redactions_path, self._redactions_cache, indent=2, prefix=".red_")
        st_after = self.redactions_path.stat()
        self._redactions_stat = (st_after.st_size, st_after.st_mtime_ns)

    def _append_redactions(self, evidence_id: str, redactions: list[dict[str, str]]) -> None:
        with self._lock, self._path_lock:
            self._append_redactions_locked(evidence_id, redactions)

    def read_artifact_text(self, evidence_id: str) -> str | None:
        """Read UTF-8 text of a non-binary artifact stored in the vault."""
        with self._lock, self._path_lock:
            self._sync_manifest_locked()
            entry = self._index_cache.get(evidence_id)
            if entry is None:
                return None
            path = validate_safe_path(self.run_dir, entry.rel_path)
            if not path.is_file():
                return None
            return path.read_text(encoding="utf-8", errors="replace")

    def verify_chain(self) -> dict[str, Any]:
        """Verify prev_hash linkage, entry_hash integrity, and on-disk SHA-256 of every artifact."""
        with self._lock, self._path_lock:
            errors: list[str] = []
            if not self.manifest_path.is_file():
                return {"valid": True, "entries_checked": 0, "errors": []}

            raw_lines = self.manifest_path.read_text(encoding="utf-8").splitlines()
            expected_prev = "GENESIS"
            checked = 0
            for idx, line in enumerate(raw_lines, 1):
                if not line.strip():
                    continue
                try:
                    entry = EvidenceEntry.model_validate_json(line)
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"Line {idx}: invalid manifest JSON ({exc})")
                    continue
                checked += 1
                if entry.prev_hash != expected_prev:
                    errors.append(
                        f"{entry.evidence_id}: prev_hash mismatch (expected {expected_prev}, got {entry.prev_hash})"
                    )
                body = entry.model_dump()
                recorded_entry_hash = body.pop("entry_hash")
                if _canonical_entry_hash(body) != recorded_entry_hash:
                    errors.append(f"{entry.evidence_id}: entry_hash mismatch (manifest row edited)")

                try:
                    artifact_path = validate_safe_path(self.run_dir, entry.rel_path)
                except (SecurityViolationError, ValueError) as exc:
                    errors.append(f"{entry.evidence_id}: unsafe artifact path {entry.rel_path!r} ({exc})")
                    expected_prev = entry.entry_hash
                    continue
                if not artifact_path.is_file():
                    errors.append(f"{entry.evidence_id}: missing artifact {entry.rel_path}")
                else:
                    actual_sha = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
                    if actual_sha != entry.sha256:
                        errors.append(
                            f"{entry.evidence_id}: artifact SHA-256 mismatch (expected {entry.sha256}, got {actual_sha})"
                        )
                expected_prev = entry.entry_hash

            return {"valid": len(errors) == 0, "entries_checked": checked, "errors": errors}
