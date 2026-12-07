"""Persistent per-(run_id, browser_name) live browser session manager.

Enforces the Watch Mode contract:
- Exactly one BrowserCursor may be live per (run_id, browser_name) at a time.
- Every launch uses a dedicated_profile directory scoped to run_id under run_dir.
- Cursors are closed ONLY by end_session(run_id) (or process exit), never by
  individual round or panel calls.
"""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bugarena.browser.cursor import BrowserCursor
from bugarena.core.filesystem import remove_readonly_tree
from bugarena.core.process import kill_process_tree
from bugarena.sandbox.security import validate_safe_path

if TYPE_CHECKING:
    from bugarena.browser.questionnaire import SessionManager


def _is_cursor_alive(cursor: BrowserCursor | None) -> bool:
    if cursor is None or cursor.cdp is None:
        return False
    proc = getattr(cursor, "_proc", None)
    return not (proc is not None and proc.poll() is not None)


def _delete_profile_tree(profile_dir: Path) -> None:
    """Delete a browser profile directory on disk, checking not path.exists() on Windows."""
    for _ in range(30):
        if not profile_dir.exists():
            return
        with contextlib.suppress(OSError):
            remove_readonly_tree(profile_dir)
        if not profile_dir.exists():
            return


class LiveSessionRegistry:
    """Thread-safe registry owning one persistent BrowserCursor per (run_id, browser_name)."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._cursors: dict[tuple[str, str], BrowserCursor] = {}
        self._profiles: dict[str, set[Path]] = {}

    def get_live_cursor(self, run_id: str, browser_name: str) -> BrowserCursor | None:
        key = (run_id, browser_name.strip().lower())
        with self._lock:
            cur = self._cursors.get(key)
            if _is_cursor_alive(cur):
                return cur
            if cur is not None:
                cur.cdp = None
                self._cursors.pop(key, None)
            return None

    def list_run_cursors(self, run_id: str) -> dict[str, BrowserCursor]:
        with self._lock:
            return {
                bname: cur
                for (rid, bname), cur in self._cursors.items()
                if rid == run_id and _is_cursor_alive(cur)
            }

    def profile_dir_for(self, run_id: str, browser_name: str, run_dir: Path | str) -> Path:
        clean_name = browser_name.strip().lower()
        root = Path(run_dir).resolve()
        return validate_safe_path(root, f"_browser_profiles/{clean_name}")

    async def get_or_launch(
        self,
        run_id: str,
        browser_name: str,
        *,
        executable: str,
        run_dir: Path | str,
        headless: bool = True,
        watch_mode: str | None = None,
        window_bounds: dict[str, int] | None = None,
        mediated_network: bool = False,
        timeout_seconds: float = 12.0,
        session_manager: SessionManager | None = None,
    ) -> BrowserCursor:
        """Return existing live cursor for (run_id, browser_name) or launch one with dedicated_profile."""
        clean_name = browser_name.strip().lower()
        existing = self.get_live_cursor(run_id, clean_name)
        if existing is not None:
            if session_manager is not None:
                session_manager.register_cursor(run_id, existing)
            return existing

        profile_dir = self.profile_dir_for(run_id, clean_name, run_dir)
        profile_dir.mkdir(parents=True, exist_ok=True)

        cursor = await BrowserCursor.launch(
            browser_name=clean_name,
            executable=executable,
            headless=headless,
            watch_mode=watch_mode,
            window_bounds=window_bounds,
            dedicated_profile=profile_dir,
            mediated_network=mediated_network,
            timeout_seconds=timeout_seconds,
        )
        with self._lock:
            # Guard against concurrent launch for the same key
            raced = self._cursors.get((run_id, clean_name))
            if _is_cursor_alive(raced):
                await cursor.close()
                if session_manager is not None:
                    session_manager.register_cursor(run_id, raced)  # type: ignore[arg-type]
                return raced  # type: ignore[return-value]
            self._cursors[(run_id, clean_name)] = cursor
            self._profiles.setdefault(run_id, set()).add(profile_dir)
            profiles_parent = profile_dir.parent
            if profiles_parent.name == "_browser_profiles":
                self._profiles[run_id].add(profiles_parent)

        if session_manager is not None:
            session_manager.register_cursor(run_id, cursor)
        return cursor

    async def end_session(
        self,
        run_id: str,
        *,
        session_manager: SessionManager | None = None,
    ) -> dict[str, Any]:
        """Close all live cursors for run_id, unregister from SessionManager, and delete profiles."""
        with self._lock:
            keys = [k for k in self._cursors if k[0] == run_id]
            cursors = [self._cursors.pop(k) for k in keys]
            profile_dirs = sorted(self._profiles.pop(run_id, set()), key=lambda p: len(p.parts), reverse=True)

        closed_names: list[str] = []
        for cur in cursors:
            pdir = getattr(cur, "profile_dir", None)
            if pdir is not None:
                profile_dirs.append(pdir)
            with contextlib.suppress(Exception):
                await cur.close()
            cur.cdp = None
            closed_names.append(cur.cursor_name)

        if session_manager is not None:
            session_manager.unregister_cursor(run_id)

        deleted_profiles: list[str] = []
        seen: set[Path] = set()
        for pdir in sorted(profile_dirs, key=lambda p: len(p.parts), reverse=True):
            resolved = pdir.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            for attempt in range(30):
                if not resolved.exists():
                    break
                with contextlib.suppress(OSError):
                    remove_readonly_tree(resolved)
                if not resolved.exists():
                    break
                if attempt < 29:
                    await asyncio.sleep(0.1)
            if not resolved.exists():
                deleted_profiles.append(str(resolved))

        return {
            "run_id": run_id,
            "closed_cursors": closed_names,
            "deleted_profiles": deleted_profiles,
        }

    def cleanup_all_sync(self) -> None:
        """Best-effort synchronous cleanup on process exit."""
        with self._lock:
            items = list(self._cursors.items())
            self._cursors.clear()
            all_profiles: list[Path] = []
            for pset in self._profiles.values():
                all_profiles.extend(pset)
            self._profiles.clear()

        for _key, cur in items:
            pdir = getattr(cur, "profile_dir", None)
            if pdir is not None:
                all_profiles.append(pdir)
            cur.cdp = None
            proc = getattr(cur, "_proc", None)
            if proc is not None:
                with contextlib.suppress(Exception):
                    kill_process_tree(proc)
                cur._proc = None

        for pdir in sorted(set(all_profiles), key=lambda p: len(p.parts), reverse=True):
            _delete_profile_tree(pdir)


_DEFAULT_REGISTRY = LiveSessionRegistry()
atexit.register(_DEFAULT_REGISTRY.cleanup_all_sync)


def get_live_cursor(run_id: str, browser_name: str) -> BrowserCursor | None:
    return _DEFAULT_REGISTRY.get_live_cursor(run_id, browser_name)


def list_run_cursors(run_id: str) -> dict[str, BrowserCursor]:
    return _DEFAULT_REGISTRY.list_run_cursors(run_id)


async def get_or_launch(
    run_id: str,
    browser_name: str,
    *,
    executable: str,
    run_dir: Path | str,
    headless: bool = True,
    watch_mode: str | None = None,
    window_bounds: dict[str, int] | None = None,
    mediated_network: bool = False,
    timeout_seconds: float = 12.0,
    session_manager: SessionManager | None = None,
) -> BrowserCursor:
    return await _DEFAULT_REGISTRY.get_or_launch(
        run_id,
        browser_name,
        executable=executable,
        run_dir=run_dir,
        headless=headless,
        watch_mode=watch_mode,
        window_bounds=window_bounds,
        mediated_network=mediated_network,
        timeout_seconds=timeout_seconds,
        session_manager=session_manager,
    )


async def end_session(
    run_id: str,
    *,
    session_manager: SessionManager | None = None,
) -> dict[str, Any]:
    return await _DEFAULT_REGISTRY.end_session(run_id, session_manager=session_manager)


__all__ = [
    "LiveSessionRegistry",
    "end_session",
    "get_live_cursor",
    "get_or_launch",
    "list_run_cursors",
]
