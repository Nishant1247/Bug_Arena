"""Visible non-intrusive Watch Mode window management, anti-throttling, tiling, and identity overlays."""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any

from bugarena.watch.focus import get_monitors

if TYPE_CHECKING:
    from bugarena.browser.cdp import CDPClient

_VALID_BROWSER_NAME_RE = re.compile(r"^[a-z0-9_-]{1,32}$")

_CURSOR_COLORS: dict[str, str] = {
    "chrome": "#1a73e8",
    "brave": "#fb542b",
    "helium": "#10b981",
}

ANTI_THROTTLE_FLAGS: tuple[str, ...] = (
    "--disable-background-timer-throttling",
    "--disable-renderer-backgrounding",
    "--disable-backgrounding-occluded-windows",
    "--disable-features=CalculateNativeWinOcclusion",
    "--disable-ipc-flooding-protection",
)

_LAYOUT_VALUES = frozenset({"tile_primary", "secondary", "cascade"})
_PREFS_LOCK = threading.Lock()


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def validate_browser_name(browser_name: str) -> str:
    clean = (browser_name or "").strip().lower()
    if not _VALID_BROWSER_NAME_RE.match(clean):
        raise ValueError(f"Invalid browser_name {browser_name!r}: must match ^[a-z0-9_-]{{1,32}}$")
    return clean


def load_layout_pref(*, prefs_path: Path | str = ".bugarena/user_prefs.json") -> str:
    path = Path(prefs_path)
    with _PREFS_LOCK:
        if path.is_file():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                val = str(raw.get("layout", "tile_primary")).strip().lower()
                if val in _LAYOUT_VALUES:
                    return val
            except (OSError, ValueError, TypeError):
                pass
    return "tile_primary"


def save_layout_pref(layout: str, *, prefs_path: Path | str = ".bugarena/user_prefs.json") -> str:
    clean = (layout or "tile_primary").strip().lower()
    if clean not in _LAYOUT_VALUES:
        raise ValueError(f"Unsupported layout {layout!r}; expected one of {sorted(_LAYOUT_VALUES)}")
    path = Path(prefs_path)
    with _PREFS_LOCK:
        data: dict[str, Any] = {}
        if path.is_file():
            try:
                loaded = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(loaded, dict):
                    raise TypeError("prefs root must be dict")
                data = loaded
            except (OSError, ValueError, TypeError):
                with contextlib.suppress(OSError):
                    path.with_suffix(".json.corrupt").write_bytes(path.read_bytes())
        data["layout"] = clean
        _atomic_write_json(path, data)
    return clean


def build_launch_args(
    *,
    profile_dir: Path,
    headless: bool,
    window_bounds: dict[str, int] | None = None,
    extra_anti_throttle_flags: tuple[str, ...] = ANTI_THROTTLE_FLAGS,
) -> list[str]:
    """Construct Chromium CLI launch flags for visible Watch Mode or explicit headless mode."""
    args = [
        f"--user-data-dir={profile_dir}",
        "--remote-debugging-port=0",
        "--remote-debugging-address=127.0.0.1",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-extensions",
        "--disable-sync",
    ]
    if headless:
        args.extend(["--disable-gpu", "--headless=new"])
    else:
        args.extend(extra_anti_throttle_flags)
        if window_bounds:
            args.append(f"--window-position={int(window_bounds['left'])},{int(window_bounds['top'])}")
            args.append(f"--window-size={int(window_bounds['width'])},{int(window_bounds['height'])}")
        else:
            args.extend(["--window-position=40,40", "--window-size=960,860"])
    args.append("about:blank")
    return args


def visible_startupinfo() -> Any:
    """Return Win32 STARTUPINFO with SW_SHOWNOACTIVATE so new windows avoid grabbing focus."""
    if os.name != "nt":
        return None
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 4  # SW_SHOWNOACTIVATE
    return si


def compute_tile_bounds(
    cursor_count: int,
    index: int,
    *,
    layout: str = "tile_primary",
    monitor_rects: list[dict[str, Any]] | None = None,
) -> dict[str, int]:
    """Compute non-minimized side-by-side or cascaded bounds on primary or secondary monitor."""
    mons = monitor_rects or get_monitors()
    clean_layout = (layout or "tile_primary").strip().lower()
    if clean_layout not in _LAYOUT_VALUES:
        clean_layout = "tile_primary"

    if clean_layout == "secondary" and len(mons) > 1:
        mon = mons[1]
    else:
        mon = next((m for m in mons if m.get("primary")), mons[0])

    left = int(mon["left"])
    top = int(mon["top"])
    mon_w = max(640, int(mon["right"]) - left)
    mon_h = max(480, int(mon["bottom"]) - top)

    total = max(1, cursor_count)
    idx = max(0, min(index, total - 1))
    if clean_layout == "cascade":
        w = max(560, int(mon_w * 0.65))
        h = max(420, int(mon_h * 0.72))
        offset = idx * 42
        return {"left": left + 30 + offset, "top": top + 30 + offset, "width": w, "height": h}

    slot_w = max(420, mon_w // total)
    return {
        "left": left + idx * slot_w,
        "top": top + 20,
        "width": min(slot_w, mon_w),
        "height": max(460, mon_h - 40),
    }


async def apply_window_bounds(
    cdp: CDPClient,
    bounds: dict[str, int],
    *,
    target_id: str | None = None,
) -> bool:
    """Reset windowState='normal' if needed and position Chromium window via Browser.setWindowBounds."""
    try:
        params: dict[str, Any] = {"targetId": target_id} if target_id else {}
        win_info = await cdp.send("Browser.getWindowForTarget", params)
        win_id = win_info.get("windowId")
        if win_id is None:
            return False
        cur_state = str((win_info.get("bounds") or {}).get("windowState", "normal"))
        if cur_state != "normal":
            await cdp.send("Browser.setWindowBounds", {"windowId": win_id, "bounds": {"windowState": "normal"}})
        await cdp.send(
            "Browser.setWindowBounds",
            {
                "windowId": win_id,
                "bounds": {
                    "left": int(bounds["left"]),
                    "top": int(bounds["top"]),
                    "width": int(bounds["width"]),
                    "height": int(bounds["height"]),
                    "windowState": "normal",
                },
            },
        )
        return True
    except Exception:  # noqa: BLE001
        return False


async def is_window_minimized(
    cdp: CDPClient,
    *,
    pid: int = 0,
    target_id: str | None = None,
) -> tuple[bool, str]:
    """Check Browser.getWindowForTarget windowState, document.visibilityState, and Win32 PID state."""
    from bugarena.watch.focus import is_pid_minimized

    if pid > 0 and is_pid_minimized(pid):
        return True, "minimized"
    win_state = "unknown"
    vis_state = "unknown"
    try:
        params: dict[str, Any] = {"targetId": target_id} if target_id else {}
        win_info = await cdp.send("Browser.getWindowForTarget", params)
        win_state = str((win_info.get("bounds") or {}).get("windowState", "normal")).lower()
    except Exception:  # noqa: BLE001
        win_state = "unavailable"
    try:
        ev = await cdp.send(
            "Runtime.evaluate",
            {"expression": "document.visibilityState", "returnByValue": True},
        )
        vis_state = str((ev.get("result") or {}).get("value", "visible")).lower()
    except Exception:  # noqa: BLE001
        vis_state = "unavailable"
    if win_state == "minimized" or vis_state == "hidden" or (win_state == "unavailable" and vis_state == "unavailable"):
        return True, (vis_state if vis_state in ("hidden", "unavailable") else win_state)
    return False, vis_state


async def inject_watch_chrome(
    cdp: CDPClient,
    *,
    cursor_name: str,
    browser_name: str,
    state: str = "RUNNING",
    step_label: str = "",
    interaction_mode: str = "view_only",
) -> None:
    """Inject [mcp_<browser>] title prefix, top identity banner, and distinct SVG favicon."""
    clean_browser = validate_browser_name(browser_name)
    color = _CURSOR_COLORS.get(clean_browser, "#7c3aed")
    banner_txt = f"BugArena · {clean_browser} · {state}"
    if step_label:
        banner_txt = f"{banner_txt} · {step_label}"
    banner_txt = f"{banner_txt} · {interaction_mode}"
    prefix = f"{cursor_name} "
    svg = (
        f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'>"
        f"<rect width='16' height='16' rx='3' fill='{color}'/>"
        f"<text x='8' y='12' font-size='10' text-anchor='middle' fill='#fff'>{clean_browser[0].upper()}</text>"
        f"</svg>"
    )
    js = (
        "(() => {"
        f"const pfx = {json.dumps(prefix)};"
        "if (document.title && !document.title.startsWith(pfx)) { document.title = pfx + document.title; }"
        "else if (!document.title) { document.title = pfx.trim(); }"
        "let link = document.getElementById('__bugarena_favicon');"
        "if (!link && document.head) {"
        "  link = document.createElement('link'); link.id = '__bugarena_favicon';"
        "  link.rel = 'icon'; document.head.appendChild(link);"
        "}"
        f"if (link) {{ link.href = {json.dumps('data:image/svg+xml;utf8,' + svg)}; }}"
        "let b = document.getElementById('__bugarena_watch_banner');"
        "if (!b && document.documentElement) {"
        "  b = document.createElement('div'); b.id = '__bugarena_watch_banner';"
        "  b.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:2147483646;"
        f"background:{color};color:#fff;font:600 12px/20px system-ui,monospace;padding:4px 12px;"
        "pointer-events:none;box-shadow:0 2px 6px rgba(0,0,0,0.28);letter-spacing:0.02em;';"
        "  document.documentElement.appendChild(b);"
        "}"
        f"if (b) {{ b.textContent = {json.dumps(banner_txt)}; }}"
        "})();"
    )
    with contextlib.suppress(Exception):
        await cdp.send("Runtime.evaluate", {"expression": js})


async def remove_watch_chrome(cdp: CDPClient) -> None:
    """Remove Watch Mode overlay banner/badge cleanly prior to evidence screenshots/DOM reads."""
    with contextlib.suppress(Exception):
        await cdp.send(
            "Runtime.evaluate",
            {
                "expression": (
                    "document.getElementById('__bugarena_watch_banner')?.remove();"
                    "document.getElementById('__bugarena_cursor_badge')?.remove();"
                )
            },
        )


async def open_background_window_target(cdp: CDPClient, *, url: str = "about:blank") -> str | None:
    """Create a dedicated CDP window with newWindow=True, background=True, returning targetId."""
    try:
        created = await cdp.send(
            "Target.createTarget",
            {"url": url, "newWindow": True, "background": True},
        )
        tid = created.get("targetId")
        return str(tid) if tid else None
    except Exception:  # noqa: BLE001
        return None
