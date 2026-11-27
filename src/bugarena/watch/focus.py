"""Read-only OS window and display inspection helpers (never injects OS input)."""

from __future__ import annotations

import os
from typing import Any


def has_display() -> bool:
    """Return True when an interactive graphical display is present."""
    if os.name == "nt":
        import ctypes

        try:
            user32 = ctypes.windll.user32
            return int(user32.GetSystemMetrics(0)) > 0 and int(user32.GetSystemMetrics(1)) > 0
        except OSError:
            return False
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def get_foreground_hwnd() -> int:
    """Return the current Win32 foreground window handle (0 on non-Windows)."""
    if os.name != "nt":
        return 0
    import ctypes

    return int(ctypes.windll.user32.GetForegroundWindow())


def get_monitors() -> list[dict[str, Any]]:
    """Return work-area bounds for attached monitors (primary first)."""
    if os.name != "nt":
        return [{"left": 0, "top": 0, "right": 1280, "bottom": 800, "primary": True}]
    import ctypes
    import ctypes.wintypes

    user32 = ctypes.windll.user32

    class _RECT(ctypes.Structure):
        _fields_ = [
            ("left", ctypes.c_long),
            ("top", ctypes.c_long),
            ("right", ctypes.c_long),
            ("bottom", ctypes.c_long),
        ]

    class _MONITORINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.wintypes.DWORD),
            ("rcMonitor", _RECT),
            ("rcWork", _RECT),
            ("dwFlags", ctypes.wintypes.DWORD),
        ]

    monitors: list[dict[str, Any]] = []
    cb_type = ctypes.WINFUNCTYPE(
        ctypes.c_bool,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(_RECT),
        ctypes.wintypes.LPARAM,
    )

    def _cb(hmon: int, _hdc: int, _lprc: Any, _data: int) -> bool:
        info = _MONITORINFO()
        info.cbSize = ctypes.sizeof(_MONITORINFO)
        if user32.GetMonitorInfoW(hmon, ctypes.byref(info)):
            r = info.rcWork
            monitors.append({
                "left": int(r.left),
                "top": int(r.top),
                "right": int(r.right),
                "bottom": int(r.bottom),
                "primary": bool(info.dwFlags & 1),
            })
        return True

    user32.EnumDisplayMonitors(0, 0, cb_type(_cb), 0)
    if not monitors:
        return [{"left": 0, "top": 0, "right": 1280, "bottom": 800, "primary": True}]
    monitors.sort(key=lambda m: (0 if m["primary"] else 1, m["left"], m["top"]))
    return monitors


def enumerate_pid_windows(pid: int) -> list[dict[str, Any]]:
    """Enumerate visible top-level OS windows owned by pid (strictly read-only)."""
    if os.name != "nt" or pid <= 0:
        return []
    import ctypes
    import ctypes.wintypes

    user32 = ctypes.windll.user32

    class _RECT(ctypes.Structure):
        _fields_ = [
            ("left", ctypes.c_long),
            ("top", ctypes.c_long),
            ("right", ctypes.c_long),
            ("bottom", ctypes.c_long),
        ]

    proc_type = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.wintypes.HWND, ctypes.wintypes.LPARAM)
    out: list[dict[str, Any]] = []

    def _cb(hwnd: int, _lparam: int) -> bool:
        if not user32.IsWindowVisible(hwnd):
            return True
        proc_id = ctypes.wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(proc_id))
        if int(proc_id.value) != pid:
            return True
        rect = _RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        ln = int(user32.GetWindowTextLengthW(hwnd))
        buf = ctypes.create_unicode_buffer(ln + 1)
        user32.GetWindowTextW(hwnd, buf, ln + 1)
        out.append({
            "hwnd": int(hwnd),
            "title": buf.value,
            "minimized": bool(user32.IsIconic(hwnd)),
            "width": int(rect.right - rect.left),
            "height": int(rect.bottom - rect.top),
            "left": int(rect.left),
            "top": int(rect.top),
        })
        return True

    user32.EnumWindows(proc_type(_cb), 0)
    return out


def is_pid_minimized(pid: int) -> bool:
    """Return True if a titled visible window for pid exists and all such windows are minimized."""
    titled = [w for w in enumerate_pid_windows(pid) if w["title"]]
    return bool(titled) and all(w["minimized"] for w in titled)


def is_window_visible_on_screen(pid: int) -> bool:
    """Return True when pid owns at least one non-minimized titled window."""
    titled = [w for w in enumerate_pid_windows(pid) if w["title"]]
    return any(not w["minimized"] and w["width"] > 0 and w["height"] > 0 for w in titled)
