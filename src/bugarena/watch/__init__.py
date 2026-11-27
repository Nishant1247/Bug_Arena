"""BugArena Watch Mode package: visible windows, live control, input shield, dashboard, and replay."""

from bugarena.watch.control import ControlState, InteractionMode, PaceMode, RunController
from bugarena.watch.dashboard import WatchDashboardServer, html_safe_json
from bugarena.watch.events import RunEvent, RunEventBus
from bugarena.watch.focus import (
    enumerate_pid_windows,
    get_foreground_hwnd,
    get_monitors,
    has_display,
)
from bugarena.watch.plan import PlanStep, RunPlanManager, ScopeWideningError, StepState
from bugarena.watch.screencast import (
    ScreencastRecorder,
    build_offline_replay,
    is_blank_frame,
    sanitize_frame_metadata,
)
from bugarena.watch.shield import PageShield, install_page_shield
from bugarena.watch.windows import (
    ANTI_THROTTLE_FLAGS,
    apply_window_bounds,
    build_launch_args,
    compute_tile_bounds,
    inject_watch_chrome,
    is_window_minimized,
    remove_watch_chrome,
)

__all__ = [
    "ANTI_THROTTLE_FLAGS",
    "ControlState",
    "InteractionMode",
    "PaceMode",
    "PageShield",
    "PlanStep",
    "RunController",
    "RunEvent",
    "RunEventBus",
    "RunPlanManager",
    "ScopeWideningError",
    "ScreencastRecorder",
    "StepState",
    "WatchDashboardServer",
    "apply_window_bounds",
    "build_launch_args",
    "build_offline_replay",
    "compute_tile_bounds",
    "enumerate_pid_windows",
    "get_foreground_hwnd",
    "get_monitors",
    "has_display",
    "html_safe_json",
    "inject_watch_chrome",
    "install_page_shield",
    "is_blank_frame",
    "is_window_minimized",
    "remove_watch_chrome",
    "sanitize_frame_metadata",
]
