"""Site inspection orchestrator, annotated screenshot capture, and cross-browser diff."""

from __future__ import annotations

from bugarena.inspect.precision_observer import (
    _ACTION_PATH,
    _PRECISION_VIEWPORTS,
    _precision_snapshot,
    _precision_url_allowed,
    _PrecisionTransport,
    observe_precision_route,
)
from bugarena.inspect.site_runner import (
    _find_plan_step,
    _StopRunSignal,
    capture_screenshots,
    collect_cross_browser_diff,
    run_full_site_inspection,
)

__all__ = [
    "_ACTION_PATH",
    "_PRECISION_VIEWPORTS",
    "_PrecisionTransport",
    "_StopRunSignal",
    "_find_plan_step",
    "_precision_snapshot",
    "_precision_url_allowed",
    "capture_screenshots",
    "collect_cross_browser_diff",
    "observe_precision_route",
    "run_full_site_inspection",
]
