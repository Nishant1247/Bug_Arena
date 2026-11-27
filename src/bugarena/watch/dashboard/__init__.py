"""Local authenticated live Starlette/SSE Watch Mode dashboard."""

from bugarena.watch.dashboard.app import WatchDashboardServer
from bugarena.watch.dashboard.static_html import html_safe_json

__all__ = ["WatchDashboardServer", "html_safe_json"]
