"""CDP DevTools collectors covering all 14 Section 10 inspection areas cleanly."""

from __future__ import annotations

import httpx

from bugarena.inspect.collector_common import (
    _SENSITIVE_HEADER_KEYS,
    _clean_str,
    _extract_eval_value,
    _finding,
    _packet_dict,
    _same_origin,
    _scrub_headers,
    enable_base_domains,
)
from bugarena.inspect.dom_collectors import (
    collect_content_consistency,
    collect_elements,
    collect_keyboard_a11y,
)
from bugarena.inspect.perf_interaction_collectors import (
    collect_interaction_and_memory,
    collect_performance_rendering_sensors,
    exercise_precision_controls,
)
from bugarena.inspect.telemetry_collectors import (
    collect_application,
    collect_console_and_issues,
    collect_network_and_security,
    collect_robots_and_sitemap,
    collect_sources,
    compute_lighthouse_style_scores,
)

__all__ = [
    "_SENSITIVE_HEADER_KEYS",
    "_clean_str",
    "_extract_eval_value",
    "_finding",
    "_packet_dict",
    "_same_origin",
    "_scrub_headers",
    "collect_application",
    "collect_console_and_issues",
    "collect_content_consistency",
    "collect_elements",
    "collect_interaction_and_memory",
    "collect_keyboard_a11y",
    "collect_network_and_security",
    "collect_performance_rendering_sensors",
    "collect_robots_and_sitemap",
    "collect_sources",
    "compute_lighthouse_style_scores",
    "enable_base_domains",
    "exercise_precision_controls",
    "httpx",
]
