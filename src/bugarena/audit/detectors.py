"""Grounded offline specialist detectors for BugArena's 10 audit sweep roles.

Each role runs strictly read-only against repo_path using only its allowed grounding tools
(no .env reads, no paid API calls, no reading prior audit reports). Each emitted FindingDraft
carries exact observed line numbers and a self-contained temp-sandbox probe_script so an
independent verifier agent can confirm or dismiss it empirically.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from bugarena.audit.contract_detectors import _detect_dispatcher_and_models
from bugarena.audit.draft_factory import _draft, _find_line, _read_rel, _resolve_server_tool
from bugarena.audit.failure_detectors import (
    _detect_ecc_error_handling,
    _detect_silent_failures,
)
from bugarena.audit.ledger import FindingDraft
from bugarena.audit.logic_detectors import _detect_code_logic
from bugarena.audit.quality_detectors import _detect_perf_python_docs_tests
from bugarena.audit.security_detectors import _detect_security

ROLE_DETECTORS: dict[str, Callable[[Path, tuple[str, ...], str], list[FindingDraft]]] = {
    "security-reviewer": _detect_security,
    "code-reviewer": _detect_code_logic,
    "silent-failure-hunter": _detect_silent_failures,
    "ecc-error-handling-reviewer": _detect_ecc_error_handling,
    "type-design-analyzer": _detect_dispatcher_and_models,
    "performance-optimizer": _detect_perf_python_docs_tests,
    "python-reviewer": _detect_perf_python_docs_tests,
    "comment-analyzer": _detect_perf_python_docs_tests,
    "pr-test-analyzer": _detect_perf_python_docs_tests,
    "architect": _detect_perf_python_docs_tests,
}


def run_offline_detector(
    role_name: str,
    repo_path: Path | str,
    allowed_tools: tuple[str, ...],
) -> list[FindingDraft]:
    """Run deterministic grounded analysis for one specialist role on repo_path."""
    fn = ROLE_DETECTORS.get(role_name)
    if fn is None:
        return []
    return fn(Path(repo_path).resolve(), allowed_tools, role_name)


__all__ = [
    "ROLE_DETECTORS",
    "_detect_code_logic",
    "_detect_dispatcher_and_models",
    "_detect_ecc_error_handling",
    "_detect_perf_python_docs_tests",
    "_detect_security",
    "_detect_silent_failures",
    "_draft",
    "_find_line",
    "_read_rel",
    "_resolve_server_tool",
    "run_offline_detector",
]
