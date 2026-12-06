"""Regression tests for Milestone M2: audit/detectors.py fixes, 6-submodule split & M3 resilience."""

from __future__ import annotations

import time
from pathlib import Path
from unittest.mock import patch

from bugarena.agents.registry import AGENT_TOOL_MAP, SWEEP_ROLES
from bugarena.audit import detectors
from bugarena.audit.detectors import (
    ROLE_DETECTORS,
    _detect_code_logic,
    _detect_dispatcher_and_models,
    _detect_ecc_error_handling,
    _detect_perf_python_docs_tests,
    _detect_security,
    _detect_silent_failures,
    _draft,
    _find_line,
    _read_rel,
    _resolve_server_tool,
    run_offline_detector,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_detectors_facade_exports_and_10_role_parity() -> None:
    assert set(ROLE_DETECTORS) == set(SWEEP_ROLES)
    assert len(ROLE_DETECTORS) == 10
    assert "ecc-error-handling-reviewer" in ROLE_DETECTORS
    for sym in (
        _detect_code_logic,
        _detect_dispatcher_and_models,
        _detect_ecc_error_handling,
        _detect_perf_python_docs_tests,
        _detect_security,
        _detect_silent_failures,
        _draft,
        _find_line,
        _read_rel,
        _resolve_server_tool,
    ):
        assert callable(sym)
    assert hasattr(detectors, "run_offline_detector")


def test_full_10_role_offline_sweep_zero_findings_and_fast() -> None:
    t0 = time.perf_counter()
    counts = {
        role: len(run_offline_detector(role, REPO_ROOT, AGENT_TOOL_MAP[role]))
        for role in SWEEP_ROLES
    }
    elapsed = time.perf_counter() - t0
    assert all(cnt == 0 for cnt in counts.values()), f"Unexpected findings: {counts}"
    assert elapsed < 12.0


def test_pr_test_analyzer_skips_45s_pytest_run() -> None:
    with patch("bugarena.audit.quality_detectors.execute_grounding_tool") as spy:
        t0 = time.perf_counter()
        out = run_offline_detector("pr-test-analyzer", REPO_ROOT, AGENT_TOOL_MAP["pr-test-analyzer"])
        elapsed = time.perf_counter() - t0
    assert out == []
    assert elapsed < 1.0
    assert not spy.called


def test_security_reviewer_inspects_core_redaction_and_detects_regressions(tmp_path: Path) -> None:
    # Clean repo with core/redaction.py -> 0 findings for item 7
    (tmp_path / "src" / "bugarena" / "sandbox").mkdir(parents=True)
    (tmp_path / "src" / "bugarena" / "core").mkdir(parents=True)
    (tmp_path / "src" / "bugarena" / "sandbox" / "security.py").write_text(
        'def validate_safe_path(b, t):\n    if "\\x00" in t: raise ValueError()\n',
        encoding="utf-8",
    )
    (tmp_path / "src" / "bugarena" / "core" / "redaction.py").write_text(
        'import re\ndef scrub_sensitive_data(text):\n    return re.sub(r"[a-zA-Z]:[/\\\\]Users", "", text)\n',
        encoding="utf-8",
    )
    findings = run_offline_detector("security-reviewer", tmp_path, ("grep", "probe_run"))
    assert not any("scrub_sensitive_data" in f.title for f in findings)

    # Regressed core/redaction.py without slash regex -> flagged
    (tmp_path / "src" / "bugarena" / "core" / "redaction.py").write_text(
        "def scrub_sensitive_data(text):\n    return text\n",
        encoding="utf-8",
    )
    findings_bad = run_offline_detector("security-reviewer", tmp_path, ("grep", "probe_run"))
    assert any("scrub_sensitive_data" in f.title for f in findings_bad)


def test_comment_analyzer_non_tautological_tool_doc_check(tmp_path: Path) -> None:
    (tmp_path / "src" / "bugarena").mkdir(parents=True)
    (tmp_path / "src" / "bugarena" / "server.py").write_text(
        "@mcp.tool(description='d')\ndef bug_detect(): pass\n"
        "@mcp.tool(description='d')\ndef generate_bug_report(): pass\n",
        encoding="utf-8",
    )
    # Present bug_detect + missing generate_bug_report MUST be flagged
    (tmp_path / "README.md").write_text("Use `bug_detect` here.\n", encoding="utf-8")
    findings = run_offline_detector("comment-analyzer", tmp_path, ("grep",))
    assert any("README.md" in f.title for f in findings)

    # All tools documented -> 0 README findings
    (tmp_path / "README.md").write_text(
        "Use `bug_detect` and `generate_bug_report`.\n", encoding="utf-8"
    )
    findings_ok = run_offline_detector("comment-analyzer", tmp_path, ("grep",))
    assert not any("README.md" in f.title for f in findings_ok)


def test_ast_resolver_handles_m3_server_delegation(tmp_path: Path) -> None:
    (tmp_path / "src" / "bugarena" / "server_handlers").mkdir(parents=True)
    (tmp_path / "src" / "bugarena" / "server_handlers" / "repair.py").write_text(
        "def run_eval_impl(repo_path, tid, tf, tc):\n"
        "    return validate_red_baseline(repo_path, tf, tc)\n"
        "def run_tourn_impl(repo_path, tf, raw):\n"
        "    return TournamentRunner()\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "bugarena" / "server.py").write_text(
        "from bugarena.server_handlers.repair import run_eval_impl, run_tourn_impl\n\n"
        "@mcp.tool(description='eval')\n"
        "def evaluate_patches(repo_path, tournament_id, repro_test_file, repro_code):\n"
        "    return run_eval_impl(repo_path, tournament_id, repro_test_file, repro_code)\n\n"
        "@mcp.tool(description='tourn')\n"
        "def agent_fix_tournament(repo_path, repro_test_file, candidate_patches_raw, auto_generate=False):\n"
        "    return run_tourn_impl(repo_path, repro_test_file, candidate_patches_raw)\n",
        encoding="utf-8",
    )
    sec_findings = run_offline_detector("security-reviewer", tmp_path, ("grep", "probe_run"))
    arch_findings = run_offline_detector("architect", tmp_path, ("git_ls", "grep"))
    assert not any("evaluate_patches" in f.title for f in sec_findings)
    assert not any("TournamentRunner" in f.title for f in arch_findings)


def test_ecc_error_handling_reviewer_detects_bare_except_and_sync_bug(tmp_path: Path) -> None:
    (tmp_path / "src" / "bugarena" / "inspect").mkdir(parents=True)
    (tmp_path / "src" / "bugarena" / "inspect" / "sync.py").write_text(
        "class AuditApiSync:\n"
        "    def _request(self, method, path, data=None, *, screenshot=b''):\n"
        "        body = self._clean(data)\n"
        "        if screenshot:\n"
        "            body['screenshot_base64'] = 'x'\n",
        encoding="utf-8",
    )
    (tmp_path / "src" / "bugarena" / "mod.py").write_text(
        "def f():\n    try:\n        return 1\n    except:\n        return 0\n",
        encoding="utf-8",
    )
    findings = run_offline_detector(
        "ecc-error-handling-reviewer", tmp_path, ("ast_scan", "grep", "probe_run")
    )
    titles = [f.title for f in findings]
    assert any("Bare except:" in t for t in titles)
    assert any("AuditApiSync._request" in t for t in titles)


def test_no_hardcoded_developer_strings_in_audit_package() -> None:
    audit_dir = REPO_ROOT / "src" / "bugarena" / "audit"
    for py_file in sorted(audit_dir.glob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        assert "nisha" not in text.lower(), f"Hardcoded username in {py_file.name}"
        assert "bug-report ECC" not in text, f"Scratch path literal in {py_file.name}"
        assert '"bug_report"' not in text, f"Scratch path literal in {py_file.name}"
