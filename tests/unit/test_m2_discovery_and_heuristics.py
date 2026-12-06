"""Unit tests for Milestone M2: discovery flow-sensitive existence guards, decoy suppression & hint ranking."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from bugarena.discovery.ecc_heuristics import DEFAULT_EXCLUDED_DIRS, detect_ecc_suspects
from bugarena.discovery.engine import EXCLUDED_DIR_PARTS, BugDiscoveryEngine


def test_existence_guard_is_order_target_and_control_flow_aware(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "guards.py").write_text(
        """
from pathlib import Path

def post_use_check(path: Path) -> str:
    txt = path.read_text(encoding="utf-8")
    if path.exists():
        return txt
    return ""

def unrelated_target_check(other: Path, target: Path) -> str:
    if other.exists():
        return target.read_text(encoding="utf-8")
    return ""

def unguarded_fallthrough(p: Path) -> str:
    if p.exists():
        return "cached"
    return p.read_text(encoding="utf-8")

def early_return_negated_guard(p: Path) -> str:
    if not p.exists():
        return ""
    return p.read_text(encoding="utf-8")

def assert_guarded(p: Path) -> str:
    assert p.exists()
    return p.read_text(encoding="utf-8")

def nested_does_not_inherit(p: Path) -> str:
    if p.exists():
        def inner(q: Path) -> str:
            return p.read_text(encoding="utf-8")
        return inner(p)
    return ""

def path_unwrap_guarded(x: str) -> str:
    if Path(x).exists():
        with open(x, "r", encoding="utf-8") as fh:
            return fh.read()
    return ""

def ternary_guarded(p: Path) -> str:
    return p.read_text(encoding="utf-8") if p.exists() else ""
""",
        encoding="utf-8",
    )

    suspects = detect_ecc_suspects(repo, max_candidates=25)
    gap_funcs = {s.function_name for s in suspects if s.bug_type == "ErrorHandlingGap"}

    assert "post_use_check" in gap_funcs
    assert "unrelated_target_check" in gap_funcs
    assert "unguarded_fallthrough" in gap_funcs
    assert "inner" in gap_funcs

    assert "early_return_negated_guard" not in gap_funcs
    assert "assert_guarded" not in gap_funcs
    assert "path_unwrap_guarded" not in gap_funcs
    assert "ternary_guarded" not in gap_funcs


def test_discovery_prunes_excluded_dirs_before_descent(tmp_path: Path) -> None:
    assert ".mypy_cache" in DEFAULT_EXCLUDED_DIRS
    assert EXCLUDED_DIR_PARTS == DEFAULT_EXCLUDED_DIRS

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / ".venv" / "deep_pkg").mkdir(parents=True)
    (repo / ".mypy_cache" / "3.11").mkdir(parents=True)
    (repo / "src" / "ok.py").write_text("def ok(x: int) -> int:\n    return x\n", encoding="utf-8")
    (repo / ".venv" / "deep_pkg" / "bad.py").write_text("def bad(x=[]):\n    return x\n", encoding="utf-8")
    (repo / ".mypy_cache" / "3.11" / "bad2.py").write_text("def bad2(x=[]):\n    return x\n", encoding="utf-8")

    visited: list[str] = []
    real_walk = os.walk

    def spy_walk(top, *args, **kwargs):
        for root, dirs, files in real_walk(top, *args, **kwargs):
            visited.append(Path(root).name)
            yield root, dirs, files

    with patch("bugarena.core.filesystem.os.walk", side_effect=spy_walk):
        assert detect_ecc_suspects(repo, max_candidates=10) == []
        engine = BugDiscoveryEngine(repo)
        spec = engine.discover_from_trace('  File "elsewhere/bad.py", line 1, in bad\nRuntimeError: x')
        assert list(spec.suspects) == []

    assert "deep_pkg" not in visited
    assert "3.11" not in visited


def test_external_missing_dependency_decoy_suppressed(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    # Untyped public function would normally trigger TypeContractIssue fallback
    (repo / "src" / "config.py").write_text(
        "import nonexistent_external_pkg_xyz as ext\n\ndef load(path):\n    return ext.read(path)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_repro.py").write_text("from config import load\n", encoding="utf-8")

    collection_err = (
        "ERROR collecting tests/test_repro.py\n"
        "src/config.py:1: in <module>\n"
        "    import nonexistent_external_pkg_xyz as ext\n"
        "E   ModuleNotFoundError: No module named 'nonexistent_external_pkg_xyz'\n"
    )
    engine = BugDiscoveryEngine(repo)
    spec = engine.discover_from_trace(collection_err, max_candidates=5)
    assert list(spec.suspects) == []

    # Missing internal repo module (or non-import error) still localizes
    internal_err = (
        "ERROR collecting tests/test_repro.py\n"
        "E   ModuleNotFoundError: No module named 'config'\n"
    )
    spec_internal = engine.discover_from_trace(internal_err, max_candidates=5)
    assert len(spec_internal.suspects) >= 1


def test_hint_reranks_matching_src_suspect_ahead_of_test_frame(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "paginate.py").write_text(
        "def alpha_other(n):\n    return n\n\ndef fetch_page_items(items, page):\n    return items[page:]\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_repro.py").write_text(
        "from paginate import fetch_page_items\n\ndef test_page():\n    assert fetch_page_items([1, 2], 1) == [1]\n",
        encoding="utf-8",
    )
    tb = (
        "Traceback (most recent call last):\n"
        '  File "tests/test_repro.py", line 4, in test_page\n'
        "    assert fetch_page_items([1, 2], 1) == [1]\n"
        "AssertionError: wrong page\n"
    )
    engine = BugDiscoveryEngine(repo)

    bare = engine.discover_from_trace(tb, hint=None, max_candidates=5)
    assert bare.suspects[0].file_path == "tests/test_repro.py"

    hinted = engine.discover_from_trace(
        tb, hint="wrong items returned by fetch_page_items", max_candidates=5
    )
    assert hinted.suspects[0].file_path == "src/paginate.py"
    assert hinted.suspects[0].function_name == "fetch_page_items"
