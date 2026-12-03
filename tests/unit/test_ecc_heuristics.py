"""Unit tests for static ECC bug-detection heuristics and engine integration."""

from bugarena.discovery.ecc_heuristics import detect_ecc_suspects
from bugarena.discovery.engine import BugDiscoveryEngine


def test_ecc_detects_silent_failures_and_ignores_logged_or_raised(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "handlers.py").write_text(
        """
import logging

logger = logging.getLogger(__name__)

def bare_swallow(x: int) -> int:
    try:
        return 10 // x
    except:
        return 0

def pass_swallow(x: int) -> None:
    try:
        10 // x
    except Exception:
        pass

def logged_ok(x: int) -> int:
    try:
        return 10 // x
    except ZeroDivisionError as exc:
        logger.exception("failed: %s", exc)
        return 0

def reraised_ok(x: int) -> int:
    try:
        return 10 // x
    except ZeroDivisionError:
        raise
""",
        encoding="utf-8",
    )

    suspects = detect_ecc_suspects(repo, max_candidates=10)
    silent = [s for s in suspects if s.bug_type == "SilentFailure"]
    funcs = {s.function_name for s in silent}
    assert funcs == {"bare_swallow", "pass_swallow"}


def test_ecc_detects_error_handling_gaps(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "io_ops.py").write_text(
        """
import json
import subprocess
from pathlib import Path

def risky_json(raw: str) -> dict:
    return json.loads(raw)

def risky_subproc(cmd: list[str]) -> int:
    res = subprocess.run(cmd)
    return res.returncode

def safe_read(path: Path) -> str:
    if path.exists():
        return path.read_text(encoding="utf-8")
    return ""

def safe_json(raw: str) -> dict:
    try:
        return json.loads(raw)
    except ValueError:
        raise
""",
        encoding="utf-8",
    )

    suspects = detect_ecc_suspects(repo, max_candidates=10)
    gaps = [s for s in suspects if s.bug_type == "ErrorHandlingGap"]
    funcs = {s.function_name for s in gaps}
    assert "risky_json" in funcs
    assert "risky_subproc" in funcs
    assert "safe_read" not in funcs
    assert "safe_json" not in funcs


def test_ecc_detects_type_and_contract_issues(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "contracts.py").write_text(
        """
def mutable_list(items=[]):
    items.append(1)
    return items

def mutable_dict(cfg: dict = {}) -> dict:
    return cfg

def untyped_public(a, b: int):
    return a + b

def _private_untyped(x):
    return x

def well_typed(a: int, b: int) -> int:
    return a + b
""",
        encoding="utf-8",
    )

    suspects = detect_ecc_suspects(repo, max_candidates=10)
    issues = [s for s in suspects if s.bug_type == "TypeContractIssue"]
    funcs = {s.function_name for s in issues}
    assert funcs == {"mutable_list", "mutable_dict", "untyped_public"}


def test_ecc_detects_test_coverage_gaps_in_src(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src" / "pkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)

    (repo / "src" / "pkg" / "covered.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "src" / "pkg" / "uncovered.py").write_text(
        "def orphan_fn(x: int) -> int:\n    return x * 2\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_covered.py").write_text(
        "from pkg.covered import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
        encoding="utf-8",
    )

    suspects = detect_ecc_suspects(repo, max_candidates=10)
    cov_gaps = [s for s in suspects if s.bug_type == "TestCoverageGap"]
    assert len(cov_gaps) == 1
    assert cov_gaps[0].file_path == "src/pkg/uncovered.py"
    assert cov_gaps[0].function_name == "orphan_fn"


def test_ecc_skips_excluded_dirs_and_env_files(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".venv" / "lib").mkdir(parents=True)
    (repo / "build").mkdir(parents=True)
    (repo / ".venv" / "lib" / "bad.py").write_text("def f(x=[]):\n    return x\n")
    (repo / "build" / "gen.py").write_text("def g(x={}):\n    return x\n")
    (repo / ".env.py").write_text("def h(x=[]):\n    return x\n")

    assert detect_ecc_suspects(repo, max_candidates=10) == []


def test_engine_prioritizes_traceback_then_ecc_bounded(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "app.py").write_text(
        """
def crash(x: int) -> float:
    return 1 / x

def silent_bug(x: int) -> int:
    try:
        return 10 // x
    except:
        return 0
""",
        encoding="utf-8",
    )
    tb = (
        "Traceback (most recent call last):\n"
        '  File "src/app.py", line 3, in crash\n'
        "    return 1 / x\n"
        "ZeroDivisionError: division by zero\n"
    )

    engine = BugDiscoveryEngine(repo)
    spec = engine.discover_from_trace(error_log=tb, max_candidates=2)
    assert len(spec.suspects) == 2
    assert spec.suspects[0].function_name == "crash"
    assert spec.suspects[0].bug_type == "ZeroDivisionError"
    assert spec.suspects[1].function_name == "silent_bug"
    assert spec.suspects[1].bug_type == "SilentFailure"

    # Bounded to 1 keeps only the traceback suspect
    spec_one = engine.discover_from_trace(error_log=tb, max_candidates=1)
    assert len(spec_one.suspects) == 1
    assert spec_one.suspects[0].function_name == "crash"
