"""Performance, Python packaging, documentation, test-gap, and architecture offline detectors."""

from __future__ import annotations

import re
from pathlib import Path

from bugarena.audit.draft_factory import (
    _draft,
    _extract_mcp_tool_names,
    _find_line,
    _read_rel,
    _resolve_server_tool,
)
from bugarena.audit.ledger import EvidenceType, FindingDraft, SeverityLevel
from bugarena.audit.tools import execute_grounding_tool

_USER_HOME_WIN_RE = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+")


def _detect_performance(repo: Path, allowed: tuple[str, ...], role: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    execute_grounding_tool("radon_cc", allowed, repo)
    tr_text, _ = _read_rel(repo, "src/bugarena/evaluation/test_runner.py")
    if tr_text and "ThreadPoolExecutor" not in tr_text:
        findings.append(
            _draft(
                title="Sequential candidate evaluation and unbounded payload size on server tools",
                file="src/bugarena/evaluation/test_runner.py",
                line_start=41,
                line_end=112,
                symbol="PatchEvaluator.evaluate_candidates",
                category="performance",
                what_it_is="PatchEvaluator executes candidate sandboxes serially without bounded parallelism or wall-clock budget, and server tools lack uniform payload/candidate caps.",
                what_it_does="20 candidates * 30s timeout stall tournaments for up to 10+ minutes.",
                root_cause="evaluate_candidates loops serially and direct MCP tools do not bound candidate count or diff sizes.",
                inputs="evaluate_candidates with >1 candidate patches",
                expected="Bounded ThreadPoolExecutor with deadline and candidate/diff limits",
                actual="Serial execution without ThreadPoolExecutor",
                probe_script="",
                suggested_fix="Add ThreadPoolExecutor with max_workers<=4 and overall deadline; bound candidate counts/diff sizes on tools.",
                risks="Concurrent temp sandboxes multiply peak temp disk usage by worker count.",
                regression_test_idea="Test max candidate rejection and parallel evaluation",
                severity=SeverityLevel.MEDIUM,
                evidence_hint=EvidenceType.STATIC,
                found_by=role,
            )
        )
    return findings


def _detect_python_packaging(repo: Path, allowed: tuple[str, ...], role: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    execute_grounding_tool("ruff_json", allowed, repo)

    # ECC-015 runner UTF-8 & POSIX kill
    run_text, run_lines = _read_rel(repo, "src/bugarena/sandbox/runner.py")
    if run_text and 'errors="replace"' not in run_text:
        ln = _find_line(run_lines, r"subprocess\.Popen")
        findings.append(
            _draft(
                title="run_sandboxed_command omits UTF-8 errors='replace' and process-group termination",
                file="src/bugarena/sandbox/runner.py",
                line_start=ln,
                line_end=ln + 35,
                symbol="run_sandboxed_command",
                category="concurrency",
                what_it_is="Popen opens pipes without encoding='utf-8', errors='replace', omits start_new_session/killpg on POSIX, and calls unbounded proc.communicate() after kill.",
                what_it_does="Invalid bytes in test output silently drop stdout/stderr on Windows and orphaned grandchildren leak on POSIX.",
                root_cause="Popen lacks explicit UTF-8 replacement decoding and process-group kill isolation.",
                inputs="Child process printing raw invalid UTF-8 bytes b'\\xff\\xfe'",
                expected="Preserves readable decoded output via U+FFFD replacement without dropping stderr/stdout",
                actual="Silently clears stdout to '' in _readerthread on invalid bytes",
                probe_script="""
import tempfile, sys
from bugarena.sandbox.runner import run_sandboxed_command
with tempfile.TemporaryDirectory() as d:
    out = run_sandboxed_command(d, [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok:\\xff\\n')"])
    if "ok:" not in out.stdout:
        print(f"REPRODUCED: dropped stdout={out.stdout!r}")
        sys.exit(1)
    print("DISPROVED: decoded invalid UTF-8 cleanly with replacement")
""",
                suggested_fix="Pass encoding='utf-8', errors='replace' to Popen, killpg on POSIX, and bound post-kill communicate timeout.",
                risks="None.",
                regression_test_idea="Test invalid raw byte output preserves prefix via replacement",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # ECC-017 sandbox cleanup read-only & ignore
    mgr_text, mgr_lines = _read_rel(repo, "src/bugarena/sandbox/manager.py")
    if mgr_text and "ignore_errors=True" in mgr_text and ("onerror" not in mgr_text and "onexc" not in mgr_text):
        ln = _find_line(mgr_lines, r"shutil\.rmtree")
        findings.append(
            _draft(
                title="EphemeralSandboxManager leaks read-only temp dirs on Windows and copies symlinks",
                file="src/bugarena/sandbox/manager.py",
                line_start=ln - 10,
                line_end=ln + 2,
                symbol="EphemeralSandboxManager.create_sandbox",
                category="security",
                what_it_is="shutil.rmtree(..., ignore_errors=True) fails silently on read-only files on Windows and shutil.copytree uses default symlinks=False.",
                what_it_does="Temp sandboxes accumulate leaked directories and symlinks can dereference external host files.",
                root_cause="Cleanup ignores PermissionError instead of clearing read-only attribute and copytree dereferences symlinks.",
                inputs="Repo with a read-only file in sandbox on Windows",
                expected="Temp sandbox directory is removed cleanly on context exit",
                actual="PermissionError ignored, leaking sandbox directory on disk",
                probe_script="""
import stat, tempfile, sys
from pathlib import Path
from bugarena.sandbox.manager import EphemeralSandboxManager
with tempfile.TemporaryDirectory() as d:
    r = Path(d) / "r"; r.mkdir()
    ro = r / "ro.txt"; ro.write_text("hi")
    ro.chmod(stat.S_IREAD)
    try:
        with EphemeralSandboxManager(r).create_sandbox() as sb:
            saved_sb = sb
        exists = saved_sb.exists()
    finally:
        ro.chmod(stat.S_IWRITE | stat.S_IREAD)
    if exists:
        print(f"REPRODUCED: sandbox dir leaked at {saved_sb}")
        sys.exit(1)
    print("DISPROVED: read-only sandbox cleaned cleanly")
""",
                suggested_fix="Add onexc/onerror handler clearing read-only bits, pass symlinks=True/skip unsafe symlinks, and expand ignored secret patterns.",
                risks="None.",
                regression_test_idea="Test read-only file inside temp sandbox is deleted on exit",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # ECC-006 pyproject missing httpx
    pp_text, pp_lines = _read_rel(repo, "pyproject.toml")
    if pp_text and "httpx" not in pp_text:
        ln = _find_line(pp_lines, r"dependencies =")
        findings.append(
            _draft(
                title="Missing runtime dependency httpx in pyproject.toml (and dev deps in core)",
                file="pyproject.toml",
                line_start=ln,
                line_end=ln + 8,
                symbol="project.dependencies",
                category="build/config",
                what_it_is="dispatcher.py imports httpx unconditionally while pyproject.toml omits httpx and bundles dev tools in runtime dependencies.",
                what_it_does="Clean pip install in an isolated environment fails ModuleNotFoundError: No module named 'httpx'.",
                root_cause="pyproject.toml omits httpx from pyproject.toml dependencies and does not separate dev optional-dependencies.",
                inputs="Inspect pyproject.toml vs src/bugarena/tournament/providers/dispatcher.py:6",
                expected="httpx declared in dependencies",
                actual="httpx missing from pyproject.toml",
                probe_script="""
import sys
from pathlib import Path
pp = Path("pyproject.toml").read_text(encoding="utf-8")
if "httpx" not in pp:
    print("REPRODUCED: httpx absent from pyproject.toml")
    sys.exit(1)
print("DISPROVED: httpx declared in pyproject.toml")
""",
                suggested_fix="Add httpx>=0.27.0 to dependencies and move ruff/pytest/pytest-asyncio to [project.optional-dependencies] dev.",
                risks="None.",
                regression_test_idea="Verify pyproject.toml parses and includes httpx",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # ECC-007 missing personas/__init__.py + reporting/__init__.py incomplete
    if (
        (repo / "src/bugarena/tournament/personas").is_dir()
        and not (repo / "src/bugarena/tournament/personas/__init__.py").is_file()
    ):
        findings.append(
            _draft(
                title="Missing personas/__init__.py and incomplete reporting/__init__.py exports",
                file="src/bugarena/tournament/personas/base.py",
                line_start=1,
                line_end=5,
                symbol="personas/__init__.py",
                category="build/config",
                what_it_is="tournament/personas/ lacks __init__.py and reporting/__init__.py exports only format_markdown_report.",
                what_it_does="Package metadata and public exports are inconsistent across subpackages.",
                root_cause="Missing __init__.py in personas/ and incomplete __all__ in reporting/__init__.py.",
                inputs="Check Path('src/bugarena/tournament/personas/__init__.py').exists()",
                expected="Subpackage __init__.py exists and exports public API",
                actual="personas/__init__.py missing",
                probe_script="""
import sys
from pathlib import Path
exists = Path("src/bugarena/tournament/personas/__init__.py").is_file()
rep = Path("src/bugarena/reporting/__init__.py").read_text(encoding="utf-8")
if not exists or "save_markdown_report" not in rep:
    print(f"REPRODUCED: personas_init={exists} reporting_exports_complete={'save_markdown_report' in rep}")
    sys.exit(1)
print("DISPROVED: package init and exports complete")
""",
                suggested_fix="Add src/bugarena/tournament/personas/__init__.py and complete reporting/__init__.py __all__.",
                risks="Harmless package hygiene.",
                regression_test_idea="Verify personas and reporting public imports",
                severity=SeverityLevel.LOW,
                found_by=role,
            )
        )

    # ECC-036 check_api_keys hardcoded path / JSON crash / no dry-run
    cak_text, cak_lines = _read_rel(repo, "scripts/check_api_keys.py")
    if cak_text and ("--dry-run" not in cak_text or bool(_USER_HOME_WIN_RE.search(cak_text))):
        ln = _find_line(cak_lines, r"check_ollama|[A-Za-z]:[\\/]+Users[\\/]+")
        findings.append(
            _draft(
                title="scripts/check_api_keys.py lacks HTTP error/JSON guards, hardcoded user path, and --dry-run",
                file="scripts/check_api_keys.py",
                line_start=ln,
                line_end=204,
                symbol="check_ollama / main",
                category="error-handling",
                what_it_is="check_ollama calls resp.json() unguarded against malformed HTTP responses, main() prints a developer-specific home path, and lacks --dry-run.",
                what_it_does="Non-JSON response on port 11434 crashes script and path hint leaks local developer user.",
                root_cause="check_api_keys.py omits ValueError guard on resp.json(), hardcodes user path, and always executes live calls.",
                inputs="Run check_api_keys --dry-run or non-JSON Ollama response",
                expected="Supports --dry-run safely, handles ValueError, uses Path.home()",
                actual="Hardcoded user path and unguarded resp.json()",
                probe_script="""
import sys
from pathlib import Path
txt = Path("scripts/check_api_keys.py").read_text(encoding="utf-8")
if "--dry-run" not in txt or "ValueError" not in txt:
    print("REPRODUCED: missing --dry-run or ValueError guard")
    sys.exit(1)
print("DISPROVED: check_api_keys hardened")
""",
                suggested_fix="Catch ValueError in check_ollama, replace hardcoded username path with ~/.gemini/config/mcp_config.json, add --dry-run CLI flag.",
                risks="None.",
                regression_test_idea="Test check_api_keys --dry-run and non-JSON Ollama mock response",
                severity=SeverityLevel.MEDIUM,
                found_by=role,
            )
        )

    return findings


def _detect_comment_docs(repo: Path, allowed: tuple[str, ...], role: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    execute_grounding_tool("grep", allowed, repo, pattern=r"--network=none|40\*|format", path_prefix="")
    readme_text, _ = _read_rel(repo, "README.md")
    gi_text, _ = _read_rel(repo, ".gitignore")
    mf_text, _ = _read_rel(repo, "src/bugarena/reporting/markdown_formatter.py")

    if readme_text:
        expected_tools = _extract_mcp_tool_names(repo) or {
            "bug_detect",
            "generate_bug_report",
            "audit_start",
        }
        missing_tools = sorted(t for t in expected_tools if t not in readme_text)
        if missing_tools:
            findings.append(
                _draft(
                    title="README.md / SKILL.md drift from actual MCP tools, isolation, and scoring",
                    file="README.md",
                    line_start=40,
                    line_end=115,
                    symbol="README.md / SKILL.md",
                    category="doc_drift",
                    what_it_is=f"README.md omits MCP tools ({', '.join(missing_tools[:5])}), or documentation drifted from server tools.",
                    what_it_does="Users and MCP clients receive inaccurate setup instructions and incomplete tool reference.",
                    root_cause="Documentation was not synchronized with server tools and scoring/isolation implementation.",
                    inputs="Compare @mcp.tool() list against README.md & SKILL.md",
                    expected="Every @mcp.tool() documented cleanly and setup instructions accurate",
                    actual=f"Missing documented tools: {', '.join(missing_tools[:5])}",
                    probe_script="",
                    suggested_fix="Update README.md and SKILL.md tool tables, isolation notes, scoring behavior, and add CI tool-doc test.",
                    risks="None.",
                    regression_test_idea="Add test asserting every @mcp.tool() name appears in README.md",
                    severity=SeverityLevel.LOW,
                    evidence_hint=EvidenceType.DOC_COMPARE,
                    found_by=role,
                )
            )

    if gi_text and ".env.*" not in gi_text:
        findings.append(
            _draft(
                title=".gitignore omits .env.*, reports/, .ruff_cache/ and .env.example leaves blank keys",
                file=".gitignore",
                line_start=37,
                line_end=40,
                symbol=".gitignore / .env.example",
                category="hygiene",
                what_it_is=".gitignore omits .env.* (preserving !.env.example), reports/, and .ruff_cache/, while .env.example has uncommented blank KEY= placeholders.",
                what_it_does="Generated reports and local .env.* files risk unintended git tracking.",
                root_cause="Incomplete .gitignore entries and uncommented empty env templates.",
                inputs="git check-ignore .env.local reports/x.md",
                expected=".env.local and reports/x.md ignored cleanly",
                actual="Not ignored by .gitignore",
                probe_script="""
import subprocess, sys
r = subprocess.run(["git", "check-ignore", ".env.local"], capture_output=True, text=True, check=False)
if r.returncode != 0:
    print(f"REPRODUCED: .env.local not gitignored (rc={r.returncode})")
    sys.exit(1)
print("DISPROVED: .env.local is ignored")
""",
                suggested_fix="Add .env.*, !.env.example, reports/, tests/repro/, .ruff_cache/, .bugarena/ to .gitignore and comment .env.example placeholders.",
                risks="None.",
                regression_test_idea="Test .gitignore patterns cleanly ignore .env.local and reports/",
                severity=SeverityLevel.LOW,
                found_by=role,
            )
        )

    if mf_text and ("|" not in mf_text or "disqualification_reason" not in mf_text):
        findings.append(
            _draft(
                title="Markdown formatter breaks tables on pipes/newlines and drops disqualification_reason",
                file="src/bugarena/reporting/markdown_formatter.py",
                line_start=45,
                line_end=140,
                symbol="format_bug_diagnostic_markdown / format_markdown_report",
                category="logic",
                what_it_is="Table cell strings with '|' or newlines break Markdown columns, triple-backticks inside code snippets can close fences prematurely, and disqualification_reason is omitted.",
                what_it_does="Reports render malformed tables and hide why candidates were disqualified.",
                root_cause="markdown_formatter interpolates raw cell strings without escaping pipes/newlines or rendering disqualification_reason.",
                inputs="SuspectLocation with reasoning='a | b\\nc' or disqualified PatchEvaluation",
                expected="Escaped table cell, adaptive fences, and visible disqualification_reason",
                actual="Broken Markdown table row and disqualification_reason omitted",
                probe_script="""
import sys
from bugarena.models.bug import BugSpec, SuspectLocation
from bugarena.models.tournament import PatchEvaluation, TournamentRecord
from bugarena.reporting.markdown_formatter import format_markdown_report
ev = PatchEvaluation(candidate_id="c1", repro_passed=True, regressions_count=1, total_regressions_checked=1, diff_churn=1, cyclomatic_delta=0, score=0.0, disqualified=True, disqualification_reason="REASON_XYZ")
s = SuspectLocation(file_path="a.py", function_name="f", line_range=(1,1), confidence=0.9, bug_type="A|B", reasoning="line1\\nline2|x", code_snippet="```\\ncode")
t = TournamentRecord(tournament_id="t1", repo_path=".", bug_spec=BugSpec(bug_id="b1", repo_path=".", suspects=[s]), evaluations=[ev])
md = format_markdown_report(t)
if "REASON_XYZ" not in md or "line1\\nline2|x" in md:
    print("REPRODUCED: unescaped table cell or omitted disqualification_reason")
    sys.exit(1)
print("DISPROVED: table escaped and disqualification_reason rendered")
""",
                suggested_fix="Escape '|' and replace newlines in Markdown table cells, choose adaptive fence length, render disqualification_reason, and frame untrusted inputs cleanly.",
                risks="None.",
                regression_test_idea="Test pipes/newlines/backticks escaping and disqualification_reason display",
                severity=SeverityLevel.MEDIUM,
                found_by=role,
            )
        )

    return findings


def _detect_test_gaps(repo: Path, _allowed: tuple[str, ...], role: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    ts_text, ts_lines = _read_rel(repo, "tests/unit/test_security.py")
    if ts_text and 'or r\'\\"\\"\\"\' in test_code' in ts_text:
        ln = _find_line(ts_lines, r"whoami")
        findings.append(
            _draft(
                title="Tautological assertion in test_security.py masks docstring/code injection",
                file="tests/unit/test_security.py",
                line_start=ln - 2,
                line_end=ln + 2,
                symbol="test_docstring_injection_sanitization",
                category="test-gap",
                what_it_is="test_security.py:117 uses 'or r\"\\\"\\\"\\\"\" in test_code', which passes even if malicious imports run.",
                what_it_does="Creates false test confidence across security and failure-path regressions.",
                root_cause="Boolean OR tautology passes whenever escaped triple quotes appear anywhere in test_code.",
                inputs="Inspect tests/unit/test_security.py:117 and unit tests for negative paths",
                expected="Strict AST assertion verifying no os import or system call nodes exist",
                actual="Tautological OR condition in test_security.py",
                probe_script="",
                suggested_fix="Replace tautological assert with ast.parse node checks and add negative/mocked tests for evaluator, applier, parser, env loader, server.",
                risks="None.",
                regression_test_idea="Verify ast.parse finds zero Import/ImportFrom(os) in docstring-injection test",
                severity=SeverityLevel.MEDIUM,
                evidence_hint=EvidenceType.STATIC,
                found_by=role,
            )
        )
    return findings


def _detect_architecture(repo: Path, allowed: tuple[str, ...], role: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    execute_grounding_tool("git_ls", allowed, repo)
    aft_node, aft_src = _resolve_server_tool(repo, "agent_fix_tournament")
    if aft_node is not None:
        arg_names = {
            a.arg
            for a in (
                *aft_node.args.posonlyargs,
                *aft_node.args.args,
                *aft_node.args.kwonlyargs,
            )
        }
        if "auto_generate" not in arg_names and "TournamentRunner" not in aft_src:
            ln = aft_node.lineno
            findings.append(
                _draft(
                    title="TournamentRunner and MultiModelDispatcher are unwired from agent_fix_tournament/autonomous repair",
                    file="src/bugarena/server.py",
                    line_start=ln,
                    line_end=ln + 25,
                    symbol="agent_fix_tournament / bugarena_autonomous_repair",
                    category="architecture",
                    what_it_is="TournamentRunner and MultiModelDispatcher are disconnected from MCP server repair flows.",
                    what_it_does="MCP server cannot trigger persona patch generation even when auto_generate=True is requested.",
                    root_cause="agent_fix_tournament and bugarena_autonomous_repair do not wire TournamentRunner behind auto_generate=False.",
                    inputs="Inspect agent_fix_tournament for auto_generate/TournamentRunner",
                    expected="TournamentRunner wired behind auto_generate: bool = False",
                    actual="TournamentRunner disconnected from agent_fix_tournament",
                    probe_script="""
import inspect, sys
import bugarena.server as srv
sig = inspect.signature(srv.agent_fix_tournament)
if "auto_generate" not in sig.parameters:
    print("REPRODUCED: TournamentRunner not wired into agent_fix_tournament")
    sys.exit(1)
print("DISPROVED: TournamentRunner wired behind auto_generate")
""",
                    suggested_fix="Wire TournamentRunner/MultiModelDispatcher into server tools gated behind auto_generate: bool = False.",
                    risks="Default auto_generate=False prevents unintended paid API calls.",
                    regression_test_idea="Test server tool auto_generate=True invokes injected/mocked TournamentRunner without hitting live network",
                    severity=SeverityLevel.MEDIUM,
                    found_by=role,
                )
            )
    return findings


def _detect_perf_python_docs_tests(
    repo: Path, allowed: tuple[str, ...], role: str
) -> list[FindingDraft]:
    dispatch = {
        "performance-optimizer": _detect_performance,
        "python-reviewer": _detect_python_packaging,
        "comment-analyzer": _detect_comment_docs,
        "pr-test-analyzer": _detect_test_gaps,
        "architect": _detect_architecture,
    }
    handler = dispatch.get(role)
    if handler is None:
        return []
    return handler(repo, allowed, role)
