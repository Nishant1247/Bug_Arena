"""Silent-failure and ECC error-handling offline detectors."""

from __future__ import annotations

import ast
from pathlib import Path

from bugarena.audit.draft_factory import _draft, _find_line, _read_rel, _resolve_server_tool
from bugarena.audit.ledger import FindingDraft, SeverityLevel
from bugarena.audit.tools import execute_grounding_tool
from bugarena.core.filesystem import DEFAULT_EXCLUDED_DIRS, iter_repo_files


def _detect_silent_failures(repo: Path, allowed: tuple[str, ...], role: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    execute_grounding_tool("grep", allowed, repo, pattern=r"except|no tests ran|delta_cc", path_prefix="src/")

    # 1. validate_red_baseline accepts exit 2/3/4/5 and timeouts (ECC-010)
    rv_text, rv_lines = _read_rel(repo, "src/bugarena/synthesizer/red_validator.py")
    if rv_text and "outcome.exit_code == 0:" in rv_text and "timed_out" not in rv_text:
        ln = _find_line(rv_lines, r"outcome\.exit_code == 0")
        findings.append(
            _draft(
                title="validate_red_baseline accepts collection errors (exit 2/4/5) and timeouts as valid Red baselines",
                file="src/bugarena/synthesizer/red_validator.py",
                line_start=ln - 2,
                line_end=ln + 8,
                symbol="validate_red_baseline",
                category="logic",
                what_it_is="validate_red_baseline only rejects exit_code == 0, treating SyntaxError/usage/missing/empty/timeout as REPRODUCED_RED.",
                what_it_does="Broken repro tests pass Red validation and make Red->Green comparisons meaningless.",
                root_cause="validate_red_baseline checks outcome.exit_code == 0 instead of requiring exit_code == 1 and timed_out is False.",
                inputs="Broken syntax test_code or timeout",
                expected="Raises ReproductionError / ValueError for exit_code != 1 or timed_out",
                actual="Returns red_baseline_verified=True on syntax errors and timeouts",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.synthesizer.red_validator import validate_red_baseline
with tempfile.TemporaryDirectory() as d:
    r = Path(d) / "r"
    r.mkdir()
    try:
        spec = validate_red_baseline(r, "tests/t_bad.py", "def broken( :")
    except Exception as exc:
        print(f"DISPROVED: rejected syntax error with {type(exc).__name__}")
        sys.exit(0)
    print(f"REPRODUCED: verified broken test as Red: exit={spec.initial_outcome.exit_code}")
    sys.exit(1)
""",
                suggested_fix="Require outcome.exit_code == 1 and not outcome.timed_out; raise typed errors for 2/3/4/5/timeout.",
                risks="Repro tests encountering fixture collection errors now fail fast as intended.",
                regression_test_idea="Test SyntaxError (exit 2), empty tests (exit 5), and timeout raise in validate_red_baseline",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    # 2. test_generator swallows ImportError + wrong root_dir (ECC-011 / BA-003)
    tg_text, tg_lines = _read_rel(repo, "src/bugarena/synthesizer/test_generator.py")
    if tg_text and "except ImportError:\n    pass" in tg_text:
        ln = _find_line(tg_lines, r"except ImportError:")
        findings.append(
            _draft(
                title="test_generator swallows ImportError and computes wrong parent.parent root_dir",
                file="src/bugarena/synthesizer/test_generator.py",
                line_start=ln - 8,
                line_end=ln + 8,
                symbol="generate_reproduction_test_code",
                category="error-handling",
                what_it_is="Generated repro scripts resolve root_dir one folder short when inside tests/repro/ and wrap imports in 'try/except ImportError: pass'.",
                what_it_does="Import failures convert silently into NameError in generated tests, producing fake Red baselines that patches cannot fix.",
                root_cause="Swallowed ImportError blocks and two-level parent traversal mask module resolution errors as test failures.",
                inputs="Import test written under tests/repro/test_issue_x.py targeting src/calc.py",
                expected="No swallowed ImportError; repo root (including src/) added to sys.path cleanly",
                actual="ImportError swallowed -> NameError instead of fixing module path",
                probe_script="""
import sys
from bugarena.models.bug import SuspectLocation
from bugarena.synthesizer.test_generator import generate_reproduction_test_code
s = SuspectLocation(file_path="src/calc.py", function_name="f", line_range=(1,1), confidence=0.9, bug_type="Err", reasoning="r", code_snippet="")
code = generate_reproduction_test_code(s, "d", "f()", "f() == 1")
if "except ImportError:\\n    pass" in code:
    print("REPRODUCED: generated test still swallows ImportError")
    sys.exit(1)
print("DISPROVED: no swallowed ImportError")
""",
                suggested_fix="Locate repo root accurately (walk to pyproject.toml/src or use 3 levels for tests/repro) and import target cleanly without swallowing ImportError.",
                risks="Missing target symbol will rightly raise ImportError.",
                regression_test_idea="Assert generated repro script does not swallow ImportError and resolves src/ imports under tests/repro/",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    # 3. bugarena_autonomous_repair fabricates main.py fallback (ECC-012)
    bar_node, bar_src = _resolve_server_tool(repo, "bugarena_autonomous_repair")
    if bar_node is not None and 'primary_file = suspects[0]["file_path"] if suspects else "main.py"' in bar_src:
        ln = bar_node.lineno
        findings.append(
            _draft(
                title="bugarena_autonomous_repair fabricates main.py/target when suspects is empty",
                file="src/bugarena/server.py",
                line_start=ln,
                line_end=ln + 15,
                symbol="bugarena_autonomous_repair",
                category="error-handling",
                what_it_is="When discover_from_trace finds 0 suspects, bugarena_autonomous_repair synthesizes fake references to main.py and target().",
                what_it_does="Runs entire repair tournament against nonexistent main.py instead of returning NO_SUSPECTS_FOUND.",
                root_cause="Empty suspect list falls back silently to hardcoded 'main.py'/'target' literals instead of failing fast.",
                inputs="error_log='RuntimeError: generic error with no frames'",
                expected="Returns structured status='NO_SUSPECTS_FOUND'",
                actual="Synthesizes fake test for main.py/target",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.server import bugarena_autonomous_repair
with tempfile.TemporaryDirectory() as d:
    r = Path(d) / "r"
    r.mkdir()
    (r / "app.py").write_text("x = 1\\n")
    res = bugarena_autonomous_repair(str(r), "generic error without trace", "desc", [])
    if res.get("status") != "NO_SUSPECTS_FOUND":
        print(f"REPRODUCED: expected NO_SUSPECTS_FOUND, got {res.get('status')} / {res}")
        sys.exit(1)
    print("DISPROVED: returned NO_SUSPECTS_FOUND cleanly")
""",
                suggested_fix="Return {'status': 'NO_SUSPECTS_FOUND', 'error': ...} when suspects is empty.",
                risks="None.",
                regression_test_idea="Verify bugarena_autonomous_repair returns NO_SUSPECTS_FOUND on frameless logs",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 4. PatchEvaluator hardcoded delta_cc / regressions / missing syntax gate + scorer mutation=1.0
    tr_text, tr_lines = _read_rel(repo, "src/bugarena/evaluation/test_runner.py")
    am_text, _ = _read_rel(repo, "src/bugarena/evaluation/ast_metrics.py")
    if tr_text and ("calculate_cyclomatic_delta" not in tr_text or "total_tests = 1" in tr_text):
        ln = _find_line(tr_lines, r"delta_cc\s*=\s*0")
        findings.append(
            _draft(
                title="PatchEvaluator hardcodes cyclomatic_delta=0, total_tests=1, skips AST syntax gate, and awards 5.0 free mutation points",
                file="src/bugarena/evaluation/test_runner.py",
                line_start=ln - 10,
                line_end=ln + 12,
                symbol="PatchEvaluator.evaluate_candidates",
                category="logic",
                what_it_is="PatchEvaluator never calls calculate_cyclomatic_delta or ast.parse on modified files, ignores reg_outcome.timed_out/exit 4/5, and scorer awards full 5.0 when mutation_kill_ratio is None.",
                what_it_does="Patches introducing SyntaxError in unimported files or bloating CC win Champion with 99.4 score; empty test suites get 30/30 regression credit.",
                root_cause="test_runner.py hardcodes delta_cc=0/total_tests=1 and skips ast.parse while scorer.py defaults None mutation_kill_ratio to 1.0.",
                inputs="Patch introducing SyntaxError in untested module + compute_patch_score(..., mutation_kill_ratio=None)",
                expected="SyntaxError patch disqualified, real CC delta > 0 computed, missing mutation scores 0",
                actual="Broken syntax patch scores 99.4 and wins Champion; delta_cc stays 0",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.evaluation.scorer import compute_patch_score
from bugarena.evaluation.test_runner import PatchEvaluator
from bugarena.models.agent import CandidatePatch, PersonaType
from bugarena.models.repro import ReproTestSpec
with tempfile.TemporaryDirectory() as d:
    r = Path(d) / "r"
    (r / "tests").mkdir(parents=True)
    (r / "app.py").write_text("def f(x):\\n    return x\\n")
    (r / "unused.py").write_text("def g():\\n    return 1\\n")
    (r / "tests" / "test_ok.py").write_text("from app import f\\ndef test_ok(): assert f(1) == 1\\n")
    repro = ReproTestSpec(test_file_path="tests/repro/t.py", test_code="from app import f\\ndef test_r(): assert f(2) == 3\\n", red_baseline_verified=True)
    cand = CandidatePatch(candidate_id="bad_syn", persona=PersonaType.SURGICAL_MINIMALIST, explanation="bad", lines_added=2, lines_deleted=1, diff="--- a/app.py\\n+++ b/app.py\\n@@ -1,2 +1,2 @@\\n def f(x):\\n-    return x\\n+    return x + 1\\n--- a/unused.py\\n+++ b/unused.py\\n@@ -1,2 +1,2 @@\\n def g():\\n-    return 1\\n+    return (\\n")
    evals, champ = PatchEvaluator(r).evaluate_candidates([cand], repro)
    sc_none = compute_patch_score("x", True, 0, 1, 1, 0, mutation_kill_ratio=None).score
    if not evals[0].disqualified or sc_none >= 98.0:
        print(f"REPRODUCED: broken_syn_disq={evals[0].disqualified} score={evals[0].score} none_mut_score={sc_none}")
        sys.exit(1)
    print("DISPROVED: syntax gate and scorer fixed")
""",
                suggested_fix="Run ast.parse + calculate_cyclomatic_delta per modified .py file, parse real pytest counts, disqualify timeouts/exit 2, and score mutation_kill_ratio=None as 0.0.",
                risks="Maximum score without mutation testing drops from 100 to 95 (existing tests assert > 90).",
                regression_test_idea="Test SyntaxError in unimported file disqualifies patch and calculate_cyclomatic_delta computes real delta",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    if am_text and "except (ImportError, AttributeError, ValueError):" in am_text:
        ln = _find_line(am_text.splitlines(), r"except \(ImportError")
        findings.append(
            _draft(
                title="calculate_cyclomatic_delta crashes on SyntaxError and _count_ast_branches scores syntax error as 0",
                file="src/bugarena/evaluation/ast_metrics.py",
                line_start=ln - 4,
                line_end=ln + 4,
                symbol="calculate_cyclomatic_delta",
                category="error-handling",
                what_it_is="radon.complexity.cc_visit raises unhandled SyntaxError on invalid Python, and fallback _count_ast_branches catches SyntaxError returning 0.",
                what_it_does="Invalid patched code either crashes evaluation or earns complexity bonus instead of failing.",
                root_cause="SyntaxError is neither caught cleanly in calculate_cyclomatic_delta nor propagated as a syntax failure.",
                inputs="calculate_cyclomatic_delta('def a(): return 1', 'def a(:')",
                expected="Typed ValueError / SyntaxError propagation or explicit handling",
                actual="Unhandled SyntaxError crash inside cc_visit",
                probe_script="""
import sys
from bugarena.evaluation.ast_metrics import calculate_cyclomatic_delta, _count_ast_branches
try:
    d = calculate_cyclomatic_delta("def a():\\n    if True: return 1\\n", "def a(:")
    b = _count_ast_branches("def a(:")
    if b == 0:
        print(f"REPRODUCED: broken code scored complexity delta={d}, branches=0")
        sys.exit(1)
except SyntaxError as exc:
    print(f"REPRODUCED: unhandled SyntaxError {exc}")
    sys.exit(1)
print("DISPROVED: handled explicitly")
""",
                suggested_fix="Propagate ValueError on SyntaxError in both calculate_cyclomatic_delta and _count_ast_branches (never return 0 as 'simplification').",
                risks="Callers evaluating syntax-broken strings must pass valid Python or catch ValueError.",
                regression_test_idea="Verify calculate_cyclomatic_delta raises explicit ValueError on SyntaxError",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 5. evaluate_candidates swallows apply_patch / SecurityViolationError without surfacing reason (ECC-027)
    if tr_text and "patch_applied = False" in tr_text and "disqualification_reason" not in tr_text:
        ln = _find_line(tr_lines, r"patch_applied = False")
        findings.append(
            _draft(
                title="PatchEvaluator swallows apply_patch and SecurityViolationError exceptions generically",
                file="src/bugarena/evaluation/test_runner.py",
                line_start=ln - 2,
                line_end=ln + 14,
                symbol="PatchEvaluator.evaluate_candidates",
                category="error-handling",
                what_it_is="Exceptions from apply_patch (including SecurityViolationError) become 'Reproduction test failed' with no apply failure reason.",
                what_it_does="Operators cannot tell patch application failures apart from logic failures.",
                root_cause="PatchEvaluator catches (OSError, ValueError, SecurityViolationError) into a boolean flag instead of recording scrubbed error details.",
                inputs="Candidate patch with traversal or failing context hunk",
                expected="disqualification_reason records 'Patch application failed: ...' (scrubbed)",
                actual="Generic 'Reproduction test failed: Patch did not resolve the defect.'",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.evaluation.test_runner import PatchEvaluator
from bugarena.models.agent import CandidatePatch, PersonaType
from bugarena.models.repro import ReproTestSpec
with tempfile.TemporaryDirectory() as d:
    r = Path(d) / "r"; r.mkdir()
    repro = ReproTestSpec(test_file_path="t.py", test_code="def test_x(): assert False", red_baseline_verified=True)
    cand = CandidatePatch(candidate_id="c1", persona=PersonaType.SURGICAL_MINIMALIST, explanation="x", lines_added=1, lines_deleted=0, diff="--- a/../../etc/x\\n+++ b/../../etc/x\\n@@ -1 +1 @@\\n+hi\\n")
    evals, _ = PatchEvaluator(r).evaluate_candidates([cand], repro)
    if "traversal" not in (evals[0].disqualification_reason or "").lower() and "security" not in (evals[0].disqualification_reason or "").lower():
        print(f"REPRODUCED: swallowed apply error -> misleading reason={evals[0].disqualification_reason!r}")
        sys.exit(1)
    print("DISPROVED: recorded actual apply failure reason")
""",
                suggested_fix="Record scrubbed apply exception reason directly in PatchEvaluation(disqualification_reason=...).",
                risks="None.",
                regression_test_idea="Assert SecurityViolationError during apply_patch sets explicit disqualification_reason",
                severity=SeverityLevel.MEDIUM,
                found_by=role,
            )
        )

    # 6. TournamentRunner personas=[] / silent timeout/failure (ECC-022 / ECC-038 / BA-012)
    trn_text, trn_lines = _read_rel(repo, "src/bugarena/tournament/runner.py")
    if trn_text and "personas\n            or [" in trn_text or "personas or [" in trn_text:
        ln = _find_line(trn_lines, r"self\.personas =")
        findings.append(
            _draft(
                title="TournamentRunner ignores personas=[], omits CONTRACT_ENFORCER, and hides failure diagnostics",
                file="src/bugarena/tournament/runner.py",
                line_start=ln,
                line_end=ln + 45,
                symbol="TournamentRunner",
                category="error-handling",
                what_it_is="Truthiness check 'personas or [...]' ignores empty list [], default list omits CONTRACT_ENFORCER, run_tournament discards per-persona errors, and get_persona_prompt falls back silently on invalid persona.",
                what_it_does="Zero-candidate runs give no diagnostics and personas=[] runs 3 agents unexpectedly.",
                root_cause="TournamentRunner uses truthiness fallback instead of 'is None', omits CONTRACT_ENFORCER, and drops failure strings.",
                inputs="TournamentRunner(personas=[]) or timed-out generator",
                expected="personas=[] kept empty, default has all 4 PersonaType values, last_errors captured",
                actual="personas=[] runs 3 agents and failures return silent empty list",
                probe_script="""
import sys
from bugarena.tournament.runner import TournamentRunner
r = TournamentRunner(personas=[])
r_def = TournamentRunner()
if len(r.personas) != 0 or len(r_def.personas) != 4:
    print(f"REPRODUCED: empty_len={len(r.personas)} default_len={len(r_def.personas)}")
    sys.exit(1)
print("DISPROVED: personas=[] and all 4 defaults respected")
""",
                suggested_fix="Use list(PersonaType) if personas is None else list(personas); store per-persona failure reasons; raise KeyError for unknown persona.",
                risks="Preserve tuple (tournament_id, candidates) return signature for backward test compatibility while exposing last_errors.",
                regression_test_idea="Test TournamentRunner(personas=[]), default 4 personas, and failure capture",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    return findings


def _detect_ecc_error_handling(
    repo: Path, allowed: tuple[str, ...], role: str
) -> list[FindingDraft]:
    """Offline detector for ecc-error-handling-reviewer role."""
    findings: list[FindingDraft] = []
    execute_grounding_tool("grep", allowed, repo, pattern=r"except\s*:", path_prefix="src/")

    # 1. Bare except: clauses in src/**/*.py
    src_dir = repo / "src"
    if src_dir.is_dir():
        for rel_sub, py_path in iter_repo_files(
            src_dir, excluded_dirs=DEFAULT_EXCLUDED_DIRS, suffixes={".py"}
        ):
            rel = f"src/{rel_sub}"
            text = py_path.read_text(encoding="utf-8", errors="replace")
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            bare_lines = [
                node.lineno
                for node in ast.walk(tree)
                if isinstance(node, ast.ExceptHandler) and node.type is None
            ]
            if bare_lines:
                ln = bare_lines[0]
                findings.append(
                    _draft(
                        title=f"Bare except: clause catches BaseException in {rel}",
                        file=rel,
                        line_start=ln,
                        line_end=ln + 2,
                        symbol=rel,
                        category="error-handling",
                        what_it_is="An untyped bare 'except:' clause catches SystemExit and KeyboardInterrupt along with application errors.",
                        what_it_does="Masks unexpected interpreter/cancellation signals and hides concrete exception types.",
                        root_cause="Bare except: omits an explicit exception base class such as Exception or OSError.",
                        inputs=f"Inspect {rel}:{ln} via ast.parse",
                        expected="Zero bare except: handlers in src/",
                        actual=f"Found bare except: at line {ln}",
                        probe_script=(
                            "import ast, pathlib, sys\n"
                            f"tree = ast.parse(pathlib.Path({rel!r}).read_text('utf-8'))\n"
                            "bare = [n.lineno for n in ast.walk(tree) if isinstance(n, ast.ExceptHandler) and n.type is None]\n"
                            "if bare:\n"
                            "    print(f'REPRODUCED: bare except at {bare}')\n"
                            "    sys.exit(1)\n"
                            "print('DISPROVED: no bare except')\n"
                        ),
                        suggested_fix="Replace bare 'except:' with explicit typed exception tuple.",
                        risks="None.",
                        regression_test_idea=f"Verify {rel} contains no bare except: clauses",
                        severity=SeverityLevel.MEDIUM,
                        found_by=role,
                    )
                )

    # 2. AuditApiSync._request data=None + screenshot TypeError
    sync_rel = (
        "src/bugarena/inspect/sync.py"
        if (repo / "src/bugarena/inspect/sync.py").is_file()
        else "src/bugarena/audit/ledger.py"
    )
    sync_text, sync_lines = _read_rel(repo, sync_rel)
    if (
        sync_text
        and "def _request" in sync_text
        and ('body["screenshot_base64"]' in sync_text or "body['screenshot_base64']" in sync_text)
        and "if body is None:" not in sync_text
    ):
        ln = _find_line(sync_lines, r'body\[["\']screenshot_base64["\']\]')
        findings.append(
            _draft(
                title="AuditApiSync._request crashes with TypeError when data=None and screenshot is non-empty",
                file=sync_rel,
                line_start=max(1, ln - 3),
                line_end=ln + 2,
                symbol="AuditApiSync._request",
                category="error-handling",
                what_it_is="AuditApiSync._request assigns body['screenshot_base64'] when body = self._clean(None) is None.",
                what_it_does="Calling _request(..., data=None, screenshot=png_bytes) raises TypeError instead of sending an object payload.",
                root_cause="_request mutates body without initializing body = {} when body is None.",
                inputs="AuditApiSync._request('POST', '/evidence', data=None, screenshot=b'...')",
                expected="Initializes body = {} and attaches screenshot_base64 cleanly",
                actual="Raises TypeError: 'NoneType' object does not support item assignment",
                probe_script="""
import os, sys
from unittest.mock import patch
import httpx
from bugarena.audit.ledger import AuditApiSync
os.environ["USER_API_BASE_URL"] = "https://api.example"
os.environ["USER_API_KEY_ENV"] = "TEST_T"
os.environ["TEST_T"] = "tok"
sync = AuditApiSync("https://site.example", "local-1", "remote-1")
orig = httpx.Client
with patch("httpx.Client", side_effect=lambda **kw: orig(transport=httpx.MockTransport(lambda req: httpx.Response(204)), **kw)):
    try:
        sync._request("POST", "/evidence", None, screenshot=b"PNG")
    except TypeError as exc:
        print(f"REPRODUCED: {exc}")
        sys.exit(1)
print("DISPROVED: handled data=None with screenshot")
""",
                suggested_fix="Initialize body = {} when body is None (and reject non-dict payloads) before assigning screenshot_base64.",
                risks="None.",
                regression_test_idea="Test AuditApiSync._request with data=None and valid PNG screenshot bytes",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 3. MultiModelDispatcher._call_anthropic malformed non-dict content block handling
    disp_text, disp_lines = _read_rel(repo, "src/bugarena/tournament/providers/dispatcher.py")
    if (
        disp_text
        and "def _call_anthropic" in disp_text
        and "isinstance(b, dict)" not in disp_text
        and "isinstance(block, dict)" not in disp_text
    ):
        ln = _find_line(disp_lines, r"def _call_anthropic")
        findings.append(
            _draft(
                title="MultiModelDispatcher._call_anthropic crashes TypeError on null/non-dict content blocks",
                file="src/bugarena/tournament/providers/dispatcher.py",
                line_start=ln,
                line_end=ln + 25,
                symbol="MultiModelDispatcher._call_anthropic",
                category="error-handling",
                what_it_is="_call_anthropic iterates content blocks calling b.get('text') without checking isinstance(b, dict).",
                what_it_does="Malformed Anthropic responses with [None] or non-dict blocks raise AttributeError/TypeError.",
                root_cause="Missing isinstance(..., dict) guard when extracting Anthropic content text blocks.",
                inputs="Response JSON {'content': [None]}",
                expected="Skips non-dict blocks and returns structured error tuple",
                actual="Raises AttributeError/TypeError",
                probe_script="""
import asyncio, os, sys
from unittest.mock import patch
import httpx
from bugarena.tournament.providers.dispatcher import MultiModelDispatcher
os.environ["ANTHROPIC_API_KEY"] = "test"
d = MultiModelDispatcher()
orig = httpx.AsyncClient
async def main():
    with patch("httpx.AsyncClient", side_effect=lambda **kw: orig(transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"content": [None]})), **kw)):
        try:
            await d._call_anthropic("sys", "usr", model_name="claude-3-5-sonnet-20241022")
        except Exception as exc:
            print(f"REPRODUCED: {type(exc).__name__}: {exc}")
            return 1
    print("DISPROVED: handled non-dict Anthropic content block")
    return 0
sys.exit(asyncio.run(main()))
""",
                suggested_fix="Filter Anthropic content blocks with isinstance(block, dict) and coerce text safely.",
                risks="None.",
                regression_test_idea="Test _call_anthropic with {'content': [None]}",
                severity=SeverityLevel.MEDIUM,
                found_by=role,
            )
        )

    return findings
