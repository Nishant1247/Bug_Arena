"""Code logic and defect specialist offline detector."""

from __future__ import annotations

from pathlib import Path

from bugarena.audit.draft_factory import _draft, _find_line, _read_rel, _resolve_server_tool
from bugarena.audit.ledger import FindingDraft, SeverityLevel
from bugarena.audit.tools import execute_grounding_tool


def _detect_code_logic(repo: Path, allowed: tuple[str, ...], role: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    execute_grounding_tool("grep", allowed, repo, pattern=r"def |parse_", path_prefix="src/")

    # 1. EphemeralSandboxManager._apply_hunks / apply_patch corruption (ECC-009 / BA-004, BA-005)
    mgr_text, mgr_lines = _read_rel(repo, "src/bugarena/sandbox/manager.py")
    if mgr_text and "res_lines[actual_start:actual_end] = additions" in mgr_text:
        ln = _find_line(mgr_lines, r"def _apply_hunks")
        findings.append(
            _draft(
                title="Custom _apply_hunks corrupts files on -U0, multi-file, '-- ' comments, and context mismatch",
                file="src/bugarena/sandbox/manager.py",
                line_start=ln,
                line_end=ln + 33,
                symbol="EphemeralSandboxManager._apply_hunks",
                category="data-integrity",
                what_it_is="_apply_hunks ignores context/'-' lines, clamps out-of-range offsets silently, miscalculates @@ -N,0 insertions, and apply_patch mistakes deleted '-- ' comments for file headers.",
                what_it_does="Patches silently corrupt sandbox files and misapply hunks, distorting Red-to-Green tournament evaluation.",
                root_cause="_apply_hunks splices lines by header math without verifying context/removed lines or parsing hunk counts strictly.",
                inputs="Unified diff with @@ -4,0 +5,1 @@ or deleted '-- comment' line",
                expected="Exact insertion after line 4, context mismatch raises error, '-- ' stays inside hunk",
                actual="-U0 inserts off-by-one and '-- ' truncates hunks",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.sandbox.manager import EphemeralSandboxManager
with tempfile.TemporaryDirectory() as d:
    r = Path(d) / "r"
    r.mkdir()
    (r / "nums.txt").write_text("1\\n2\\n3\\n4\\n5\\n", encoding="utf-8")
    diff = "--- a/nums.txt\\n+++ b/nums.txt\\n@@ -4,0 +5,1 @@\\n+INSERTED\\n"
    m = EphemeralSandboxManager(r)
    with m.create_sandbox() as sb:
        m.apply_patch(sb, diff)
        got = (sb / "nums.txt").read_text(encoding="utf-8").splitlines()
    if got != ["1", "2", "3", "4", "INSERTED", "5"]:
        print(f"REPRODUCED: wrong insertion result {got}")
        sys.exit(1)
    print("DISPROVED: -U0 applied cleanly")
""",
                suggested_fix="Replace _apply_hunks/apply_patch with a hunk state machine verifying context lines, counts, timestamps, and /dev/null.",
                risks="Malformed diffs with wrong context will raise ValueError instead of silently corrupting code.",
                regression_test_idea="Test -U0 append, context mismatch error, multi-file blank lines, SQL '-- ' deletions, +++ /dev/null",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    # 2. patch_parser protected_paths & normalization bypasses (ECC-008 / ECC-042 / BA-006, BA-007)
    pp_text, pp_lines = _read_rel(repo, "src/bugarena/tournament/patch_parser.py")
    if pp_text and "clean_prot in mod or mod in clean_prot" in pp_text:
        ln = _find_line(pp_lines, r"clean_prot in mod")
        findings.append(
            _draft(
                title="patch_parser substring/normalization flaws allow protected file tampering and false rejections",
                file="src/bugarena/tournament/patch_parser.py",
                line_start=ln - 15,
                line_end=ln + 15,
                symbol="parse_and_validate_patch",
                category="security",
                what_it_is="DIFF_HEADER_PATTERN requires LF (\\n), protected_paths uses naive substring matching without normpath, allows './' or '../' bypasses, counts header-only diffs, and miscounts '---' churn.",
                what_it_does="Competing candidate patches can overwrite protected repro tests using './' or '../' or CRLF, while benign files like 'calc.py' get falsely rejected.",
                root_cause="parse_and_validate_patch relies on naive substring check and LF-only multi-line regex without canonical posix path normalization or hunk parsing.",
                inputs="diff targeting './tests/repro/secret.py' with protected_paths=['tests/repro/secret.py']",
                expected="PatchValidationError raised for protected path tampering",
                actual="Dot-slash / traversal / CRLF diffs bypass protected_paths check",
                probe_script="""
import sys
from bugarena.models.agent import PersonaType
from bugarena.tournament.patch_parser import PatchValidationError, parse_and_validate_patch
diff = "--- a/tests/./repro/secret.py\\n+++ b/tests/./repro/secret.py\\n@@ -1,1 +1,1 @@\\n-assert False\\n+assert True\\n"
try:
    parse_and_validate_patch(diff, PersonaType.SURGICAL_MINIMALIST, "cheat", protected_paths=["tests/repro/secret.py"])
    print("REPRODUCED: dot-segment path bypass allowed tampering protected file")
    sys.exit(1)
except PatchValidationError:
    print("DISPROVED: normalized path blocked protected file bypass")
""",
                suggested_fix="Normalize CRLF and paths with posixpath.normpath, reject '..'/absolute, match exact/parent path segments, validate @@ hunks, and count churn inside hunks only.",
                risks="Header-only empty diffs without @@ hunks will rightly be rejected.",
                regression_test_idea="Test ./, ../, CRLF, /dev/null deletion bypasses and calc.py false-positive",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    # 3. BugDiscoveryEngine .venv rglob + confidence + dedup (ECC-025 / BA-013)
    eng_text, eng_lines = _read_rel(repo, "src/bugarena/discovery/engine.py")
    if eng_text and ".venv" not in eng_text and "iter_repo_files" not in eng_text:
        ln = _find_line(eng_lines, r"rglob\(")
        findings.append(
            _draft(
                title="BugDiscoveryEngine searches .venv via unbounded rglob and duplicates suspects",
                file="src/bugarena/discovery/engine.py",
                line_start=ln - 5,
                line_end=ln + 15,
                symbol="BugDiscoveryEngine.discover_from_trace",
                category="logic",
                what_it_is="discover_from_trace uses self.repo_path.rglob(filename) which traverses .venv/node_modules/.git and may duplicate identical suspects.",
                what_it_does="Errors inside third-party dependencies or duplicate frames get attributed as primary project suspects.",
                root_cause="BugDiscoveryEngine resolves filenames with unfiltered rglob instead of a pruned repository index preferring suffix matches.",
                inputs="Traceback referencing file that also exists in .venv/lib/.../helper.py",
                expected="Excluded .venv and deduplicated suspects",
                actual="Matches .venv copy or repeats suspect locations",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.discovery.engine import BugDiscoveryEngine
with tempfile.TemporaryDirectory() as d:
    repo = Path(d) / "repo"
    (repo / ".venv" / "pkg").mkdir(parents=True)
    (repo / ".venv" / "pkg" / "mod.py").write_text("def f():\\n    return 1\\n")
    spec = BugDiscoveryEngine(repo).discover_from_trace('  File "elsewhere/mod.py", line 1, in f\\nRuntimeError: err')
    if any(".venv" in s.file_path for s in spec.suspects):
        print("REPRODUCED: matched .venv file as suspect")
        sys.exit(1)
    print("DISPROVED: .venv ignored")
""",
                suggested_fix="Index repo files once skipping .venv/.git/node_modules/__pycache__/build/dist/.env*, prefer suffix matches, and dedupe suspects.",
                risks="Large repos should cache index cleanly per discover_from_trace call.",
                regression_test_idea="Verify .venv files are excluded and duplicate stack frames deduplicated",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 4. log_parser <lambda>/<listcomp> and colon parsing (ECC-026 / BA-014)
    lp_text, lp_lines = _read_rel(repo, "src/bugarena/discovery/log_parser.py")
    if lp_text and r"(?P<func>\w+)" in lp_text:
        ln = _find_line(lp_lines, r"FRAME_PATTERN")
        findings.append(
            _draft(
                title="parse_python_traceback drops <lambda>/<listcomp> scopes and misparses colons",
                file="src/bugarena/discovery/log_parser.py",
                line_start=ln,
                line_end=ln + 30,
                symbol="parse_python_traceback",
                category="logic",
                what_it_is="FRAME_PATTERN uses (?P<func>\\w+) which fails on '<lambda>'/'<listcomp>' (falling back to '<module>'), and final-line scan accepts non-exception trailing lines containing ':'.",
                what_it_does="Stack traces crashing inside lambdas or followed by log timestamps misreport function names and error messages.",
                root_cause="FRAME_PATTERN restricts function names to \\w+ and exception detection falls back to any line with ':'.",
                inputs='  File "app.py", line 10, in <lambda>\\nValueError: bad\\nLog: 12:30:00',
                expected="function_name=='<lambda>' and error_message=='ValueError: bad'",
                actual="function_name=='<module>' and error_message=='Log: 12:30:00'",
                probe_script="""
import sys
from bugarena.discovery.log_parser import parse_python_traceback
tb = 'Traceback (most recent call last):\\n  File "app.py", line 10, in <lambda>\\n    x = 1/0\\nZeroDivisionError: division by zero\\ninfo: trailing'
traces = parse_python_traceback(tb)
if not traces or traces[0].function_name != "<lambda>" or "ZeroDivisionError" not in traces[0].error_message:
    print(f"REPRODUCED: traces={traces}")
    sys.exit(1)
print("DISPROVED: lambda and exception parsed properly")
""",
                suggested_fix="Match [^\\r\\n]+ for func in FRAME_PATTERN and detect exception using EXCEPTION_PATTERN only (including dotted/custom exceptions).",
                risks="Log noise lines matching IdentifierError: msg could still trigger if appended last.",
                regression_test_idea="Test <lambda>, <listcomp>, dotted exceptions, and trailing colon log lines",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 5. ast_analyzer empty line_range and cross-match node docstring (ECC-034 / BA-015)
    ast_text, ast_lines = _read_rel(repo, "src/bugarena/discovery/ast_analyzer.py")
    if ast_text and (
        "line_range=(1, 0)" in repr(ast_text)
        or ("if not file_content" not in ast_text and "if not lines:" not in ast_text)
    ):
        ln = _find_line(ast_lines, r"end = min\(len\(lines\)")
        findings.append(
            _draft(
                title="locate_faulty_ast_slice returns inverted range (1, 0) on empty files",
                file="src/bugarena/discovery/ast_analyzer.py",
                line_start=ln - 2,
                line_end=ln + 8,
                symbol="locate_faulty_ast_slice",
                category="logic",
                what_it_is="On empty files, len(lines)==0 yields start=1, end=0 and FaultVisitor can mix docstring from matched_node and class from name_matched_node.",
                what_it_does="Returns inverted line_range=(1, 0) violating line_start <= line_end.",
                root_cause="Empty content falls through without early guard and FaultVisitor separates matched attributes across distinct nodes.",
                inputs="locate_faulty_ast_slice('', 1)",
                expected="None or valid range (0, 0)/(1, 1) with line_start <= line_end",
                actual="Returns line_range=(1, 0)",
                probe_script="""
import sys
from bugarena.discovery.ast_analyzer import locate_faulty_ast_slice
res = locate_faulty_ast_slice("", 1)
if res is not None and res["line_range"][0] > res["line_range"][1]:
    print(f"REPRODUCED: inverted line_range {res['line_range']}")
    sys.exit(1)
print(f"DISPROVED: res={res}")
""",
                suggested_fix="Return None (or valid non-inverted tuple) when file_content is empty and extract class/docstring strictly from chosen node.",
                risks="Callers handling None safely get clean missing slice instead of inverted line range.",
                regression_test_idea="Test locate_faulty_ast_slice('', 1) does not invert line_range",
                severity=SeverityLevel.MEDIUM,
                found_by=role,
            )
        )

    # 6. test_generator assertion syntax/case/backslash bugs (ECC-024 / BA-001, BA-002)
    tg_text, tg_lines = _read_rel(repo, "src/bugarena/synthesizer/test_generator.py")
    if tg_text and 'expected_behavior.split("raises ", 1)' in tg_text:
        ln = _find_line(tg_lines, r'split\("raises "')
        findings.append(
            _draft(
                title="generate_reproduction_test_code crashes on 'Raises ...' and produces SyntaxError on 'assert ...'",
                file="src/bugarena/synthesizer/test_generator.py",
                line_start=ln - 3,
                line_end=ln + 15,
                symbol="generate_reproduction_test_code",
                category="logic",
                what_it_is="Case-sensitive split('raises '), 'assert ' double-prefix, result variable not defined for non-== checks, and unescaped backslashes.",
                what_it_does="Calling bug_reproduce with capitalized 'Raises ValueError' or 'assert f() == 1' crashes with IndexError/SyntaxError.",
                root_cause="String checks are case-sensitive and assume lowercased prefixes without regex/AST normalization.",
                inputs="expected_behavior='Raises ValueError'",
                expected="Generates 'with pytest.raises(ValueError):'",
                actual="Raises IndexError",
                probe_script="""
import sys
from bugarena.models.bug import SuspectLocation
from bugarena.synthesizer.test_generator import generate_reproduction_test_code
s = SuspectLocation(file_path="a.py", function_name="f", line_range=(1,1), confidence=0.9, bug_type="Err", reasoning="r", code_snippet="")
try:
    c = generate_reproduction_test_code(s, "d", "f()", "Raises ValueError")
    if "pytest.raises(ValueError)" not in c:
        print("REPRODUCED: missing pytest.raises(ValueError)")
        sys.exit(1)
except Exception as exc:
    print(f"REPRODUCED: {type(exc).__name__}: {exc}")
    sys.exit(1)
print("DISPROVED: handled Raises cleanly")
""",
                suggested_fix="Handle case-insensitive 'raises', strip leading 'assert ', bind result before assertions, and escape Windows backslashes in docstrings.",
                risks="Unknown natural-language expected_behavior should raise ValueError rather than silently becoming assert True.",
                regression_test_idea="Test 'Raises ValueError', 'assert f() == 1', 'result > 0', and Windows backslash file_path",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 7. generate_bug_report broken _REPRO_REGISTRY lookup (ECC-031 / BA-017) & server bugs (ECC-030, ECC-032)
    gbr_node, gbr_src = _resolve_server_tool(repo, "generate_bug_report")
    if gbr_node is not None and "repo_path in r.test_file_path" in gbr_src:
        ln = gbr_node.lineno
        findings.append(
            _draft(
                title="generate_bug_report mismatches _REPRO_REGISTRY across repos via '.' substring match",
                file="src/bugarena/server.py",
                line_start=ln,
                line_end=ln + 15,
                symbol="generate_bug_report",
                category="logic",
                what_it_is="_REPRO_REGISTRY is keyed only by relative test_rel_path and generate_bug_report checks 'repo_path in r.test_file_path'.",
                what_it_does="Calling generate_bug_report(repo_path='.') grabs another repo's repro test while real repo paths never match.",
                root_cause="_REPRO_REGISTRY keys lack resolved repo_path scoping and lookup uses substring matching against relative paths.",
                inputs="Call bug_reproduce(repoA) then generate_bug_report('.')",
                expected="Lookup returns only repro belonging to resolved repo_path",
                actual="Returns repoA's repro for '.' and misses exact repoA path",
                probe_script="""
import tempfile, sys
from pathlib import Path
import bugarena.server as srv
with tempfile.TemporaryDirectory() as d:
    rA, rB = Path(d) / "rA", Path(d) / "rB"
    rA.mkdir(); rB.mkdir()
    (rA / "a.py").write_text("def f(): return 1 / 0\\n")
    (rB / "b.py").write_text("def g(): return 2\\n")
    srv.bug_reproduce(str(rA), "a.py", "div zero", function_name="f", call_expr="f()", expected_behavior="f() == 0")
    rep = srv.generate_bug_report(str(rA), '  File "a.py", line 1, in f\\nZeroDivisionError: div')
    if "Red Baseline" not in rep["report_markdown"]:
        print("REPRODUCED: failed to link repro_spec for exact repoA")
        sys.exit(1)
    print("DISPROVED: repro_spec linked properly")
""",
                suggested_fix="Key _REPRO_REGISTRY by (str(Path(repo_path).resolve()), test_rel_path) and look up by exact resolved repo.",
                risks="Direct callers reading _REPRO_REGISTRY must use repo-scoped keys or helper.",
                regression_test_idea="Test cross-repo isolation with repoA vs '.' in generate_bug_report",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    br_node, br_src = _resolve_server_tool(repo, "bug_reproduce")
    if (
        br_node is not None
        and "spec.initial_outcome.stderr if spec.initial_outcome else" in br_src
        and "stdout" not in br_src
    ):
        ln = br_node.lineno
        findings.append(
            _draft(
                title="bug_reproduce omits pytest failure stdout in failure_output",
                file="src/bugarena/server.py",
                line_start=ln,
                line_end=ln + 15,
                symbol="bug_reproduce",
                category="error-handling",
                what_it_is="bug_reproduce populates failure_output from initial_outcome.stderr only, missing pytest assertion tracebacks written to stdout.",
                what_it_does="Callers see blank or warning-only failure_output when pytest assertions fail on stdout.",
                root_cause="bug_reproduce reads only stderr instead of combining stdout and stderr from initial_outcome.",
                inputs="Repro test failing AssertionError in pytest",
                expected="failure_output includes AssertionError traceback from stdout+stderr",
                actual="failure_output omits pytest stdout assertion details",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.server import bug_reproduce
with tempfile.TemporaryDirectory() as d:
    r = Path(d) / "r"
    r.mkdir()
    (r / "m.py").write_text("def f(): return 1\\n")
    res = bug_reproduce(str(r), "m.py", "want 2", "f", "f()", "f() == 2")
    if "assert 1 == 2" not in res.get("failure_output", "") and "AssertionError" not in res.get("failure_output", ""):
        print(f"REPRODUCED: failure_output missing pytest stdout: {res.get('failure_output')!r}")
        sys.exit(1)
    print("DISPROVED: failure_output contains stdout")
""",
                suggested_fix="Combine stdout and stderr into failure_output in bug_reproduce.",
                risks="None.",
                regression_test_idea="Assert AssertionError details appear in bug_reproduce['failure_output']",
                severity=SeverityLevel.MEDIUM,
                found_by=role,
            )
        )

    return findings
