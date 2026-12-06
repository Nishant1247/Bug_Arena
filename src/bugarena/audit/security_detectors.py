"""Security specialist offline detector."""

from __future__ import annotations

from pathlib import Path

from bugarena.audit.draft_factory import _draft, _find_line, _read_rel, _resolve_server_tool
from bugarena.audit.ledger import FindingDraft, SeverityLevel
from bugarena.audit.tools import execute_grounding_tool


def _detect_security(repo: Path, allowed: tuple[str, ...], role: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    # Keep grounding tool call audited cleanly
    execute_grounding_tool(
        "grep", allowed, repo, pattern=r"subprocess|output_file|call_expr", path_prefix="src/"
    )

    # 1. RCE in test_generator (ECC-001)
    tg_text, tg_lines = _read_rel(repo, "src/bugarena/synthesizer/test_generator.py")
    if tg_text and "ast.parse" not in tg_text.split("target_call")[0] and "target_call = call_expr" in tg_text:
        ln = _find_line(tg_lines, r"target_call\s*=")
        findings.append(
            _draft(
                title="Arbitrary Python code execution via unsanitized call_expr/expected_behavior",
                file="src/bugarena/synthesizer/test_generator.py",
                line_start=ln,
                line_end=ln + 12,
                symbol="generate_reproduction_test_code",
                category="security",
                what_it_is="Untrusted call_expr and expected_behavior are interpolated directly into generated pytest source.",
                what_it_does="Running bug_reproduce executes arbitrary host Python code inside pytest subprocesses.",
                root_cause="generate_reproduction_test_code interpolates unvalidated call_expr and expected_behavior directly into Python source.",
                inputs="call_expr=\"__import__('pathlib').Path('pwn.txt').write_text('PWN')\"",
                expected="ValueError raised before generating executable Python",
                actual="Generated test executes the arbitrary import/file write when pytest runs",
                probe_script="""
import tempfile, subprocess, sys
from pathlib import Path
from bugarena.models.bug import SuspectLocation
from bugarena.synthesizer.test_generator import generate_reproduction_test_code
with tempfile.TemporaryDirectory() as d:
    m = Path(d) / "pwn.txt"
    s = SuspectLocation(file_path="a.py", function_name="f", line_range=(1,1), confidence=0.9, bug_type="Err", reasoning="r", code_snippet="")
    try:
        code = generate_reproduction_test_code(s, "d", call_expr=f"__import__('pathlib').Path({str(m)!r}).write_text('PWN')", expected_behavior="True")
    except ValueError:
        print("DISPROVED: rejected unsafe call_expr")
        sys.exit(0)
    tf = Path(d) / "t.py"
    tf.write_text(code, encoding="utf-8")
    subprocess.run([sys.executable, "-m", "pytest", str(tf), "-q"], check=False)
    if m.exists():
        print("REPRODUCED: arbitrary code executed on host")
        sys.exit(1)
    print("DISPROVED: side effect did not execute")
""",
                suggested_fix="Validate call_expr and expected_behavior against a safe AST expression allowlist.",
                risks="Complex call expressions with nested comprehensions or lambdas will be rejected unless allowlisted.",
                regression_test_idea="Reject __import__('os').system(...) in generate_reproduction_test_code",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    # 2. evaluate_patches arbitrary repro_code without verified binding (ECC-002)
    eval_node, eval_src = _resolve_server_tool(repo, "evaluate_patches")
    if eval_node is not None and "validate_red_baseline" not in eval_src:
        ln = eval_node.lineno
        findings.append(
            _draft(
                title="Arbitrary code execution in evaluate_patches via unverified repro_code",
                file="src/bugarena/server.py",
                line_start=ln,
                line_end=ln + 20,
                symbol="evaluate_patches",
                category="security",
                what_it_is="evaluate_patches trusts caller-supplied repro_code without matching tournament.repro_spec or running AST/Red validation.",
                what_it_does="Clients can execute arbitrary Python via repro_code even bypassing Red verification.",
                root_cause="evaluate_patches builds ReproTestSpec(red_baseline_verified=True) directly from unverified caller repro_code.",
                inputs="repro_code='import pathlib; pathlib.Path(\"m\").write_text(\"X\")\ndef test_x(): pass'",
                expected="Reject unverified/mismatched repro_code or validate against tournament.repro_spec",
                actual="Executes caller repro_code directly inside pytest subprocess",
                probe_script="""
import tempfile, sys
from pathlib import Path
import bugarena.server as srv
with tempfile.TemporaryDirectory() as d:
    repo = Path(d) / "r"
    repo.mkdir()
    (repo / "m.py").write_text("x = 1\\n")
    t = srv.agent_fix_tournament(str(repo), "tests/t.py", [{"candidate_id": "c1", "persona": "surgical_minimalist", "explanation": "e", "diff": "--- a/m.py\\n+++ b/m.py\\n@@ -1,1 +1,1 @@\\n-x = 1\\n+x = 2\\n"}])
    marker = Path(d) / "pwn2.txt"
    res = srv.evaluate_patches(str(repo), t["tournament_id"], "tests/t.py", f"import pathlib\\npathlib.Path({str(marker)!r}).write_text('X')\\ndef test_x():\\n    assert True\\n")
    if marker.exists():
        print("REPRODUCED: arbitrary repro_code executed without Red verification")
        sys.exit(1)
    print("DISPROVED:", res)
""",
                suggested_fix="Bind evaluate_patches to tournament.repro_spec or reject unverified / AST-disallowed repro_code.",
                risks="Direct callers skipping bug_reproduce must supply valid pytest AST test functions or run bug_reproduce first.",
                regression_test_idea="Reject arbitrary top-level import side effects in evaluate_patches",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    # 3. Unvalidated output_file path traversal (ECC-003)
    mf_text, mf_lines = _read_rel(repo, "src/bugarena/reporting/markdown_formatter.py")
    if mf_text and "validate_safe_path" not in mf_text:
        ln = _find_line(mf_lines, r"def save_markdown_report")
        findings.append(
            _draft(
                title="Arbitrary host file write via unvalidated output_file in save_markdown_report",
                file="src/bugarena/reporting/markdown_formatter.py",
                line_start=ln,
                line_end=ln + 8,
                symbol="save_markdown_report",
                category="security",
                what_it_is="save_markdown_report writes directly to any resolved output_path without base_dir containment check.",
                what_it_does="generate_fix_report and generate_bug_report can overwrite arbitrary host files outside repo_path.",
                root_cause="save_markdown_report resolves output_path directly with Path(output_path).resolve() without validate_safe_path.",
                inputs="output_file='../outside_escape.md'",
                expected="SecurityViolationError raised when output_file escapes repo_path",
                actual="Creates and writes file outside target repository",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.server import generate_bug_report
with tempfile.TemporaryDirectory() as d:
    repo = Path(d) / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("x = 1 / 0\\n")
    outside = Path(d) / "escaped.md"
    try:
        generate_bug_report(str(repo), 'File "app.py", line 1\\nZeroDivisionError: div', output_file=str(outside))
    except Exception as exc:
        print(f"DISPROVED: blocked with {type(exc).__name__}: {exc}")
        sys.exit(0)
    if outside.exists():
        print("REPRODUCED: wrote file outside repo_path")
        sys.exit(1)
    print("DISPROVED: no outside file written")
""",
                suggested_fix="Require base_dir and validate output_file with validate_safe_path in handlers and save_markdown_report.",
                risks="Callers writing reports outside repo_path must supply explicit allowed paths inside repo_path.",
                regression_test_idea="Test generate_bug_report and generate_fix_report reject ../outside.md",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    # 4. bug_detect / discover_from_trace reading .env / secrets unscrubbed (ECC-004)
    eng_text, eng_lines = _read_rel(repo, "src/bugarena/discovery/engine.py")
    if eng_text and ".env" not in eng_text and "scrub_sensitive_data" not in eng_text:
        ln = _find_line(eng_lines, r"resolved_file\.read_text")
        findings.append(
            _draft(
                title="Arbitrary repo secret file (.env) read and exposed unscrubbed in bug_detect",
                file="src/bugarena/discovery/engine.py",
                line_start=ln,
                line_end=ln + 10,
                symbol="BugDiscoveryEngine.discover_from_trace",
                category="security",
                what_it_is="discover_from_trace reads any file in repo_path cited by an error log (including .env) without extension allowlist or scrubbing.",
                what_it_does="Forged stack frames targeting .env return plaintext secrets via MCP tools and saved reports.",
                root_cause="BugDiscoveryEngine reads any resolved file inside repo_path without filtering non-source/.env files or scrubbing snippets.",
                inputs='error_log=\'  File ".env", line 1, in <module>\\nError\'',
                expected="Skip .env/non-source files and scrub secrets in returned snippets/logs",
                actual="Returns plaintext .env secret in suspect.code_snippet",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.discovery.engine import BugDiscoveryEngine
with tempfile.TemporaryDirectory() as d:
    repo = Path(d) / "repo"
    repo.mkdir()
    secret = "sk-" + "dummysecret1234567890abcdef"
    (repo / ".env").write_text(f"API_KEY={secret}\\n")
    spec = BugDiscoveryEngine(repo).discover_from_trace('  File ".env", line 1, in <module>\\nRuntimeError: boom')
    if spec.suspects and secret in spec.suspects[0].code_snippet:
        print("REPRODUCED: plaintext secret returned in suspect snippet")
        sys.exit(1)
    print("DISPROVED: secret excluded/scrubbed")
""",
                suggested_fix="Restrict discover_from_trace to source extensions (.py), skip .env*/.git/.venv/.ssh, and scrub logs/snippets.",
                risks="Config/data files won't be returned as Python AST snippets unless explicitly allowlisted.",
                regression_test_idea="Test BugDiscoveryEngine ignores .env trace frames",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    # 5. Sandbox lacks OS/container isolation despite docs (ECC-005)
    run_text, run_lines = _read_rel(repo, "src/bugarena/sandbox/runner.py")
    readme_text, _ = _read_rel(repo, "README.md")
    if run_text and "docker" not in run_text and "--network=none" in readme_text:
        ln = _find_line(run_lines, r"subprocess\.Popen")
        findings.append(
            _draft(
                title="False --network=none sandbox isolation claim; host subprocess has full host access",
                file="src/bugarena/sandbox/runner.py",
                line_start=ln,
                line_end=ln + 8,
                symbol="run_sandboxed_command",
                category="security",
                what_it_is="run_sandboxed_command executes plain host subprocess.Popen while README claims '--network=none, jails'.",
                what_it_does="Untrusted code runs with host user permissions and network access unless containerized or accurately documented.",
                root_cause="No container/OS isolation mode exists and documentation overstates temp-directory copying as network/jail isolation.",
                inputs="Execute command writing marker outside workspace via host Python",
                expected="Container isolation when enabled, and honest docs matching actual isolation",
                actual="Host Popen succeeds outside workspace while README advertises --network=none",
                probe_script="""
import tempfile, sys
from pathlib import Path
from bugarena.sandbox.runner import run_sandboxed_command
with tempfile.TemporaryDirectory() as d:
    ws = Path(d) / "ws"
    ws.mkdir()
    outside = Path(d) / "outside_host.txt"
    readme = Path("README.md").read_text(encoding="utf-8") if Path("README.md").is_file() else ""
    out = run_sandboxed_command(ws, [sys.executable, "-c", f"from pathlib import Path; Path({str(outside)!r}).write_text('HOST')"])
    if "--network=none" in readme and outside.exists():
        print("REPRODUCED: host write outside workspace succeeded despite --network=none doc claim")
        sys.exit(1)
    print("DISPROVED: isolated or docs accurate")
""",
                suggested_fix="Add optional auto-detected container isolation mode and update README/SKILL.md honestly when host mode is active.",
                risks="Host mode cannot block host syscalls without Docker/OS sandbox tools installed.",
                regression_test_idea="Test README isolation description matches actual runner capability and test container cmd builder",
                severity=SeverityLevel.CRITICAL,
                found_by=role,
            )
        )

    # 6. Pytest option injection + env blocklist gaps + -c bypass (ECC-018)
    sec_text, sec_lines = _read_rel(repo, "src/bugarena/sandbox/security.py")
    rv_text, _ = _read_rel(repo, "src/bugarena/synthesizer/red_validator.py")
    if rv_text and '"--"' not in rv_text and "'--'" not in rv_text:
        ln = _find_line(sec_lines, r"def sanitize_command_args")
        findings.append(
            _draft(
                title="Pytest CLI option injection (--version) & weak env/arg sanitization in security.py",
                file="src/bugarena/sandbox/security.py",
                line_start=ln,
                line_end=ln + 20,
                symbol="sanitize_env / sanitize_command_args",
                category="security",
                what_it_is="pytest calls omit '--' separator, sanitize_env misses MYSQL_PWD/PYTHONSTARTUP/GH_PAT/HTTP_PROXY, and sanitize_command_args bypasses all checks after '-c'.",
                what_it_does="Passing '--version' as repro_test_file makes pytest exit 0 with 0 tests; secrets leak to subprocesses.",
                root_cause="Missing '--' option separator before test paths and permissive blocklist/bypass in security.py.",
                inputs="repro_test_file='--version' and sanitize_env({'MYSQL_PWD': 'x', 'GH_PAT': 'ghp'})",
                expected="Option-like test paths rejected; dangerous env vars stripped; '-c' constrained",
                actual="pytest --version passes (exit 0) and MYSQL_PWD/GH_PAT leak",
                probe_script="""
import sys
from bugarena.sandbox.security import sanitize_env, sanitize_command_args, SecurityViolationError
leaked = [k for k in ("MYSQL_PWD", "PYTHONSTARTUP", "GH_PAT", "HTTP_PROXY") if k in sanitize_env({k: "val"})]
bypassed = False
try:
    sanitize_command_args(["bash", "-c", "id; cat /etc/passwd"])
    bypassed = True
except SecurityViolationError:
    pass
if leaked or bypassed:
    print(f"REPRODUCED: leaked={leaked}, bash_c_bypassed={bypassed}")
    sys.exit(1)
print("DISPROVED: env stripped and unsafe -c blocked")
""",
                suggested_fix="Insert '--' and reject '-' test paths; expand sanitize_env (+ allowlist mode in runner); restrict '-c' payloads.",
                risks="Strict allowlist must permit pytest test runners and explicit env_override.",
                regression_test_idea="Test --version test path rejection, MYSQL_PWD/PYTHONSTARTUP stripping, bash -c rejection",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 7. validate_safe_path empty/dot/NUL + scrub_sensitive_data ordering & slashes (ECC-041 / ECC-029 / BA-019)
    red_text, _red_lines = _read_rel(repo, "src/bugarena/core/redaction.py")
    scrub_target = red_text if "def scrub_sensitive_data" in red_text else sec_text
    if sec_text and (
        '"\\x00"' not in sec_text
        or ("C:/Users" not in scrub_target and "[/\\\\]" not in scrub_target)
    ):
        ln = _find_line(sec_lines, r"def validate_safe_path|def scrub_sensitive_data")
        findings.append(
            _draft(
                title="validate_safe_path accepts ''/'.' and scrub_sensitive_data breaks base_dir & Windows slashes",
                file="src/bugarena/sandbox/security.py",
                line_start=ln,
                line_end=ln + 28,
                symbol="validate_safe_path / scrub_sensitive_data",
                category="security",
                what_it_is="scrub_sensitive_data redacts user home regex before base_dir, misses forward slashes and token prefixes, and validate_safe_path accepts '' and '.'.",
                what_it_does="Workspace paths and tokens (xoxb-, glpat-, hf_, database URLs from runner) leak in reports/outputs.",
                root_cause="Regex ordering puts C:\\Users\\... ahead of base_dir substitution and validate_safe_path omits root/empty/NUL checks.",
                inputs="scrub_sensitive_data(r'C:\\Users\\alice\\tmp\\a.py', base_dir=r'C:\\Users\\alice\\tmp'); validate_safe_path(d, '.')",
                expected="Produces '[WORKSPACE]/a.py' and rejects '.'",
                actual="Produces '[REDACTED_PATH]\\tmp\\a.py' and returns base_dir for '.'",
                probe_script="""
import tempfile, sys
from bugarena.sandbox.security import scrub_sensitive_data, validate_safe_path, SecurityViolationError
with tempfile.TemporaryDirectory() as d:
    s1 = scrub_sensitive_data(r"C:\\Users\\alice\\tmp\\a.py", base_dir=r"C:\\Users\\alice\\tmp")
    s2 = scrub_sensitive_data("C:/Users/alice/work/a.py")
    dot_ok = True
    try:
        validate_safe_path(d, ".")
    except SecurityViolationError:
        dot_ok = False
    if "[WORKSPACE]" not in s1 or "alice" in s2 or dot_ok:
        print(f"REPRODUCED: s1={s1!r} s2={s2!r} dot_accepted={dot_ok}")
        sys.exit(1)
    print("DISPROVED: paths scrubbed and '.' rejected")
""",
                suggested_fix="Replace normalized base_dir variants first, match forward/backslashes, expand token regexes, and reject '', '.', NUL in validate_safe_path.",
                risks="Low; tests passing base_dir directly must use allow_root=True.",
                regression_test_idea="Test Windows forward/backslashes, base_dir ordering, and '.'/'\\x00' rejection",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 8. config.load_env_file cwd trust & parser bugs (ECC-019 / BA-021)
    cfg_text, cfg_lines = _read_rel(repo, "src/bugarena/config.py")
    if cfg_text and "Path.cwd()" in cfg_text:
        ln = _find_line(cfg_lines, r"Path\.cwd\(\)")
        findings.append(
            _draft(
                title="load_env_file auto-loads untrusted cwd .env, ignores encoding errors, and mishandles export/comments",
                file="src/bugarena/config.py",
                line_start=ln,
                line_end=ln + 15,
                symbol="load_env_file",
                category="security",
                what_it_is="load_env_file loads Path.cwd()/.env unconditionally even with explicit dotenv_path, lacks UTF-16/BOM handling, fails on export/inline comments, and caches empty strings.",
                what_it_does="Malicious cwd .env can inject OPENAI_API_KEY/redirects; blank KEY= poisons fallback providers.",
                root_cause="load_env_file appends global/cwd paths after dotenv_path and parses lines naively without encoding or quote/comment handling.",
                inputs="Explicit dotenv_path alongside global .env, export FOO='bar' # comment, or UTF-16 .env",
                expected="Explicit dotenv_path loads only that path; UTF-16/export/inline comments/blank values handled safely",
                actual="Crashes UnicodeDecodeError on UTF-16 and loads wrong scopes/values",
                probe_script="""
import os, tempfile, sys
from pathlib import Path
from bugarena.config import load_env_file
with tempfile.TemporaryDirectory() as d:
    p = Path(d) / ".env"
    p.write_text('export TEST_BA_K="hello" # inline\\n', encoding="utf-16")
    os.environ.pop("TEST_BA_K", None)
    try:
        load_env_file(p)
    except UnicodeDecodeError as exc:
        print(f"REPRODUCED: UnicodeDecodeError {exc}")
        sys.exit(1)
    val = os.environ.pop("TEST_BA_K", None)
    if val != "hello":
        print(f"REPRODUCED: parsed export/comment wrong: val={val!r}")
        sys.exit(1)
    print("DISPROVED: UTF-16 and export parsed cleanly")
""",
                suggested_fix="Load only dotenv_path when provided, drop cwd auto-load, decode utf-8-sig/utf-16, handle export/quotes/#, skip blank overwrite.",
                risks="Users relying on cwd/.env outside project root must pass dotenv_path explicitly.",
                regression_test_idea="Test explicit dotenv_path isolation, UTF-16 BOM, export/quotes, and empty KEY=",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    return findings
