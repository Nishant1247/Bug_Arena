"""Tier 2: Path traversal, symlink, option injection, and payload/diff/cap boundary tests."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from conftest import StdioMCPClient, cli_launch_variants, make_audit_repo, make_calc_repo

from bugarena import rpc_worker as srv
from bugarena.browser.questionnaire import SessionManager
from bugarena.evaluation.test_runner import ExecutionOutcome
from bugarena.models.agent import PersonaType
from bugarena.sandbox.manager import EphemeralSandboxManager
from bugarena.sandbox.security import SecurityViolationError, validate_safe_path
from bugarena.tournament.patch_parser import PatchValidationError, parse_and_validate_patch
from bugarena.watch.control import RunController
from bugarena.watch.events import RunEventBus


def _simple_calc_diff() -> str:
    return (
        "--- a/src/calc.py\n"
        "+++ b/src/calc.py\n"
        "@@ -5,2 +5,4 @@\n"
        "     def divide(self, a: float, b: float) -> float:\n"
        "-        return a / b\n"
        "+        if b == 0:\n"
        "+            return 0.0\n"
        "+        return a / b\n"
    )


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "bad\x00file.txt",
        "../outside.md",
        "sub/../../outside.md",
        ".",
    ],
)
def test_validate_safe_path_rejects_traversal_null_empty_and_root(
    tmp_path: Path,
    bad_target: str,
) -> None:
    base = tmp_path / "repo"
    base.mkdir()
    with pytest.raises(SecurityViolationError):
        validate_safe_path(base, bad_target, allow_root=False)


def test_validate_safe_path_rejects_absolute_escape_and_symlink_escape(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    base = tmp_path / "repo"
    base.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("secret", encoding="utf-8")

    with pytest.raises(SecurityViolationError):
        validate_safe_path(base, str(outside))

    # Real symlink test when OS allows unprivileged symlink creation
    link_path = base / "link_out.txt"
    try:
        link_path.symlink_to(outside)
    except OSError:
        pass
    else:
        with pytest.raises(SecurityViolationError):
            validate_safe_path(base, "link_out.txt")

    # Deterministic symlink resolution escape test independent of Windows SeCreateSymbolicLinkPrivilege
    orig_resolve = Path.resolve

    def _fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "sneaky_link.txt":
            return outside
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _fake_resolve)
    with pytest.raises(SecurityViolationError):
        validate_safe_path(base, "sneaky_link.txt")


@pytest.mark.asyncio
async def test_server_report_tools_block_output_file_traversal(tmp_path: Path) -> None:
    repo = make_calc_repo(tmp_path)
    tourn_res = srv.agent_fix_tournament(
        repo_path=str(repo),
        repro_test_file="tests/repro/test_div.py",
        candidate_patches_raw=[
            {"candidate_id": "c1", "persona": "surgical_minimalist", "diff": _simple_calc_diff()}
        ],
    )
    tid = tourn_res["tournament_id"]

    for fmt in ("markdown", "json", "diff"):
        with pytest.raises(SecurityViolationError):
            srv.generate_fix_report(tid, format=fmt, output_file="../evil_fix_report.md")

    with pytest.raises(SecurityViolationError):
        srv.generate_bug_report(
            repo_path=str(repo),
            error_log="ZeroDivisionError: division by zero",
            output_file="../evil_bug_report.md",
        )

    audit_repo = make_audit_repo(tmp_path)
    started = await srv.audit_start(str(audit_repo), agents=["python-reviewer"])
    with pytest.raises(SecurityViolationError):
        await srv.audit_report(started["run_id"], format="markdown", output_file="../evil_audit.md")


@pytest.mark.asyncio
async def test_option_and_run_id_injection_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="cannot start with '-'"):
        srv.bug_detect("-rf", "ZeroDivisionError")
    with pytest.raises(ValueError, match="cannot start with '-'"):
        srv.bug_reproduce("-rf", "src/calc.py", "div zero")
    with pytest.raises(ValueError, match="cannot start with '-'"):
        srv.generate_bug_report("-rf", "ZeroDivisionError")
    with pytest.raises(ValueError, match="cannot start with '-'"):
        await srv.audit_start("-rf")
    with pytest.raises(ValueError, match="Invalid project_path"):
        await srv.project_audit_start("-rf")

    tourn_err = srv.agent_fix_tournament("-rf", "tests/test_calc.py", [])
    assert "error" in tourn_err and "cannot start with '-'" in tourn_err["error"]

    for bad_rid in ("", "-bad"):
        with pytest.raises(ValueError):
            await srv.audit_round(bad_rid)
        with pytest.raises(ValueError):
            await srv.audit_status(bad_rid)
        with pytest.raises(ValueError):
            await srv.fix_loop_start(bad_rid)

    mgr = SessionManager(default_output_root=tmp_path)
    for bad_sess_rid in ("../evil", "-bad", "bad/id"):
        with pytest.raises(ValueError):
            mgr.session_confirm({"run_id": bad_sess_rid, "site_url": "http://127.0.0.1:9000"})
    with pytest.raises(ValueError):
        mgr.session_confirm({"run_id": "dup_1", "site_url": "ftp://example.com"})
    mgr.session_confirm({"run_id": "dup_1", "site_url": "http://127.0.0.1:9000"})
    with pytest.raises(ValueError, match="already exists"):
        mgr.session_confirm({"run_id": "dup_1", "site_url": "http://127.0.0.1:9000"})


def test_patch_parser_and_sandbox_reject_traversal_and_protected_files(tmp_path: Path) -> None:
    bad_diffs = [
        "--- a/../outside.py\n+++ b/../outside.py\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a//etc/passwd\n+++ b//etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
        "--- a/C:\\evil.py\n+++ b/C:\\evil.py\n@@ -1 +1 @@\n-a\n+b\n",
    ]
    for diff in bad_diffs:
        with pytest.raises(PatchValidationError):
            parse_and_validate_patch(diff, PersonaType.SURGICAL_MINIMALIST, "bad diff")

    protected_diff = (
        "--- a/tests/repro/test_issue.py\n"
        "+++ b/tests/repro/test_issue.py\n"
        "@@ -1 +1 @@\n"
        "-assert False\n"
        "+assert True\n"
    )
    with pytest.raises(PatchValidationError, match="protected test file"):
        parse_and_validate_patch(
            protected_diff,
            PersonaType.SURGICAL_MINIMALIST,
            "modifies protected test",
            protected_paths=["tests/repro/test_issue.py"],
        )

    repo = make_calc_repo(tmp_path)
    sb_mgr = EphemeralSandboxManager(repo)
    traversal_diff = "--- a/../outside.py\n+++ b/../outside.py\n@@ -1 +1 @@\n-a\n+b\n"
    with sb_mgr.create_sandbox() as sandbox_dir, pytest.raises(SecurityViolationError):
        sb_mgr.apply_patch(sandbox_dir, traversal_diff)


def test_tournament_candidate_count_and_diff_size_boundaries(tmp_path: Path) -> None:
    repo = make_calc_repo(tmp_path)
    base_diff = _simple_calc_diff()

    # 20 valid candidates accepted, 21 rejected
    cands_20 = [
        {"candidate_id": f"c_{i}", "persona": "surgical_minimalist", "diff": base_diff}
        for i in range(20)
    ]
    ok_res = srv.agent_fix_tournament(str(repo), "tests/repro/test_div.py", cands_20)
    assert ok_res["candidate_count"] == 20

    cands_21 = [*cands_20, {"candidate_id": "c_20", "persona": "surgical_minimalist", "diff": base_diff}]
    err_21 = srv.agent_fix_tournament(str(repo), "tests/repro/test_div.py", cands_21)
    assert "Too many candidate patches" in err_21["error"]

    # Diff size boundary: >200_000 rejected, <=200_000 passes size check
    exact_200k_diff = (
        "--- a/src/calc.py\n"
        "+++ b/src/calc.py\n"
        "@@ -4,2 +4,5 @@\n"
        "     def divide(self, a: float, b: float) -> float:\n"
        "-        return a / b\n"
        "+        if b == 0:\n"
        "+            return 0.0\n"
        "+        "
    )
    rem = 200_000 - len(exact_200k_diff) - len("return a / b\n")
    exact_200k_diff = exact_200k_diff + ("#" + "x" * (rem - 10) + "\n        ") + "return a / b\n"
    assert len(exact_200k_diff) <= 200_000
    ok_200k = srv.agent_fix_tournament(
        str(repo),
        "tests/repro/test_div.py",
        [{"candidate_id": "big_ok", "persona": "surgical_minimalist", "diff": exact_200k_diff}],
    )
    assert ok_200k.get("candidate_count") == 1

    oversized_diff = base_diff + "+" + ("y" * 200_001) + "\n"
    err_big = srv.agent_fix_tournament(
        str(repo),
        "tests/repro/test_div.py",
        [{"candidate_id": "too_big", "persona": "surgical_minimalist", "diff": oversized_diff}],
    )
    assert err_big == {"error": "Candidate diff exceeds 200KB limit."}

    # Invalid item structures, persona, candidate_id types, duplicates
    assert "error" in srv.agent_fix_tournament(str(repo), "tests/repro/t.py", ["not-a-dict"])  # type: ignore[list-item]
    assert "error" in srv.agent_fix_tournament(
        str(repo), "tests/repro/t.py", [{"candidate_id": "x", "diff": base_diff, "persona": "wizard"}]
    )
    assert "error" in srv.agent_fix_tournament(
        str(repo), "tests/repro/t.py", [{"candidate_id": 123, "diff": base_diff}]  # type: ignore[dict-item]
    )
    assert "error" in srv.agent_fix_tournament(
        str(repo),
        "tests/repro/t.py",
        [
            {"candidate_id": "dup", "diff": base_diff},
            {"candidate_id": "dup", "diff": base_diff},
        ],
    )


def test_autonomous_repair_truncates_21_candidates_with_warning(tmp_path: Path) -> None:
    repo = make_calc_repo(tmp_path)
    diff = _simple_calc_diff()
    cands = [
        {"candidate_id": f"c_{i}", "persona": "surgical_minimalist", "diff": diff}
        for i in range(21)
    ]
    err_log = (
        'Traceback (most recent call last):\n'
        '  File "src/calc.py", line 6, in divide\n'
        '    return a / b\n'
        "ZeroDivisionError: division by zero\n"
    )
    res = srv.bugarena_autonomous_repair(
        repo_path=str(repo),
        error_log=err_log,
        bug_description="divide by zero",
        candidate_patches_raw=cands,
        call_expr="Calculator().divide(10, 0)",
        expected_behavior="Calculator().divide(10, 0) == 0.0",
    )
    assert res["warning"] == "Truncated candidate_patches_raw from 21 to 20."
    assert len(res["leaderboard"]) == 20
    assert res["champion_candidate_id"] is not None


def test_bug_detect_bounds_and_run_controller_limits(tmp_path: Path) -> None:
    repo = make_calc_repo(tmp_path)
    prefix_noise = "INFO boot\n" * 10000
    assert len(prefix_noise) > 65536
    tail_tb = (
        'Traceback (most recent call last):\n'
        '  File "src/calc.py", line 6, in divide\n'
        '    return a / b\n'
        "ZeroDivisionError: division by zero\n"
    )
    res_min = srv.bug_detect(str(repo), prefix_noise + tail_tb, max_candidates=0)
    assert len(res_min["suspects"]) == 1
    assert res_min["suspects"][0]["file_path"] == "src/calc.py"

    res_max = srv.bug_detect(str(repo), tail_tb, max_candidates=99)
    assert 1 <= len(res_max["suspects"]) <= 10

    bus = RunEventBus(tmp_path)
    ctrl = RunController(event_bus=bus)
    with pytest.raises(ValueError, match="empty"):
        ctrl.add_note("")
    with pytest.raises(ValueError, match="empty"):
        ctrl.add_note("   \t\n  ")
    ctrl.add_note("A" * 1500)
    notes = [e for e in bus.poll() if e.kind == "note"]
    assert len(notes) == 1 and len(notes[0].message) == 1000

    with pytest.raises(ValueError):
        ctrl.set_speed(0.9)
    with pytest.raises(ValueError):
        ctrl.set_speed(10.1)
    assert ctrl.set_speed(1.0) == 1.0
    assert ctrl.set_speed(10.0) == 10.0

    # Ensure ExecutionOutcome helper import stays exercised cleanly
    assert ExecutionOutcome(exit_code=0, stdout="", stderr="", duration_seconds=0.0).exit_code == 0


@pytest.mark.parametrize(("variant_name", "cmd"), cli_launch_variants())
def test_stdio_tools_call_masks_internal_errors_without_traceback(
    tmp_path: Path,
    variant_name: str,
    cmd: list[str] | None,
) -> None:
    if cmd is None:
        pytest.skip(f"{variant_name} executable not installed in PATH or venv")

    with StdioMCPClient(cmd, cwd=tmp_path) as client:
        client.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "e2e-err-mask", "version": "1.0.0"},
            },
            req_id=1,
        )
        client.notify("notifications/initialized")

        err_res = client.request(
            "tools/call",
            {"name": "bug_detect", "arguments": {"repo_path": "-bad", "error_log": "err"}},
            req_id=2,
        )
        assert err_res["result"].get("isError") is True
        msg = err_res["result"]["content"][0]["text"]
        assert "Traceback" not in msg
        assert "Error executing tool bug_detect" in msg

        rc, _stderr_text = client.close_cleanly()

    assert rc == 0


def test_bug_reproduce_accepts_oversized_description_safely(tmp_path: Path) -> None:
    repo = make_calc_repo(tmp_path)
    long_desc = "divide by zero " * 5000
    res: dict[str, Any] = srv.bug_reproduce(
        repo_path=str(repo),
        suspect_file="src/calc.py",
        bug_description=long_desc,
        function_name="divide",
        call_expr="Calculator().divide(10, 0)",
        expected_behavior="Calculator().divide(10, 0) == 0.0",
    )
    assert res["status"] == "REPRODUCED_RED"
    assert res["red_baseline_verified"] is True
