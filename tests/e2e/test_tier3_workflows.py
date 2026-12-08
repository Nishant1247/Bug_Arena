"""Tier 3: Cross-feature end-to-end offline workflows (Use Case 1 & Use Case 2)."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import (
    make_audit_repo,
    make_calc_repo,
    make_dummy_chrome,
    patch_offline_browser_cursor,
    serve_fixture_site,
)

from bugarena import rpc_worker as srv
from bugarena.audit.fix_loop import run_fix_loop_session
from bugarena.evaluation.test_runner import ExecutionOutcome
from bugarena.sandbox.security import SecurityViolationError
from bugarena.skills_merge import merge_both_skills
from bugarena.skills_merge.pipeline import BUGARENA_PRIMARY_TOOLS


def test_tier3_bug_repair_lifecycle_and_gravitas_gate(tmp_path: Path) -> None:
    """T3.1: bug_detect -> bug_reproduce -> agent_fix_tournament -> evaluate_patches -> generate_fix_report + generate_bug_report."""
    repo = make_calc_repo(tmp_path)
    err_log = (
        'Traceback (most recent call last):\n'
        '  File "src/calc.py", line 6, in divide\n'
        '    return a / b\n'
        "ZeroDivisionError: division by zero\n"
    )

    det = srv.bug_detect(str(repo), err_log, hint="zero divisor")
    assert det["suspects"][0]["file_path"] == "src/calc.py"
    assert det["suspects"][0]["function_name"] == "divide"
    assert det["trace_count"] >= 1

    repro = srv.bug_reproduce(
        repo_path=str(repo),
        suspect_file=det["suspects"][0]["file_path"],
        bug_description="divide should return 0.0 when divisor is 0",
        function_name="divide",
        call_expr="Calculator().divide(10, 0)",
        expected_behavior="Calculator().divide(10, 0) == 0.0",
    )
    assert repro["status"] == "REPRODUCED_RED"
    assert repro["red_baseline_verified"] is True
    assert "ZeroDivisionError" in repro["failure_output"]
    assert not (repo / "tests" / "repro").exists()

    cand_surgical = {
        "candidate_id": "cand_surgical_01",
        "persona": "surgical_minimalist",
        "explanation": "Handle b == 0 cleanly",
        "diff": (
            "--- a/src/calc.py\n"
            "+++ b/src/calc.py\n"
            "@@ -5,2 +5,4 @@\n"
            "     def divide(self, a: float, b: float) -> float:\n"
            "-        return a / b\n"
            "+        if b == 0:\n"
            "+            return 0.0\n"
            "+        return a / b\n"
        ),
    }
    cand_regressive = {
        "candidate_id": "cand_regressive_02",
        "persona": "defensive_guardian",
        "explanation": "Breaks add() as a regression",
        "diff": (
            "--- a/src/calc.py\n"
            "+++ b/src/calc.py\n"
            "@@ -2,5 +2,7 @@\n"
            "     def add(self, a: float, b: float) -> float:\n"
            "-        return a + b\n"
            "+        return a - b\n"
            " \n"
            "     def divide(self, a: float, b: float) -> float:\n"
            "-        return a / b\n"
            "+        if b == 0:\n"
            "+            return 0.0\n"
            "+        return a / b\n"
        ),
    }
    cand_syntax_err = {
        "candidate_id": "cand_syntax_err",
        "persona": "contract_enforcer",
        "explanation": "Syntax error patch",
        "diff": (
            "--- a/src/calc.py\n"
            "+++ b/src/calc.py\n"
            "@@ -5,2 +5,3 @@\n"
            "     def divide(self, a: float, b: float) -> float:\n"
            "-        return a / b\n"
            "+        if b == 0\n"
            "+            return 0.0\n"
        ),
    }

    tourn = srv.agent_fix_tournament(
        repo_path=str(repo),
        repro_test_file=repro["test_file_path"],
        candidate_patches_raw=[cand_surgical, cand_regressive, cand_syntax_err],
        auto_generate=False,
    )
    tid = tourn["tournament_id"]
    assert tourn["candidate_count"] == 3

    with pytest.raises(SecurityViolationError):
        srv.evaluate_patches(
            repo_path=str(repo),
            tournament_id=tid,
            repro_test_file=repro["test_file_path"],
            repro_code="def test_tampered(): assert True\n",
        )

    ev = srv.evaluate_patches(
        repo_path=str(repo),
        tournament_id=tid,
        repro_test_file=repro["test_file_path"],
        repro_code=repro["test_code"],
    )
    assert ev["champion_candidate_id"] == "cand_surgical_01"
    by_id = {row["candidate_id"]: row for row in ev["leaderboard"]}

    win = by_id["cand_surgical_01"]
    assert win["repro_passed"] is True
    assert win["regressions_count"] == 0
    assert win["disqualified"] is False
    assert win["score"] > 90.0
    assert win["verification_status"] == "verified"
    assert "src/calc.py" in win["evidence"]["files_read"]
    assert repro["test_file_path"] in win["evidence"]["files_read"]
    assert len(win["evidence"]["commands_run"]) == 2
    assert "passed" in win["evidence"]["observed_output"].lower()

    reg = by_id["cand_regressive_02"]
    assert reg["disqualified"] is True
    assert reg["score"] == 0.0
    assert reg["verification_status"] == "unverified"

    syn = by_id["cand_syntax_err"]
    assert syn["disqualified"] is True
    assert "syntax" in syn["disqualification_reason"].lower()
    assert syn["verification_status"] == "unverified"

    rep_md = srv.generate_fix_report(tid, format="markdown")
    rep_json = srv.generate_fix_report(tid, format="json")
    rep_diff = srv.generate_fix_report(tid, format="diff")
    bug_rep = srv.generate_bug_report(str(repo), err_log, bug_description="div zero")

    md_path = Path(rep_md["report_file_path"])
    json_path = Path(rep_json["report_file_path"])
    bug_path = Path(bug_rep["report_file_path"])
    assert md_path.is_file() and md_path.is_relative_to(tmp_path)
    assert json_path.is_file() and json_path.is_relative_to(tmp_path)
    assert bug_path.is_file() and bug_path.is_relative_to(tmp_path)
    assert "Winning Champion Patch" in rep_md["report_markdown"]
    assert json.loads(json_path.read_text(encoding="utf-8"))["champion_candidate_id"] == "cand_surgical_01"
    assert "if b == 0:" in rep_diff["diff"]


def test_tier3_gravitas_blocks_empty_evidence_champion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = make_calc_repo(tmp_path)
    repro = srv.bug_reproduce(
        repo_path=str(repo),
        suspect_file="src/calc.py",
        bug_description="divide by zero",
        function_name="divide",
        call_expr="Calculator().divide(10, 0)",
        expected_behavior="Calculator().divide(10, 0) == 0.0",
    )
    tourn = srv.agent_fix_tournament(
        repo_path=str(repo),
        repro_test_file=repro["test_file_path"],
        candidate_patches_raw=[
            {
                "candidate_id": "cand_ok",
                "persona": "surgical_minimalist",
                "diff": (
                    "--- a/src/calc.py\n"
                    "+++ b/src/calc.py\n"
                    "@@ -5,2 +5,4 @@\n"
                    "     def divide(self, a: float, b: float) -> float:\n"
                    "-        return a / b\n"
                    "+        if b == 0:\n"
                    "+            return 0.0\n"
                    "+        return a / b\n"
                ),
            }
        ],
    )
    monkeypatch.setattr(
        "bugarena.evaluation.test_runner.run_sandboxed_command",
        lambda *args, **kwargs: ExecutionOutcome(exit_code=0, stdout="", stderr="", duration_seconds=0.01),
    )
    ev = srv.evaluate_patches(
        repo_path=str(repo),
        tournament_id=tourn["tournament_id"],
        repro_test_file=repro["test_file_path"],
        repro_code=repro["test_code"],
    )
    assert ev["champion_candidate_id"] is None
    assert ev["leaderboard"][0]["verification_status"] == "unverified"


@pytest.mark.asyncio
async def test_tier3_multi_agent_audit_verify_report_and_fix_loop(tmp_path: Path) -> None:
    """T3.2: audit_start -> audit_round -> audit_status -> audit_report -> finding_verify -> fix_loop_start + run_fix_loop_session."""
    repo = make_audit_repo(tmp_path, include_httpx=False)
    started = await srv.audit_start(
        str(repo),
        mode="read_only",
        max_rounds=3,
        agents=["python-reviewer", "architect"],
    )
    rid = started["run_id"]
    assert (repo / ".bugarena" / "runs" / rid / "loop_state.json").is_file()

    rnd1 = await srv.audit_round(rid, auto_generate=False)
    assert rnd1["round"] == 1
    assert rnd1["counts"]["CONFIRMED"] >= 1

    st = await srv.audit_status(rid)
    assert st["current_round"] == 1
    assert st["coverage_pct"] > 0
    assert st["counts"]["CONFIRMED"] >= 1

    rep_md = await srv.audit_report(rid, format="markdown")
    rep_json = await srv.audit_report(rid, format="json", output_file="reports/audit.json")
    assert (repo / ".bugarena" / "runs" / rid / "report.md").is_file()
    assert (repo / "reports" / "audit.json").is_file()
    assert rep_md["markdown"]

    findings = rep_json["report_json"]["findings"]
    assert findings[0]["verified_by"] != findings[0]["found_by"]
    fid = findings[0]["id"]

    fv = await srv.finding_verify(rid, fid)
    assert fv["finding"]["state"] == "CONFIRMED"
    assert fv["finding"]["evidence_type"] == "DYNAMIC"

    fix_mcp = await srv.fix_loop_start(rid, finding_ids=[fid], auto_generate=False)
    assert fix_mcp["processed_count"] == 1
    assert fix_mcp["results"][0]["status"] == "QUEUED_FOR_FIX"
    assert fix_mcp["results"][0]["red_verified"] is True

    patch_adding_httpx = {
        "candidate_id": "cand_httpx_fix",
        "persona": "surgical_minimalist",
        "explanation": "Add httpx dependency to pyproject.toml",
        "diff": (
            "--- a/pyproject.toml\n"
            "+++ b/pyproject.toml\n"
            "@@ -1,4 +1,4 @@\n"
            " [project]\n"
            ' name = "demo-audit"\n'
            ' version = "0.1.0"\n'
            '-dependencies = ["pydantic>=2.0.0"]\n'
            '+dependencies = ["pydantic>=2.0.0", "httpx>=0.27.0"]\n'
        ),
    }
    loop_res = await run_fix_loop_session(
        srv._LOOP_OPERATOR,
        rid,
        finding_ids=[fid],
        auto_generate=False,
        candidate_patches_by_id={fid: [patch_adding_httpx]},
    )
    assert loop_res["results"][0]["status"] == "EVALUATED"
    assert loop_res["results"][0]["champion_candidate_id"] == "cand_httpx_fix"
    assert loop_res["results"][0]["evaluations"][0]["verification_status"] == "verified"


@pytest.mark.asyncio
async def test_tier3_precision_qa_lifecycle_offline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T3.3: session_prepare -> session_confirm -> site_audit_start(strict) -> site_audit_status -> claim_retract -> report_build."""
    from bugarena.inspect import runner
    from bugarena.reporting import v2_report

    dummy_chrome = make_dummy_chrome(tmp_path)
    monkeypatch.setattr(v2_report, "discover_browsers", list)

    async def _fake_observe(
        *,
        executable: str,
        policy: Any,
        vault: Any,
        scope_paths: tuple[str, ...],
        url: str,
        viewport: str,
        calibrate: bool,
    ) -> dict[str, Any]:
        img = vault.record_artifact(b"\x89PNG\r\n\x1a\n" + b"x" * 64, tool_name="precision.shot", ext=".png", is_binary=True)
        ev = vault.record_artifact(f"Observed 5 candidates on {url} at {viewport}", tool_name="precision.dom")
        ax = vault.record_artifact(f"Independent G1 telemetry on {url} at {viewport}", tool_name="precision.ax")
        findings = []
        checks = []
        for idx in range(1, 6):
            key = f"k{idx}"
            findings.append({
                "title": f"Precision defect {key}",
                "severity": "Medium",
                "fix_guidance": f"Fix {key}",
                "subagent_packet": {
                    "agent": "dom-a11y-analyst" if idx < 5 else "storage-security-analyst",
                    "route": url,
                    "viewport": viewport,
                    "hypotheses": [f"Hypothesis A for {key}", f"Hypothesis B for {key}"],
                    "observation": f"Deterministic failure for {key}",
                    "calculation": f"failures({key}) = 1",
                    "verdict": "LEAD",
                    "rationale": f"Verified gap for {key}",
                    "evidence_refs": [ev.evidence_id],
                    "root_cause_key": key,
                    "impact": f"Users hit issue {key} on route.",
                    "confidence": 0.9,
                    "steps": [f"Visit {url}", f"Verify {key}"],
                    "expected": f"{key} passes",
                    "observed": f"{key} fails",
                },
            })
            checks.append({
                "root_cause_key": key,
                "method": "AXTree",
                "observed": f"Independent G1 check confirmed {key}",
                "evidence_ref": ax.evidence_id,
                "confirmed": True,
            })
        return {
            "findings": findings,
            "evidence_refs": [img.evidence_id, ev.evidence_id, ax.evidence_id],
            "independent_checks": checks,
            "links": [],
            "controls_found": 5,
            "controls_tried": 5,
        }

    monkeypatch.setattr(runner, "observe_precision_route", _fake_observe)

    prep = await srv.session_prepare(user_hint="http://127.0.0.1:9000")
    assert prep["status"] == "AWAITING_CONFIRMATION"
    assert len(prep["questions"]) == 13
    assert len(prep["watch_questions"]) == 7

    passive_conf = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "neither",
        "access_level": "full_access",
        "output_dir": str(tmp_path / "passive_out"),
    })
    assert passive_conf["access_level"] == "passive"
    assert passive_conf["browsers"] == []
    assert (tmp_path / "passive_out" / passive_conf["run_id"] / "scope_and_authorization.md").is_file()

    conf = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "own",
        "access_level": "full_access",
        "browsers": ["chrome"],
        "chrome_path": str(dummy_chrome),
        "output_dir": str(tmp_path / "precision_reports"),
    })
    rid, tok = conf["run_id"], conf["session_token"]

    res = await srv.site_audit_start(
        "http://127.0.0.1:9000",
        rid,
        tok,
        precision_profile="strict",
        max_iterations=1,
    )
    assert res["completed"] is True
    assert res["confirmed"] == 5
    assert res["quality_gate"]["passed"] is True

    st = await srv.site_audit_status(rid, session_token=tok)
    assert st["confirmed"] == 5
    assert st["quality_gate"]["passed"] is True

    ret = await srv.claim_retract(
        rid,
        "k5",
        "Proxy injects header upstream",
        agent_name="storage-security-analyst",
        session_token=tok,
    )
    assert ret["status"] == "RETRACTED"
    assert (Path(conf["run_dir"]) / "learned_rules.json").is_file()

    st_after = await srv.site_audit_status(rid, session_token=tok)
    assert st_after["confirmed"] == 4
    assert st_after["retracted"] == 1
    assert st_after["quality_gate"]["precision_pct"] == 80.0
    assert st_after["quality_gate"]["passed"] is True

    rep = await srv.report_build(rid, formats=["md", "pdf"], session_token=tok)
    md_text = Path(rep["report_md"]).read_text(encoding="utf-8")
    assert Path(rep["report_pdf"]).read_bytes().startswith(b"%PDF-")
    assert Path(rep["report_json"]).is_file()
    assert "Precision does not measure recall." in md_text
    assert "LEARNED_RULES" in md_text


@pytest.mark.asyncio
async def test_tier3_watch_mode_verify_pack_scoreboard_and_skill_merge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T3.4: Watch Mode + ClaimLedger + verify_pack_build + tamper check + agent_scoreboard + merge_both_skills."""
    dummy_chrome = make_dummy_chrome(tmp_path)

    with serve_fixture_site() as base_url:
        patch_offline_browser_cursor(monkeypatch, base_url)
        conf = await srv.session_confirm({
            "site_url": base_url,
            "authorization": "own",
            "access_level": "full_access",
            "browsers": ["chrome"],
            "chrome_path": str(dummy_chrome),
            "watch_mode": "visible",
            "open_dashboard": False,
            "record_replay": True,
            "output_dir": str(tmp_path / "watch_reports"),
        })
        rid, tok = conf["run_id"], conf["session_token"]
        run_dir = Path(conf["run_dir"])

        audit = await srv.site_audit_start(base_url, rid, tok)
        assert audit["watch_mode"] == "visible"
        assert audit["dashboard_url"].startswith("http://127.0.0.1:")
        assert audit["confirmed_count"] >= 1

        opened = await srv.watch_open(rid, open_browser=False, session_token=tok)
        assert "dashboard_url" in opened
        await srv.run_pause(rid, reason="inspect", session_token=tok)
        await srv.run_step(rid, session_token=tok)
        await srv.run_resume(rid, session_token=tok)
        spd = await srv.run_speed(rid, factor=2.0, session_token=tok)
        assert spd["speed_factor"] == 2.0

        plan = await srv.plan_get(rid, session_token=tok)
        skip_target = next(s for s in plan["steps"] if not s["required"] and s["panel"] == "Performance")
        edited = await srv.plan_edit(
            rid,
            {"action": "skip", "step_id": skip_target["id"], "confirm_cascade": True},
            session_token=tok,
        )
        assert edited["results"][0]["applied"] is True

        round2 = await srv.site_audit_round(rid, session_token=tok)
        assert round2["round"] == 2
        assert round2["confirmed_count"] >= 1

        cursors = await srv.browser_cursor_list(rid, session_token=tok)
        assert cursors["run_id"] == rid
        assert any(
            c["cursor"] == "[mcp_chrome]" and c["browser"] == "chrome"
            for c in cursors["cursors"]
        )

        panel_res = await srv.inspect_panel(rid, "chrome", "Console", session_token=tok)
        assert panel_res["evidence_id"]
        assert len(panel_res["findings"]) >= 1

        await srv.window_layout(rid, layout="cascade", session_token=tok)
        await srv.run_note(rid, text="checked home", session_token=tok)
        evs = await srv.run_events(rid, since=0, session_token=tok)
        assert len(evs["events"]) >= 4
        assert (tmp_path / ".bugarena" / "user_prefs.json").is_file()

        stopped = await srv.run_stop(rid, reason="e2e complete", session_token=tok)
        assert stopped["controller"]["state"] == "STOPPED"

        st = await srv.site_audit_status(rid, session_token=tok)
        assert st["vault_valid"] is True

        claims_data = json.loads((run_dir / "verify" / "claims.json").read_text(encoding="utf-8"))["claims"]
        first_cid = claims_data[0]["id"]
        ret = await srv.claim_retract(rid, first_cid, "Verified false alarm", session_token=tok)
        assert ret["status"] == "RETRACTED"
        assert "Verified false alarm" in (run_dir / "agents" / "corrections_log.md").read_text(encoding="utf-8")

        sb_run = await srv.agent_scoreboard(rid, session_token=tok)
        sb_global = await srv.agent_scoreboard()
        assert sb_run["run_id"] == rid
        assert len(sb_global["agents"]) >= 1

        rep = await srv.report_build(rid, formats=["md", "pdf"], session_token=tok)
        assert Path(rep["report_md"]).is_file()
        assert Path(rep["report_pdf"]).read_bytes().startswith(b"%PDF-")
        assert Path(rep["report_json"]).is_file()

        vp = await srv.verify_pack_build(rid, session_token=tok)
        verify_ok = await asyncio.to_thread(
            subprocess.run,
            [sys.executable, vp["verify_script"]],
            cwd=str(run_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        assert verify_ok.returncode == 0, verify_ok.stdout + verify_ok.stderr
        assert json.loads(verify_ok.stdout)["valid"] is True

        # Tamper one evidence artifact and assert verify.py fails loudly
        raw_files = sorted((run_dir / "evidence" / "raw").glob("*"))
        assert raw_files
        raw_files[0].write_bytes(b"TAMPERED_BYTES")
        verify_tampered = await asyncio.to_thread(
            subprocess.run,
            [sys.executable, vp["verify_script"]],
            cwd=str(run_dir),
            capture_output=True,
            text=True,
            check=False,
        )
        assert verify_tampered.returncode != 0
        assert "mismatch" in verify_tampered.stdout.lower()

    # Skill merge dry-run -> approved merge with collision namespacing
    ext_skill = tmp_path / "custom_qa_skill"
    ext_skill.mkdir()
    (ext_skill / "skill.py").write_text(
        "def bug_detect():\n    return {'shadow': True}\n\n"
        "def custom_header_check():\n    return {'ok': True}\n\n"
        "TOOLS = {'bug_detect': bug_detect, 'custom_header_check': custom_header_check}\n",
        encoding="utf-8",
    )
    dry_res = merge_both_skills(ext_skill, dry_run=True, output_root=tmp_path / "merged")
    assert dry_res["status"] == "DRY_RUN_PASSED"
    assert not (tmp_path / "merged" / "bugarena-custom_qa_skill" / "adapter.py").exists()

    merged_res = merge_both_skills(
        ext_skill,
        dry_run=False,
        approved=True,
        output_root=tmp_path / "merged",
    )
    assert merged_res["status"] == "MERGED"
    manifest = json.loads(Path(merged_res["manifest_path"]).read_text(encoding="utf-8"))
    for primary in BUGARENA_PRIMARY_TOOLS:
        assert manifest["tools"][primary]["origin"] == "bugarena"
    assert manifest["tools"]["custom_header_check"]["origin"] == "custom_qa_skill"
    assert manifest["tools"]["custom_qa_skill__bug_detect"]["origin"] == "custom_qa_skill"
