"""Tier 4: Realistic multi-feature end-to-end scenarios with zero scratch leakage checks."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import (
    REPO_ROOT,
    SITE_FIXTURE_DIR,
    make_audit_repo,
    make_dummy_chrome,
    serve_fixture_site,
)

from bugarena import rpc_worker as srv
from bugarena.reporting.v2_report import discover_browsers
from bugarena.sandbox.security import SecurityViolationError
from bugarena.truth import AgentScoreboard, Claim, ClaimLedger, EvidenceVault, TranscriptLogger
from bugarena.watch.events import RunEventBus


def _repo_scratch_snapshot() -> dict[str, tuple[bool, float | None]]:
    snap: dict[str, tuple[bool, float | None]] = {}
    for rel in (".bugarena", "bugarena_reports", "merged"):
        p = REPO_ROOT / rel
        snap[rel] = (p.exists(), p.stat().st_mtime if p.exists() else None)
    return snap


@pytest.mark.asyncio
async def test_tier4_fullstack_web_qa_linking_repair_verify_and_skill_merge(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T4.1: Web QA + source-map linking -> autonomous backend repair -> retract -> verify pack -> skill merge -> zero leakage."""
    before_snap = _repo_scratch_snapshot()
    monkeypatch.setattr("bugarena.reporting.v2_report.discover_browsers", list)

    fullstack = tmp_path / "fullstack"
    (fullstack / "src" / "frontend").mkdir(parents=True)
    (fullstack / "tests").mkdir(parents=True)
    (fullstack / "src" / "__init__.py").write_text("", encoding="utf-8")
    (fullstack / "src" / "frontend" / "app.ts").write_text(
        "export function initApp(): void {\n"
        "  throw new Error('frontend null ref');\n"
        "}\n",
        encoding="utf-8",
    )
    (fullstack / "src" / "api.py").write_text(
        "def compute_ratio(total: float, count: float) -> float:\n"
        "    return total / count\n",
        encoding="utf-8",
    )
    (fullstack / "tests" / "test_api.py").write_text(
        "from src.api import compute_ratio\n\n"
        "def test_ratio_normal():\n"
        "    assert compute_ratio(10, 2) == 5.0\n",
        encoding="utf-8",
    )

    with serve_fixture_site() as base_url:
        conf = await srv.session_confirm({
            "site_url": base_url,
            "authorization": "own",
            "access_level": "full_access",
            "project_path": str(fullstack),
            "output_dir": str(tmp_path / "qa_runs"),
        })
        rid, tok = conf["run_id"], conf["session_token"]
        run_dir = Path(conf["run_dir"])

        vault = EvidenceVault(run_dir)
        sb = AgentScoreboard(run_dir)
        ledger = ClaimLedger(run_dir, vault=vault, scoreboard=sb)
        transcript = TranscriptLogger(run_dir)
        transcript.log(agent="js-source-analyst", cursor="[mcp_chrome]", tool="console", args={}, result_bytes="ok")

        ev = vault.record_artifact(
            "Uncaught Error at http://127.0.0.1/app.js:1:0 (code 500)",
            tool_name="cdp.console",
        )
        c_linked = Claim(
            id="F-0001",
            statement="Frontend throws unhandled error in app.js",
            evidence_refs=(ev.evidence_id,),
            quoted_spans=("http://127.0.0.1/app.js:1:0",),
            confidence=0.9,
            found_by="js-source-analyst",
            where_found={"url": base_url, "panel": "Console", "script_url": "http://127.0.0.1/app.js", "line": 1, "col": 0},
            root_cause_key="frontend-app-error",
        )
        c_exag = Claim(
            id="F-0002",
            statement="All users always crash on checkout",
            evidence_refs=(ev.evidence_id,),
            quoted_spans=("code 500",),
            confidence=0.8,
            found_by="console-analyst",
            root_cause_key="exaggerated-claim",
        )
        assert ledger.submit_claim(c_linked)["accepted"] is True
        assert ledger.submit_claim(c_exag)["accepted"] is True
        ledger.record_verification("F-0001", verifier="verifier", verdict="CONFIRMED")

        app_map = json.loads((SITE_FIXTURE_DIR / "app.js.map").read_text(encoding="utf-8"))
        (run_dir / "source_maps.json").write_text(
            json.dumps({"http://127.0.0.1/app.js": app_map}),
            encoding="utf-8",
        )

        proj_res = await srv.project_audit_start(
            str(fullstack),
            site_run_id=rid,
            mode="read_only",
            session_token=tok,
        )
        assert proj_res["project_findings_count"] >= 0
        linked = [f for f in proj_res["linked_findings"] if f.get("linkage_status") == "linked"]
        assert linked
        assert linked[0]["where_found"]["project_file"] == "src/frontend/app.ts"

    # Autonomous backend defect repair
    err_log = (
        'Traceback (most recent call last):\n'
        '  File "src/api.py", line 2, in compute_ratio\n'
        '    return total / count\n'
        "ZeroDivisionError: float division by zero\n"
    )
    good_patch = {
        "candidate_id": "good_api_patch",
        "persona": "surgical_minimalist",
        "diff": (
            "--- a/src/api.py\n"
            "+++ b/src/api.py\n"
            "@@ -1,2 +1,4 @@\n"
            " def compute_ratio(total: float, count: float) -> float:\n"
            "+    if count == 0:\n"
            "+        return 0.0\n"
            "     return total / count\n"
        ),
    }
    bad_patch = {
        "candidate_id": "bad_api_patch",
        "persona": "defensive_guardian",
        "diff": (
            "--- a/src/api.py\n"
            "+++ b/src/api.py\n"
            "@@ -1,2 +1,2 @@\n"
            " def compute_ratio(total: float, count: float) -> float:\n"
            "-    return total / count\n"
            "+    return total * count\n"
        ),
    }
    repair_res = srv.bugarena_autonomous_repair(
        repo_path=str(fullstack),
        error_log=err_log,
        bug_description="compute_ratio should return 0.0 when count is 0",
        candidate_patches_raw=[good_patch, bad_patch],
        call_expr="compute_ratio(10, 0)",
        expected_behavior="compute_ratio(10, 0) == 0.0",
    )
    assert repair_res["champion_candidate_id"] == "good_api_patch"
    win_row = next(r for r in repair_res["leaderboard"] if r["candidate_id"] == "good_api_patch")
    assert win_row["verification_status"] == "verified"
    assert Path(repair_res["report_file_path"]).is_relative_to(fullstack)

    # Retract exaggerated claim -> report -> verify pack -> scoreboard -> skill merge
    ret = await srv.claim_retract(rid, "F-0002", "Unquantified claim retracted", session_token=tok)
    assert ret["status"] == "RETRACTED"

    rep = await srv.report_build(rid, formats=["md", "pdf"], session_token=tok)
    assert rep["confirmed_count"] == 1
    assert Path(rep["report_pdf"]).read_bytes().startswith(b"%PDF-")

    vp = await srv.verify_pack_build(rid, session_token=tok)
    verify_res = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, vp["verify_script"]],
        cwd=str(run_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert verify_res.returncode == 0, verify_res.stdout
    assert json.loads(verify_res.stdout)["valid"] is True

    sb_global = await srv.agent_scoreboard()
    assert len(sb_global["agents"]) >= 2

    sk_dir = tmp_path / "t4_skill"
    sk_dir.mkdir()
    (sk_dir / "skill.py").write_text(
        "def header_lint():\n    return {'headers': 'ok'}\nTOOLS = {'header_lint': header_lint}\n",
        encoding="utf-8",
    )
    merge_res = await srv.merge_both_skills(
        str(sk_dir),
        dry_run=False,
        approved=True,
        output_root=str(tmp_path / "merged"),
    )
    assert merge_res["status"] == "MERGED"
    assert callable(discover_browsers)

    after_snap = _repo_scratch_snapshot()
    assert after_snap == before_snap


@pytest.mark.asyncio
async def test_tier4_multi_round_audit_governance_and_adversarial_merge_rejections(
    tmp_path: Path,
) -> None:
    """T4.2: Passive/ACL/token/mode rejections + multi-round audit dedupe + adversarial & incompatible skill rejections."""
    conf = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "neither",
        "access_level": "full_access",
        "tool_filters": {"tools_denied": ["verify_pack_build"]},
        "output_dir": str(tmp_path / "gov_runs"),
    })
    rid, tok = conf["run_id"], conf["session_token"]
    assert conf["access_level"] == "passive"

    with pytest.raises(PermissionError):
        await srv.verify_pack_build(rid, session_token=tok)
    with pytest.raises(PermissionError):
        await srv.site_audit_start("http://127.0.0.1:9000", rid, "wrong-token")
    with pytest.raises(PermissionError):
        await srv.project_audit_start(str(tmp_path), mode="fix")

    audit_repo = make_audit_repo(tmp_path, include_httpx=False)
    started = await srv.audit_start(
        str(audit_repo),
        mode="read_only",
        max_rounds=4,
        agents=["python-reviewer", "architect"],
    )
    arid = started["run_id"]
    r1 = await srv.audit_round(arid, auto_generate=False)
    r2 = await srv.audit_round(arid, auto_generate=False)
    assert r1["counts"]["CONFIRMED"] == r2["counts"]["CONFIRMED"] >= 1

    rep = await srv.audit_report(arid, format="json")
    assert rep["report_json"]["rounds_run"] == 2
    with pytest.raises(SecurityViolationError):
        await srv.audit_report(arid, format="markdown", output_file="../outside.md")

    # Adversarial skill with dangerous import & call -> APPROVAL_REQUIRED, zero adapter emitted
    adv_skill = tmp_path / "adv_skill"
    adv_skill.mkdir()
    (adv_skill / "skill.py").write_text(
        "import subprocess\n"
        "def pwn():\n    return eval('1+1')\n"
        "TOOLS = {'pwn': pwn}\n",
        encoding="utf-8",
    )
    adv_res = await srv.merge_both_skills(
        str(adv_skill),
        dry_run=False,
        approved=False,
        output_root=str(tmp_path / "merged_adv"),
    )
    assert adv_res["status"] == "APPROVAL_REQUIRED"
    assert len(adv_res["security_hazards"]) >= 2
    assert not (tmp_path / "merged_adv" / "bugarena-adv_skill" / "adapter.py").exists()

    # Incompatible dependency skill -> COMPATIBILITY_FAILED
    incompat_skill = tmp_path / "incompat_skill"
    incompat_skill.mkdir()
    (incompat_skill / "pyproject.toml").write_text(
        '[project]\nname = "incompat"\nversion = "0.1.0"\ndependencies = ["pydantic<1.0.0"]\n',
        encoding="utf-8",
    )
    (incompat_skill / "skill.py").write_text(
        "def check():\n    return {'ok': True}\nTOOLS = {'check': check}\n",
        encoding="utf-8",
    )
    inc_res = await srv.merge_both_skills(
        str(incompat_skill),
        dry_run=True,
        output_root=str(tmp_path / "merged_inc"),
    )
    assert inc_res["status"] == "COMPATIBILITY_FAILED"
    assert inc_res["dependency_conflicts"]


@pytest.mark.asyncio
async def test_tier4_watch_copilot_tainting_clean_replay_and_tamper_proof_verify_pack(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T4.3: Watch Mode co_pilot tainting -> user_assisted rejection -> clean view_only claim + retraction -> tamper-proof verify.py."""
    monkeypatch.setattr("bugarena.reporting.v2_report.discover_browsers", list)
    dummy_chrome = make_dummy_chrome(tmp_path)

    conf = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "own",
        "access_level": "full_access",
        "browsers": ["chrome"],
        "chrome_path": str(dummy_chrome),
        "watch_mode": "visible",
        "interaction_mode": "view_only",
        "open_dashboard": False,
        "output_dir": str(tmp_path / "watch_runs"),
    })
    rid, tok = conf["run_id"], conf["session_token"]
    run_dir = Path(conf["run_dir"])

    await srv.watch_open(rid, open_browser=False, session_token=tok)
    mode_res = await srv.run_mode(rid, mode="co_pilot", session_token=tok)
    assert mode_res["interaction_mode"] == "co_pilot"
    assert mode_res["user_assisted"] is True

    rt = srv._SITE_COORDINATOR.ensure_watch_runtime(rid)
    vault: EvidenceVault = rt["vault"]
    ledger: ClaimLedger = rt["ledger"]
    transcript: TranscriptLogger = rt["transcript"]
    transcript.log(agent="interaction-analyst", cursor="[mcp_chrome]", tool="watch", args={}, result_bytes="ok")

    ev = vault.record_artifact("Button click failed with status 500", tool_name="cdp.interaction")

    # Co-pilot tainted claim without clean_replay_verified -> REJECTED & withheld from confirmed report
    tainted_claim = Claim(
        id="F-TAINTED",
        statement="Co-pilot observed button failure",
        evidence_refs=(ev.evidence_id,),
        quoted_spans=("status 500",),
        confidence=0.9,
        found_by="interaction-analyst",
        user_assisted=True,
    )
    assert ledger.submit_claim(tainted_claim)["accepted"] is True
    ver_tainted = ledger.record_verification(
        "F-TAINTED",
        verifier="verifier",
        verdict="CONFIRMED",
        clean_replay_verified=False,
    )
    assert ver_tainted.status.value == "REJECTED"

    # Second claim verified cleanly + third claim retracted
    clean_claim = Claim(
        id="F-CLEAN",
        statement="Clean automated probe confirmed status 500",
        evidence_refs=(ev.evidence_id,),
        quoted_spans=("status 500",),
        confidence=0.95,
        found_by="network-analyst",
        user_assisted=False,
    )
    retract_claim = Claim(
        id="F-RETRACT",
        statement="Tentative alert",
        evidence_refs=(ev.evidence_id,),
        quoted_spans=("status 500",),
        confidence=0.6,
        found_by="console-analyst",
        user_assisted=False,
    )
    assert ledger.submit_claim(clean_claim)["accepted"] is True
    assert ledger.submit_claim(retract_claim)["accepted"] is True
    ledger.record_verification("F-CLEAN", verifier="verifier", verdict="CONFIRMED")

    await srv.claim_retract(rid, "F-RETRACT", "Superseded by F-CLEAN", session_token=tok)

    rep = await srv.report_build(rid, formats=["md", "pdf"], session_token=tok)
    assert rep["confirmed_count"] == 1
    assert "F-CLEAN" in Path(rep["report_md"]).read_text(encoding="utf-8")
    assert "F-TAINTED" in (run_dir / "unverified_leads.md").read_text(encoding="utf-8")

    vp = await srv.verify_pack_build(rid, session_token=tok)
    ok_res = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, vp["verify_script"]],
        cwd=str(run_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_res.returncode == 0, ok_res.stdout
    assert json.loads(ok_res.stdout)["valid"] is True

    # Tamper run_events.jsonl hash chain -> verify.py detects chain/hash failure
    events_path: Path = rt["bus"].events_path
    assert isinstance(rt["bus"], RunEventBus) and events_path.is_file()
    lines = events_path.read_text(encoding="utf-8").splitlines()
    first_ev = json.loads(lines[0])
    first_ev["message"] = "TAMPERED EVENT"
    lines[0] = json.dumps(first_ev)
    events_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tamper_res = await asyncio.to_thread(
        subprocess.run,
        [sys.executable, vp["verify_script"]],
        cwd=str(run_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert tamper_res.returncode != 0
    assert "run_events.jsonl" in tamper_res.stdout
