"""Tier 2: plan_edit, repro AST, Gravitas evidence, Truth/Report, finding_verify & claim_retract gates."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import make_audit_repo, make_calc_repo

from bugarena import rpc_worker as srv
from bugarena.evaluation.test_runner import ExecutionOutcome, PatchEvaluator
from bugarena.models.agent import PersonaType
from bugarena.models.repro import ReproTestSpec
from bugarena.reporting.v2_report import build_precision_report, build_v2_report_bundle
from bugarena.sandbox.security import SecurityViolationError
from bugarena.truth import AgentScoreboard, Claim, ClaimLedger, EvidenceVault, TranscriptLogger
from bugarena.watch.plan import ScopeWideningError


@pytest.mark.asyncio
async def test_plan_edit_validation_locks_scope_widening_and_dependencies(tmp_path: Path) -> None:
    conf = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "own",
        "browsers": ["chrome"],
        "output_dir": str(tmp_path / "plan_runs"),
    })
    rid, tok = conf["run_id"], conf["session_token"]

    plan_res = await srv.plan_get(rid, session_token=tok)
    steps = plan_res["steps"]
    assert len(steps) >= 6

    # Malformed edits
    for bad_edit in ("not-a-dict", {}, {"step_id": "auth_gate"}):
        with pytest.raises(ValueError, match="action"):
            await srv.plan_edit(rid, bad_edit, session_token=tok)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="Unsupported plan edit action"):
        await srv.plan_edit(rid, {"action": "drop_table"}, session_token=tok)

    # Missing / unknown step_id
    for act in ("skip", "remove", "reorder", "restore"):
        with pytest.raises(KeyError):
            await srv.plan_edit(rid, {"action": act, "step_id": "missing_step"}, session_token=tok)

    # Required steps locked (auth_gate, evidence_scrub, evidence_verify, honesty_audit)
    required_steps = [s for s in steps if s["required"]]
    assert {s["action_kind"] for s in required_steps} >= {
        "auth_gate",
        "evidence_scrub",
        "evidence_verify",
        "honesty_audit",
    }
    for req_step in required_steps:
        locked_id = req_step["id"]
        with pytest.raises(PermissionError):
            await srv.plan_edit(rid, {"action": "skip", "step_id": locked_id}, session_token=tok)
        with pytest.raises(PermissionError):
            await srv.plan_edit(rid, {"action": "remove", "step_id": locked_id}, session_token=tok)
        with pytest.raises(PermissionError):
            await srv.plan_edit(
                rid,
                {"action": "reorder", "step_id": locked_id, "target_index": 1},
                session_token=tok,
            )

    # Scope widening blocked
    for widen_action in (
        "widen_origin",
        "widen_max_pages",
        "widen_access_level",
        "widen_browser",
        "disable_robots",
    ):
        with pytest.raises(ScopeWideningError):
            await srv.plan_edit(rid, {"action": widen_action}, session_token=tok)

    # Reorder boundary and dependency violations
    non_req_step = next(s for s in steps if not s["required"] and s["depends_on"])
    for bad_idx in (-1, 999, None):
        with pytest.raises(ValueError):
            await srv.plan_edit(
                rid,
                {"action": "reorder", "step_id": non_req_step["id"], "target_index": bad_idx},
                session_token=tok,
            )
    with pytest.raises(PermissionError):
        await srv.plan_edit(
            rid,
            {"action": "reorder", "step_id": non_req_step["id"], "target_index": 0},
            session_token=tok,
        )
    with pytest.raises(PermissionError):
        await srv.plan_edit(
            rid,
            {"action": "reorder", "step_id": non_req_step["id"], "target_index": len(steps) - 1},
            session_token=tok,
        )

    # Moving a dependent step ahead of its parent (e.g. Interaction flows depends on navigate & Elements)
    nav_step = next(s for s in steps if s["action_kind"] == "navigate")
    elem_step = next(s for s in steps if s["panel"] == "Elements")
    inter_step = next(s for s in steps if s["panel"] == "Interaction flows")
    elem_idx = next(i for i, s in enumerate(steps) if s["id"] == elem_step["id"])
    with pytest.raises(ValueError, match="dependency parent"):
        await srv.plan_edit(
            rid,
            {"action": "reorder", "step_id": inter_step["id"], "target_index": elem_idx},
            session_token=tok,
        )

    # Confirm cascade & restore with skipped parent
    dep_of_nav = next(s for s in steps if not s["required"] and nav_step["id"] in s["depends_on"])
    cascade_prompt = await srv.plan_edit(
        rid,
        {"action": "skip", "step_id": nav_step["id"], "confirm_cascade": False},
        session_token=tok,
    )
    assert cascade_prompt["results"][0]["applied"] is False
    assert cascade_prompt["results"][0]["requires_confirmation"] is True

    await srv.plan_edit(
        rid,
        {"action": "skip", "step_id": nav_step["id"], "confirm_cascade": True},
        session_token=tok,
    )
    with pytest.raises(ValueError, match="skipped"):
        await srv.plan_edit(
            rid,
            {"action": "restore", "step_id": dep_of_nav["id"]},
            session_token=tok,
        )


def test_evaluate_patches_repro_ast_mismatch_and_gravitas_evidence_gate(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = make_calc_repo(tmp_path)
    good_diff = (
        "--- a/src/calc.py\n"
        "+++ b/src/calc.py\n"
        "@@ -4,2 +4,4 @@\n"
        "     def divide(self, a: float, b: float) -> float:\n"
        "-        return a / b\n"
        "+        if b == 0:\n"
        "+            return 0.0\n"
        "+        return a / b\n"
    )

    # Linked repro_spec mismatch raises SecurityViolationError
    repro = srv.bug_reproduce(
        repo_path=str(repo),
        suspect_file="src/calc.py",
        bug_description="divide by zero",
        function_name="divide",
        call_expr="Calculator().divide(10, 0)",
        expected_behavior="Calculator().divide(10, 0) == 0.0",
    )
    assert repro["status"] == "REPRODUCED_RED"

    tourn_linked = srv.agent_fix_tournament(
        repo_path=str(repo),
        repro_test_file=repro["test_file_path"],
        candidate_patches_raw=[{"candidate_id": "c1", "diff": good_diff}],
    )
    with pytest.raises(SecurityViolationError, match="does not match"):
        srv.evaluate_patches(
            repo_path=str(repo),
            tournament_id=tourn_linked["tournament_id"],
            repro_test_file=repro["test_file_path"],
            repro_code="def test_tampered():\n    assert False\n",
        )

    # Unlinked unsafe repro_code rejected by _validate_repro_code_ast
    tourn_unlinked = srv.agent_fix_tournament(
        repo_path=str(repo),
        repro_test_file="tests/repro/custom.py",
        candidate_patches_raw=[{"candidate_id": "c1", "diff": good_diff}],
    )
    unsafe_snippets = [
        "import os\ndef test_x():\n    assert False\n",
        "from subprocess import run\ndef test_x():\n    assert False\n",
        "def test_x():\n    eval('1+1')\n",
        "def test_x():\n    open('x', 'w')\n",
        "def test_x():\n    x = ().__class__\n    assert x\n",
        "if True:\n    pass\n",
    ]
    for bad_code in unsafe_snippets:
        with pytest.raises(SecurityViolationError):
            srv.evaluate_patches(
                repo_path=str(repo),
                tournament_id=tourn_unlinked["tournament_id"],
                repro_test_file="tests/repro/custom.py",
                repro_code=bad_code,
            )

    # Gravitas gate: empty observed_output downgrades candidate to unverified & blocks champion promotion
    monkeypatch.setattr(
        "bugarena.evaluation.test_runner.run_sandboxed_command",
        lambda *args, **kwargs: ExecutionOutcome(
            exit_code=0,
            stdout="   ",
            stderr="",
            duration_seconds=0.01,
        ),
    )
    evaluator = PatchEvaluator(base_repo_path=repo)
    from bugarena.tournament.patch_parser import parse_and_validate_patch

    cand = parse_and_validate_patch(
        good_diff,
        PersonaType.SURGICAL_MINIMALIST,
        "fix div zero",
        candidate_id="c_empty_obs",
    )
    repro_spec = ReproTestSpec(
        test_file_path="tests/repro/test_div.py",
        test_code=(
            "from src.calc import Calculator\n"
            "def test_div_zero():\n"
            "    assert Calculator().divide(10, 0) == 0.0\n"
        ),
        red_baseline_verified=True,
    )
    evals, champion_id = evaluator.evaluate_candidates([cand], repro_spec)
    assert champion_id is None
    assert evals[0].verification_status == "unverified"


def test_truth_vault_claims_and_report_withholding_gates(tmp_path: Path) -> None:
    # Claim model validation
    with pytest.raises(ValueError, match="evidence_refs"):
        Claim(id="F-0001", statement="missing", evidence_refs=(), confidence=0.8, found_by="a")
    with pytest.raises(ValueError, match="Invalid Claim id"):
        Claim(
            id="../escape",
            statement="bad",
            evidence_refs=("EV-0001",),
            confidence=0.8,
            found_by="a",
        )

    run_dir = tmp_path / "truth_run"
    run_dir.mkdir()
    vault = EvidenceVault(run_dir)
    sb = AgentScoreboard(run_dir, global_scores_path=tmp_path / "gscores.json")
    ledger = ClaimLedger(run_dir, vault=vault, scoreboard=sb)
    transcript = TranscriptLogger(run_dir)
    transcript.log(agent="dom-a11y-analyst", cursor="[mcp_chrome]", tool="probe", args={}, result_bytes="ok")

    ev = vault.record_artifact("HTTP 500 on /checkout with body error_code=42", tool_name="network.check")

    # Missing evidence ref -> REJECTED + fabrication recorded
    bad_ref = ledger.submit_claim(
        Claim(
            id="F-BADREF",
            statement="Missing ref",
            evidence_refs=("EV-9999",),
            confidence=0.9,
            found_by="network-analyst",
        )
    )
    assert bad_ref["accepted"] is False and bad_ref["status"].value == "REJECTED"
    assert sb.all_scores()["network-analyst"].fabrication_failures >= 1

    # Mismatched quote & uncited number -> REJECTED
    bad_quote = ledger.submit_claim(
        Claim(
            id="F-BADQUOTE",
            statement="Bad quote",
            evidence_refs=(ev.evidence_id,),
            quoted_spans=("HTTP 200 OK",),
            confidence=0.9,
            found_by="console-analyst",
        )
    )
    assert bad_quote["accepted"] is False

    bad_num = ledger.submit_claim(
        Claim(
            id="F-BADNUM",
            statement="Bad num",
            evidence_refs=(ev.evidence_id,),
            cited_numbers=("999",),
            confidence=0.9,
            found_by="console-analyst",
        )
    )
    assert bad_num["accepted"] is False

    # Valid submission + self-verification & duplicate root_cause_key gates
    valid_claim = Claim(
        id="F-0001",
        statement="Checkout returns HTTP 500",
        evidence_refs=(ev.evidence_id,),
        quoted_spans=("HTTP 500 on /checkout",),
        cited_numbers=("500", "42"),
        confidence=0.9,
        found_by="network-analyst",
        root_cause_key="checkout-500",
    )
    assert ledger.submit_claim(valid_claim)["accepted"] is True

    with pytest.raises(ValueError, match="must differ from finder"):
        ledger.record_verification("F-0001", verifier="network-analyst", verdict="CONFIRMED")
    with pytest.raises(ValueError, match="Invalid verdict"):
        ledger.record_verification("F-0001", verifier="verifier", verdict="MAYBE")

    ledger.record_verification("F-0001", verifier="verifier", verdict="CONFIRMED")

    # Duplicate root_cause_key blocked
    dup_claim = Claim(
        id="F-0002",
        statement="Duplicate checkout 500",
        evidence_refs=(ev.evidence_id,),
        quoted_spans=("HTTP 500 on /checkout",),
        confidence=0.8,
        found_by="dom-a11y-analyst",
        root_cause_key="checkout-500",
    )
    assert ledger.submit_claim(dup_claim)["accepted"] is True
    with pytest.raises(ValueError, match="Duplicate root_cause_key"):
        ledger.record_verification("F-0002", verifier="verifier", verdict="CONFIRMED")

    # user_assisted CONFIRMED without clean_replay_verified -> REJECTED and withheld from report
    ua_claim = Claim(
        id="F-UA",
        statement="User assisted defect",
        evidence_refs=(ev.evidence_id,),
        quoted_spans=("HTTP 500 on /checkout",),
        confidence=0.85,
        found_by="interaction-analyst",
        user_assisted=True,
    )
    assert ledger.submit_claim(ua_claim)["accepted"] is True
    ua_res = ledger.record_verification(
        "F-UA",
        verifier="verifier",
        verdict="CONFIRMED",
        clean_replay_verified=False,
    )
    assert ua_res.status.value == "REJECTED"

    # Unverified F-0002 & REJECTED F-UA must be withheld from confirmed findings; only F-0001 included
    bundle = build_v2_report_bundle(run_dir, formats=("md",), allow_fallback_pdf=True)
    assert bundle["confirmed_count"] == 1
    rep_json = json.loads(Path(bundle["report_json"]).read_text(encoding="utf-8"))
    assert [f["id"] for f in rep_json["findings"]] == ["F-0001"]
    assert "F-UA" in (run_dir / "unverified_leads.md").read_text(encoding="utf-8")

    # Tamper artifact on disk -> EvidenceVault chain invalid -> submit_claim rejected & report withholds all
    art_path = run_dir / ev.rel_path
    art_path.write_text("TAMPERED", encoding="utf-8")
    assert vault.verify_chain()["valid"] is False

    tamper_sub = ledger.submit_claim(valid_claim.model_copy(update={"id": "F-POST-TAMPER"}))
    assert tamper_sub["accepted"] is False
    assert "integrity" in tamper_sub["reason"].lower()

    tampered_bundle = build_v2_report_bundle(run_dir, formats=("md",), allow_fallback_pdf=True)
    assert tampered_bundle["confirmed_count"] == 0

    # build_precision_report fails closed on incomplete / failed gate / tampered vault / missing ref
    with pytest.raises(ValueError, match="withheld"):
        build_precision_report(run_dir, {"completed": False, "quality_gate": {"passed": True}, "report": {"findings": []}}, ["md"])
    with pytest.raises(ValueError, match="integrity"):
        build_precision_report(run_dir, {"completed": True, "quality_gate": {"passed": True}, "report": {"findings": []}}, ["md"])


@pytest.mark.asyncio
async def test_finding_verify_and_claim_retract_negative_gates(tmp_path: Path) -> None:
    # finding_verify negative cases
    with pytest.raises(ValueError, match="required"):
        await srv.finding_verify("", "F-0001")
    with pytest.raises(ValueError, match="required"):
        await srv.finding_verify("run_1", "")
    with pytest.raises(FileNotFoundError):
        await srv.finding_verify("nonexistent_run", "F-0001")

    audit_repo = make_audit_repo(tmp_path, include_httpx=True)
    started = await srv.audit_start(str(audit_repo), agents=["python-reviewer"])
    rid = started["run_id"]
    with pytest.raises(KeyError):
        await srv.finding_verify(rid, "F-9999")

    # Seed static-only finding (no probe_script) and exit-0 non-reproducing probe finding directly via ledger
    _rdir, _state, ledger, _cov = srv._LOOP_OPERATOR.load_run(rid)
    from bugarena.audit.ledger import (
        FindingDraft,
        FindingLocation,
        FindingRepro,
        FindingState,
        SeverityLevel,
    )

    ledger.add_draft(
        FindingDraft(
            title="Static only",
            location=FindingLocation(file="src/app.py", line_start=1),
            category="hygiene",
            what_it_is="Static observation",
            what_it_does="Low risk",
            root_cause="Missing annotation",
            repro=FindingRepro(inputs="none", expected="ok", actual="ok", probe_script=""),
            suggested_fix="Add docstring",
            risks="None",
            regression_test_idea="Inspect file",
            proposed_severity=SeverityLevel.MEDIUM,
            found_by="python-reviewer",
        ),
        finding_id="F-STATIC",
    )
    ledger.add_draft(
        FindingDraft(
            title="Non reproducing",
            location=FindingLocation(file="src/app.py", line_start=1),
            category="runtime",
            what_it_is="Claimed defect",
            what_it_does="No failure",
            root_cause="None",
            repro=FindingRepro(
                inputs="none",
                expected="fail",
                actual="pass",
                probe_script="import sys\nprint('ALL GOOD')\nsys.exit(0)\n",
            ),
            suggested_fix="N/A",
            risks="None",
            regression_test_idea="Run probe",
            proposed_severity=SeverityLevel.MEDIUM,
            found_by="python-reviewer",
        ),
        finding_id="F-EXIT0",
    )
    ledger.save()

    static_res = await srv.finding_verify(rid, "F-STATIC")
    assert static_res["finding"]["state"] == FindingState.UNVERIFIED.value

    dismissed_res = await srv.finding_verify(rid, "F-EXIT0")
    assert dismissed_res["finding"]["state"] == FindingState.DISMISSED.value

    # claim_retract negative cases
    conf = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "own",
        "output_dir": str(tmp_path / "retract_runs"),
    })
    srid, stok = conf["run_id"], conf["session_token"]
    sdir = Path(conf["run_dir"])
    v = EvidenceVault(sdir)
    sb = AgentScoreboard(sdir)
    cl = ClaimLedger(sdir, vault=v, scoreboard=sb)
    ev = v.record_artifact("observed error 404", tool_name="net")
    cl.submit_claim(
        Claim(
            id="F-0001",
            statement="404 observed",
            evidence_refs=(ev.evidence_id,),
            quoted_spans=("error 404",),
            confidence=0.8,
            found_by="network-analyst",
        )
    )

    with pytest.raises(KeyError):
        await srv.claim_retract(srid, "F-MISSING", "unknown", session_token=stok)

    first = await srv.claim_retract(srid, "F-0001", "false positive", session_token=stok)
    assert first["status"] == "RETRACTED"

    with pytest.raises(ValueError, match="already RETRACTED"):
        await srv.claim_retract(srid, "F-0001", "retract again", session_token=stok)
