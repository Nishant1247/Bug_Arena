"""Unit tests for the Gravitas evidence gate on PatchEvaluation and PatchEvaluator."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from bugarena.evaluation.test_runner import (
    PatchEvaluator,
    _apply_evidence_gate,
    _has_complete_evidence,
)
from bugarena.models.agent import CandidatePatch, PersonaType
from bugarena.models.repro import ExecutionOutcome, ReproTestSpec
from bugarena.models.tournament import EvidenceRecord, PatchEvaluation


def test_patch_evaluation_backward_compatibility_and_evidence_record():
    ev = PatchEvaluation(
        candidate_id="c1",
        repro_passed=True,
        regressions_count=0,
        total_regressions_checked=5,
        diff_churn=2,
        cyclomatic_delta=0,
        score=95.0,
    )
    assert ev.verification_status == "unverified"
    assert ev.evidence is None

    ev_with_dict = PatchEvaluation(
        candidate_id="c2",
        repro_passed=True,
        regressions_count=0,
        total_regressions_checked=5,
        diff_churn=2,
        cyclomatic_delta=0,
        score=95.0,
        verification_status="verified",
        evidence={
            "files_read": ["app.py"],
            "commands_run": ["pytest -q"],
            "observed_output": "1 passed",
        },
    )
    assert isinstance(ev_with_dict.evidence, EvidenceRecord)
    assert ev_with_dict.evidence.files_read == ("app.py",)
    assert ev_with_dict.evidence.commands_run == ("pytest -q",)
    assert ev_with_dict.evidence.observed_output == "1 passed"

    with pytest.raises(ValidationError):
        EvidenceRecord(files_read=("a.py",), extra_field=1)


def test_evidence_gate_helpers_reject_incomplete_evidence():
    base_eval = PatchEvaluation(
        candidate_id="c1",
        repro_passed=True,
        regressions_count=0,
        total_regressions_checked=1,
        diff_churn=1,
        cyclomatic_delta=0,
        score=90.0,
    )
    assert _has_complete_evidence(None) is False
    assert _has_complete_evidence(EvidenceRecord(files_read=(), commands_run=("pytest",), observed_output="ok")) is False
    assert _has_complete_evidence(EvidenceRecord(files_read=("a.py",), commands_run=(), observed_output="ok")) is False
    assert _has_complete_evidence(EvidenceRecord(files_read=("a.py",), commands_run=("pytest",), observed_output="   ")) is False

    gated_missing = _apply_evidence_gate(
        base_eval,
        EvidenceRecord(files_read=("a.py",), commands_run=("pytest",), observed_output=""),
    )
    assert gated_missing.verification_status == "unverified"

    complete = EvidenceRecord(files_read=("a.py",), commands_run=("pytest",), observed_output="1 passed")
    gated_ok = _apply_evidence_gate(base_eval, complete)
    assert gated_ok.verification_status == "verified"
    assert gated_ok.evidence == complete


def test_evaluate_candidates_records_evidence_and_verifies_champion(tmp_path):
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text(
        "from app import add\ndef test_same():\n    assert add(2, 0) == 2\n",
        encoding="utf-8",
    )

    repro = ReproTestSpec(
        test_file_path="tests/repro/test_add.py",
        test_code="from app import add\ndef test_add():\n    assert add(2, 3) == 5\n",
        red_baseline_verified=True,
    )
    cand = CandidatePatch(
        candidate_id="cand_fix",
        persona=PersonaType.SURGICAL_MINIMALIST,
        explanation="fix addition",
        lines_added=1,
        lines_deleted=1,
        diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a - b\n+    return a + b\n",
    )

    evals, champ = PatchEvaluator(repo).evaluate_candidates([cand], repro)
    assert len(evals) == 1
    ev = evals[0]
    assert champ == "cand_fix"
    assert ev.disqualified is False
    assert ev.verification_status == "verified"
    assert ev.evidence is not None
    assert "app.py" in ev.evidence.files_read
    assert "tests/repro/test_add.py" in ev.evidence.files_read
    assert len(ev.evidence.commands_run) == 2
    assert "passed" in ev.evidence.observed_output


def test_evaluate_candidates_downgrades_unverified_and_blocks_champion(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text(
        "from app import add\ndef test_same():\n    assert add(2, 0) == 2\n",
        encoding="utf-8",
    )

    repro = ReproTestSpec(
        test_file_path="tests/repro/test_add.py",
        test_code="from app import add\ndef test_add():\n    assert add(2, 3) == 5\n",
        red_baseline_verified=True,
    )
    cand = CandidatePatch(
        candidate_id="cand_no_output",
        persona=PersonaType.SURGICAL_MINIMALIST,
        explanation="fix addition",
        lines_added=1,
        lines_deleted=1,
        diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a - b\n+    return a + b\n",
    )

    # Simulate command execution returning exit_code=0 with empty observed_output
    monkeypatch.setattr(
        "bugarena.evaluation.test_runner.run_sandboxed_command",
        lambda **kwargs: ExecutionOutcome(exit_code=0, stdout="", stderr="", duration_seconds=0.01),
    )

    evals, champ = PatchEvaluator(repo).evaluate_candidates([cand], repro)
    assert len(evals) == 1
    ev = evals[0]
    assert ev.disqualified is False
    assert ev.score > 0.0
    assert ev.verification_status == "unverified"
    assert champ is None
