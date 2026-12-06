"""Regression tests for M1 Track B reporting escaping/scrubbing and verify pack hygiene."""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

from bugarena.reporting.markdown_formatter import save_markdown_report
from bugarena.reporting.v2_report import build_precision_report
from bugarena.truth import AgentScoreboard, Claim, ClaimLedger, EvidenceVault, TranscriptLogger
from bugarena.verify import build_verify_pack


def test_precision_report_no_html_escape_scrubs_secrets_and_keeps_impact(tmp_path: Path) -> None:
    run_dir = tmp_path / "prec_run"
    vault = EvidenceVault(run_dir)
    ev = vault.record_artifact(
        b"Error: <input value='a' & \"b\"> failed at checkout",
        ext=".txt",
        tool_name="cdp.console",
    )

    state = {
        "completed": True,
        "quality_gate": {"passed": True},
        "report": {
            "findings": [
                {
                    "priority": "P0",
                    "finding": "Broken <button> & 'quote' | pipe",
                    "impact": f"Blocks checkout at {run_dir / 'secret'} for bob@example.com",
                    "evidence_refs": [ev.evidence_id],
                    "affected_locations": ["/checkout", "/cart"],
                    "steps": ["Click <button> with Authorization: Bearer topsecret_tok_999"],
                    "hypotheses": ["Missing handler for <form> & 'submit'"],
                    "rationale": "Verified in DOM",
                    "expected": "Submit succeeds (<200ms & clean)",
                    "observed": "Throws Error('boom') & fails",
                    "calculation": "1 / 1 = 100%",
                    "suggested_fix": "Use handler && guard",
                }
            ],
            "intermittent": [],
            "retracted": [],
            "metrics": {"confirmed": 1},
            "calibration": {"brier": 0.01},
            "coverage_and_limits": {"scans": []},
            "ai_reasoning": {"notes": "ok"},
            "learned_rules": ["Never trust x < y & 'z'"],
        },
    }

    built = build_precision_report(run_dir, state, ["md", "json"])
    md_path = Path(built["report_md"])
    md_bytes = md_path.read_bytes()
    assert b"\r\n" not in md_bytes

    md_text = md_path.read_text(encoding="utf-8")
    # Must NOT HTML-escape Markdown prose
    for entity in ("&lt;", "&gt;", "&amp;", "&#x27;", "&quot;"):
        assert entity not in md_text
    assert "<button>" in md_text
    assert "'quote'" in md_text
    assert r"\| pipe" in md_text
    assert "**Impact:**" in md_text

    # Must scrub secrets, emails, and run_dir paths
    assert "topsecret_tok_999" not in md_text
    assert "bob@example.com" not in md_text
    assert str(run_dir) not in md_text
    assert "[REDACTED_EMAIL]" in md_text
    assert "[WORKSPACE]" in md_text
    assert list(run_dir.glob("*.tmp")) == []


def test_save_markdown_report_atomic_and_lf(tmp_path: Path) -> None:
    out = save_markdown_report("# Hello\nWorld\n", "reports/out.md", base_dir=tmp_path)
    assert out.read_bytes() == b"# Hello\nWorld\n"
    assert list(out.parent.glob("*.tmp")) == []


def test_verify_pack_has_no_subprocess_or_bugarena_imports_and_runs_isolated(tmp_path: Path) -> None:
    run_dir = tmp_path / "verify_run"
    vault = EvidenceVault(run_dir)
    sb = AgentScoreboard(run_dir, global_scores_path=tmp_path / "scores.json")
    ledger = ClaimLedger(run_dir, vault=vault, scoreboard=sb)
    tx = TranscriptLogger(run_dir)
    tx.log(agent="console-analyst", tool="cdp.console", args={"url": "https://example.test"}, result_bytes=b"ok")

    ev = vault.record_artifact(b"TypeError at line 10", ext=".txt", tool_name="cdp.console")
    ledger.submit_claim(
        Claim(
            id="F-0001",
            statement="TypeError at line 10",
            evidence_refs=(ev.evidence_id,),
            quoted_spans=("TypeError at line 10",),
            cited_numbers=("10",),
            confidence=0.9,
            found_by="console-analyst",
        )
    )
    ledger.record_verification("F-0001", verifier="verifier", verdict="CONFIRMED")

    (run_dir / "REPORT.md").write_text("# Report\n\n### F-0001\n", encoding="utf-8")
    (run_dir / "report.json").write_text(
        json.dumps({"confirmed_count": 1, "findings": [{"id": "F-0001", "status": "CONFIRMED"}]}),
        encoding="utf-8",
    )

    pack = build_verify_pack(run_dir)
    verify_py = Path(pack["verify_script"])
    src = verify_py.read_text(encoding="utf-8")
    tree = ast.parse(src)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    assert "subprocess" not in imported
    assert not any(mod.startswith("bugarena") for mod in imported)

    # Execute verify.py completely standalone with PYTHONPATH=""
    env = {"PATH": "", "SYSTEMROOT": r"C:\Windows", "PYTHONPATH": ""}
    res = subprocess.run(
        [sys.executable, "-I", str(verify_py)],
        cwd=str(run_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert json.loads(res.stdout)["valid"] is True
