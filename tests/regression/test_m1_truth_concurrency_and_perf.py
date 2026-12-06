"""Regression tests for M1 Track B truth concurrency, locking, stale cleanup, and O(1) caching."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from bugarena.truth import (
    AgentScoreboard,
    Claim,
    ClaimLedger,
    EvidenceVault,
)


def test_claim_ledger_concurrent_submissions_retractions_and_rollback(tmp_path: Path) -> None:
    run_dir = tmp_path / "run_claims"
    vault = EvidenceVault(run_dir)
    ev = vault.record_artifact(b"TypeError line 42", ext=".txt", tool_name="cdp.console")
    global_scores = tmp_path / "agent_scores.json"
    sb = AgentScoreboard(run_dir, global_scores_path=global_scores)
    ledger = ClaimLedger(run_dir, vault=vault, scoreboard=sb)

    # 1. Concurrent accepted + rejected submissions
    submit_errors: list[Exception] = []

    def _submit_worker(idx: int) -> None:
        try:
            is_bad = idx % 2 == 1
            c = Claim(
                id=f"C-{idx:03d}",
                statement=f"Finding {idx}",
                evidence_refs=(ev.evidence_id,),
                quoted_spans=("NONEXISTENT_SPAN",) if is_bad else ("TypeError",),
                confidence=0.8,
                found_by=f"agent-{idx % 3}",
            )
            res = ledger.submit_claim(c)
            assert res["accepted"] is (not is_bad)
        except Exception as exc:  # noqa: BLE001
            submit_errors.append(exc)

    threads = [threading.Thread(target=_submit_worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert submit_errors == []
    assert len(ledger.claims) == 12
    assert json.loads(ledger.claims_path.read_text(encoding="utf-8"))["claims"]

    # 2. Concurrent retract_claim on same ID: exactly 1 succeeds, rest raise ValueError
    retract_success = 0
    retract_already = 0
    count_lock = threading.Lock()

    def _retract_worker() -> None:
        nonlocal retract_success, retract_already
        try:
            ledger.retract_claim("C-000", reason="dup", by_agent="agent-0")
            with count_lock:
                retract_success += 1
        except ValueError:
            with count_lock:
                retract_already += 1

    r_threads = [threading.Thread(target=_retract_worker) for _ in range(6)]
    for t in r_threads:
        t.start()
    for t in r_threads:
        t.join()
    assert retract_success == 1
    assert retract_already == 5
    assert sb.get_agent_score("agent-0").claims_retracted == 1

    # 3. Rollback consistency when scoreboard raises on corrupt global_scores_path
    global_scores.write_text("{corrupt", encoding="utf-8")
    c_fail = Claim(
        id="C-ROLLBACK",
        statement="Should rollback",
        evidence_refs=(ev.evidence_id,),
        quoted_spans=("TypeError",),
        confidence=0.9,
        found_by="agent-rollback",
    )
    with pytest.raises(ValueError, match="Corrupt"):
        ledger.submit_claim(c_fail)
    assert ledger.get("C-ROLLBACK") is None


def test_agent_scoreboard_cross_instance_locking_stale_cleanup_and_lessons(tmp_path: Path) -> None:
    global_scores = tmp_path / "global_scores.json"
    errors: list[Exception] = []

    def _run_sb(idx: int) -> None:
        try:
            sb = AgentScoreboard(tmp_path / f"run_{idx}", global_scores_path=global_scores)
            sb.record_submission(f"agent-{idx}")
            sb.record_outcome(
                f"agent-{idx}",
                claim_id=f"C-{idx}",
                confirmed=True,
                confidence=0.9,
            )
            sb.write_lessons()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_run_sb, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []

    gdata = json.loads(global_scores.read_text(encoding="utf-8"))
    assert len(gdata["runs"]) == 6
    assert {f"agent-{i}" for i in range(6)}.issubset(set(gdata["agents"]))

    # Stale agent removal: overwrite run_0 with a different agent name
    sb0 = AgentScoreboard(tmp_path / "run_0", global_scores_path=global_scores)
    with sb0._lock:
        sb0._scores.pop("agent-0", None)
    sb0.record_submission("agent-0-new")
    gdata_after = json.loads(global_scores.read_text(encoding="utf-8"))
    assert "agent-0" not in gdata_after["agents"]
    assert "agent-0-new" in gdata_after["agents"]

    # Concurrent write_lessons while mutating scores
    lessons_errors: list[Exception] = []
    sb_busy = AgentScoreboard(tmp_path / "run_busy", global_scores_path=tmp_path / "busy_global.json")

    def _mutator() -> None:
        try:
            for i in range(25):
                sb_busy.record_submission(f"worker-{i}")
        except Exception as exc:  # noqa: BLE001
            lessons_errors.append(exc)

    def _lessons_writer() -> None:
        try:
            for _ in range(25):
                p = sb_busy.write_lessons()
                assert b"\r\n" not in p.read_bytes()
        except Exception as exc:  # noqa: BLE001
            lessons_errors.append(exc)

    t1 = threading.Thread(target=_mutator)
    t2 = threading.Thread(target=_lessons_writer)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert lessons_errors == []


def test_evidence_vault_concurrency_stat_cache_and_tamper_detection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run_dir = tmp_path / "vault_run"
    v1 = EvidenceVault(run_dir)
    v2 = EvidenceVault(run_dir)
    errors: list[Exception] = []

    def _record_batch(vault: EvidenceVault, tag: str) -> None:
        try:
            for i in range(6):
                vault.record_artifact(
                    f"secret_email=user{i}@example.com payload={tag}-{i}",
                    ext=".txt",
                    tool_name="cdp.console",
                )
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    t1 = threading.Thread(target=_record_batch, args=(v1, "v1"))
    t2 = threading.Thread(target=_record_batch, args=(v2, "v2"))
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    assert errors == []

    entries = v1.entries()
    assert len(entries) == 12
    assert [e.evidence_id for e in entries] == [f"EV-{i:04d}" for i in range(1, 13)]
    assert v1.verify_chain()["valid"] is True

    # Re-instantiation continuity
    v3 = EvidenceVault(run_dir)
    ev13 = v3.record_artifact("after reopen", ext=".txt", tool_name="cdp.console")
    assert ev13.evidence_id == "EV-0013"
    assert v3.verify_chain()["valid"] is True

    # External append is picked up incrementally by v1
    assert len(v1.entries()) == 13

    # O(1) cache hit: repeated get()/entries() do NOT re-read manifest.jsonl when unchanged
    read_calls = 0
    real_read_bytes = Path.read_bytes

    def _spy_read_bytes(self: Path) -> bytes:
        nonlocal read_calls
        if self == v1.manifest_path:
            read_calls += 1
        return real_read_bytes(self)

    monkeypatch.setattr(Path, "read_bytes", _spy_read_bytes)
    for idx in range(1, 14):
        assert v1.get(f"EV-{idx:04d}") is not None
    assert len(v1.entries()) == 13
    assert read_calls == 0

    # Same-size tampering of an artifact MUST still be caught by verify_chain()
    art1 = run_dir / entries[0].rel_path
    orig_bytes = art1.read_bytes()
    tampered_bytes = (b"X" if orig_bytes[:1] != b"X" else b"Y") + orig_bytes[1:]
    assert len(tampered_bytes) == len(orig_bytes)
    art1.write_bytes(tampered_bytes)
    chk = v1.verify_chain()
    assert chk["valid"] is False
    assert "EV-0001" in chk["errors"][0]
