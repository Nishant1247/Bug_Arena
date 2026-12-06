"""Unit tests for Milestone M2: audit core/ adoption, coverage/loop accuracy, tools & AuditApiSync."""

from __future__ import annotations

import os
import sys
import zlib
from pathlib import Path
from unittest.mock import patch

import httpx
import pytest

from bugarena.agents.base import AgentRunResult
from bugarena.agents.registry import AGENT_TOOL_MAP, SWEEP_ROLES
from bugarena.audit.coverage import (
    CoverageMatrix,
    ModuleCoverage,
    build_coverage_matrix,
    save_coverage_matrix,
)
from bugarena.audit.ledger import AuditApiSync as LedgerAuditApiSync
from bugarena.audit.ledger import FindingLedger
from bugarena.audit.loop import LoopOperator
from bugarena.audit.probes import run_isolated_probe
from bugarena.audit.report import generate_audit_report
from bugarena.audit.tools import EXCLUDED_DIRS, tool_ast_scan, tool_grep, tool_radon_cc
from bugarena.inspect.sync import AuditApiSync as SyncAuditApiSync
from bugarena.sandbox.security import SecurityViolationError


def _valid_png_1x1() -> bytes:
    def chunk(kind: bytes, body: bytes) -> bytes:
        return (
            len(body).to_bytes(4, "big")
            + kind
            + body
            + zlib.crc32(kind + body).to_bytes(4, "big")
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", bytes.fromhex("00000001000000010802000000"))
        + chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00"))
        + chunk(b"IEND", b"")
    )


def test_atomic_io_adoption_and_error_cleanup(tmp_path: Path) -> None:
    cov = CoverageMatrix(
        repo_path=str(tmp_path),
        areas=(ModuleCoverage(area="models", files=("src/bugarena/models/bug.py",)),),
    )
    cov_path = tmp_path / "cov.json"
    save_coverage_matrix(cov, cov_path)
    assert "\r\n" not in cov_path.read_text(encoding="utf-8")

    state_path = tmp_path / "loop_state.json"
    LoopOperator._atomic_write_json(state_path, '{"ok": true}\n')
    assert "\r\n" not in state_path.read_text(encoding="utf-8")

    ledger_path = tmp_path / "ledger.json"
    ledger = FindingLedger(ledger_path)
    ledger.save()
    assert ledger_path.is_file()
    assert "\r\n" not in ledger_path.read_text(encoding="utf-8")

    rep_path = tmp_path / "report.md"
    generate_audit_report(tmp_path, ledger, cov, output_path=rep_path)
    assert rep_path.is_file()

    # Temp file cleanup when os.replace raises inside core.atomic_io
    with patch("bugarena.core.atomic_io.os.replace", side_effect=OSError("disk full")):
        with pytest.raises(OSError, match="disk full"):
            save_coverage_matrix(cov, tmp_path / "fail_cov.json")
        with pytest.raises(OSError, match="disk full"):
            LoopOperator._atomic_write_json(tmp_path / "fail_state.json", "{}")
        with pytest.raises(OSError, match="disk full"):
            FindingLedger(tmp_path / "fail_ledger.json").save()

    leftovers = [p.name for p in tmp_path.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_run_isolated_probe_env_scrubbing_and_timeout_kill(tmp_path: Path, monkeypatch) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "mod.py").write_text("VALUE = 42\n", encoding="utf-8")

    monkeypatch.setenv("OPENAI_API_KEY", "sk-supersecretkey1234567890abcdef")
    out_ok = run_isolated_probe(
        repo,
        (
            "import os, pathlib, mod\n"
            "print('PROBE', os.environ.get('BUGARENA_ISOLATED_PROBE'), 'KEY' in str(os.environ.get('OPENAI_API_KEY', '')), mod.VALUE)\n"
            "print(pathlib.Path.cwd())\n"
        ),
        timeout_seconds=10.0,
    )
    assert out_ok.exit_code == 0
    assert out_ok.timed_out is False
    assert "PROBE 1 False 42" in out_ok.stdout
    assert str(repo) not in out_ok.stdout

    # Timeout triggers kill_process_tree with wait_timeout=None and kills cleanly
    with patch("bugarena.audit.probes._kill_process_tree", wraps=None) as kill_spy:
        from bugarena.core.process import kill_process_tree

        kill_spy.side_effect = kill_process_tree
        out_to = run_isolated_probe(
            repo,
            "import time\ntime.sleep(5)\n",
            timeout_seconds=0.25,
            python_executable=sys.executable,
        )
        assert out_to.timed_out is True
        assert out_to.exit_code == -1
        assert kill_spy.called
        assert kill_spy.call_args.kwargs.get("wait_timeout") is None


def test_audit_tools_prune_excluded_dirs_and_reject_traversal(tmp_path: Path) -> None:
    assert "bug-report ECC" not in EXCLUDED_DIRS
    assert "bug_report" not in EXCLUDED_DIRS

    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / ".venv" / "site").mkdir(parents=True)
    (repo / "node_modules" / "pkg").mkdir(parents=True)
    (repo / "src" / "app.py").write_text("def target_fn():\n    return 1\n", encoding="utf-8")
    (repo / ".venv" / "site" / "dep.py").write_text("def target_fn():\n    return 2\n", encoding="utf-8")
    (repo / "node_modules" / "pkg" / "index.js").write_text("target_fn()\n", encoding="utf-8")
    (repo / ".env").write_text("SECRET=target_fn\n", encoding="utf-8")

    visited_dirs: list[str] = []
    real_walk = os.walk

    def spy_walk(top, *args, **kwargs):
        for root, dirs, files in real_walk(top, *args, **kwargs):
            visited_dirs.append(Path(root).name)
            yield root, dirs, files

    with patch("bugarena.core.filesystem.os.walk", side_effect=spy_walk):
        matches = tool_grep(repo, r"target_fn")

    assert [m["file"] for m in matches] == ["src/app.py"]
    assert "site" not in visited_dirs
    assert "pkg" not in visited_dirs

    with pytest.raises(SecurityViolationError):
        tool_ast_scan(repo, rel_paths=["../outside.py"])
    with pytest.raises(SecurityViolationError):
        tool_radon_cc(repo, target="../outside")


def test_coverage_matrix_streams_test_files_once_and_stops_early(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src" / "alpha").mkdir(parents=True)
    (repo / "src" / "beta").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "src" / "alpha" / "mod_a.py").write_text("def fa():\n    return 1\n", encoding="utf-8")
    (repo / "src" / "beta" / "mod_b.py").write_text("def fb():\n    return 2\n", encoding="utf-8")
    (repo / "tests" / "test_one.py").write_text(
        "from alpha.mod_a import fa\nfrom beta.mod_b import fb\n", encoding="utf-8"
    )
    (repo / "tests" / "test_two.py").write_text("def test_noop():\n    pass\n", encoding="utf-8")

    read_calls: list[str] = []
    orig_read_text = Path.read_text

    def spy_read_text(self: Path, *args, **kwargs) -> str:
        if self.parent.name == "tests":
            read_calls.append(self.name)
        return orig_read_text(self, *args, **kwargs)

    tracked = [
        "src/alpha/mod_a.py",
        "src/beta/mod_b.py",
        "tests/test_one.py",
        "tests/test_two.py",
    ]
    with patch.object(Path, "read_text", spy_read_text):
        matrix = build_coverage_matrix(repo, tracked)

    assert len(read_calls) == 1
    assert read_calls == ["test_one.py"]
    by_area = {a.area: a for a in matrix.areas}
    assert by_area["alpha"].test_exists is True
    assert by_area["beta"].test_exists is True


@pytest.mark.asyncio
async def test_loop_operator_static_read_honest_on_partial_and_failed_runs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src" / "bugarena" / "models").mkdir(parents=True)
    (repo / "docs").mkdir(parents=True)
    (repo / "src" / "bugarena" / "models" / "bug.py").write_text("x = 1\n", encoding="utf-8")
    (repo / "docs" / "README.md").write_text("# Docs\n", encoding="utf-8")

    op = LoopOperator(state_root=tmp_path / ".bugarena")
    # 1. Partial run (only code-reviewer) should NOT mark docs static_read=True
    start_partial = op.start(repo, agents=["code-reviewer"])
    rid_partial = start_partial["run_id"]
    await op.run_round(rid_partial, auto_generate=False)
    _, _, _, cov_partial = op.load_run(rid_partial)
    areas_partial = {a.area: a for a in cov_partial.areas}
    assert areas_partial["models"].static_read is True
    assert areas_partial["docs"].static_read is False

    # 2. Failed/quarantined run must leave static_read=False across all areas
    start_fail = op.start(repo, agents=["comment-analyzer"])
    rid_fail = start_fail["run_id"]

    async def fail_llm(_spec, _prompt) -> str:
        return "not-json"

    await op.run_round(rid_fail, auto_generate=True, llm_caller=fail_llm)
    _, _, _, cov_fail = op.load_run(rid_fail)
    assert all(a.static_read is False for a in cov_fail.areas)

    # 3. Failing run_agent error must also leave static_read=False
    async def error_run_agent(spec, _repo, **_kw):
        return AgentRunResult(agent_name=spec.name, error="boom")

    with patch.object(op.runner, "run_agent", side_effect=error_run_agent):
        start_err = op.start(repo, agents=list(SWEEP_ROLES))
        await op.run_round(start_err["run_id"], auto_generate=False)
        _, _, _, cov_err = op.load_run(start_err["run_id"])
        assert all(a.static_read is False for a in cov_err.areas)

    assert set(SWEEP_ROLES).issubset(set(AGENT_TOOL_MAP))


def test_audit_api_sync_relocated_and_handles_none_data_with_screenshot(monkeypatch) -> None:
    assert LedgerAuditApiSync is SyncAuditApiSync

    sent_payloads: list[bytes] = []

    def handler(req: httpx.Request) -> httpx.Response:
        sent_payloads.append(req.content)
        return httpx.Response(204)

    orig_client = httpx.Client
    monkeypatch.setattr(
        httpx,
        "Client",
        lambda **kw: orig_client(transport=httpx.MockTransport(handler), **kw),
    )
    monkeypatch.setenv("USER_API_BASE_URL", "https://api.example/v1")
    monkeypatch.setenv("USER_API_KEY_ENV", "TEST_SYNC_TOKEN")
    monkeypatch.setenv("TEST_SYNC_TOKEN", "secret_tok_123")

    sync = SyncAuditApiSync("https://site.example/", "local-1", "remote-1")
    png = _valid_png_1x1()

    # data=None with screenshot must NOT raise TypeError
    sync._request("POST", "/runs/remote-1/evidence", None, screenshot=png)
    assert len(sent_payloads) == 1
    assert b"screenshot_base64" in sent_payloads[0]

    # Non-dict non-None data with screenshot raises TypeError cleanly
    with pytest.raises(TypeError, match="dict or None"):
        sync._request("POST", "/runs/remote-1/evidence", ["bad"], screenshot=png)

    # _clean preserves URL userinfo/query/fragment scrubbing without _EMAIL_RE collision
    cleaned = sync._clean({
        "observation": "secret_tok_123 and user@example.com",
        "cookie": "abc",
        "url": "https://name:password@site.example/page?key=private#fragment",
    })
    assert cleaned == {
        "observation": "[REDACTED] and [REDACTED_EMAIL]",
        "cookie": "[REDACTED]",
        "url": "https://site.example/page",
    }
