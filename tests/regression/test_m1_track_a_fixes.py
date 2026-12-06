"""Regression tests for M1 Track A fixes (evaluator pool, delete patches, LLM routing, registry cache)."""

from __future__ import annotations

import os
import time
from pathlib import Path

import httpx
import pytest

from bugarena.agents import registry as reg_mod
from bugarena.agents.base import AgentSpec
from bugarena.agents.runner import AgentRunner
from bugarena.evaluation.test_runner import PatchEvaluator
from bugarena.models.agent import CandidatePatch, PersonaType
from bugarena.models.repro import ExecutionOutcome, ReproTestSpec
from bugarena.sandbox.manager import EphemeralSandboxManager
from bugarena.tournament.patch_parser import PatchValidationError, parse_and_validate_patch
from bugarena.tournament.providers import dispatcher as disp_mod
from bugarena.tournament.providers.dispatcher import MultiModelDispatcher


def _make_sample_repo(tmp_path: Path) -> tuple[Path, ReproTestSpec]:
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "app.py").write_text("def add(a, b):\n    return a - b\n", encoding="utf-8")
    (repo / "tests" / "test_app.py").write_text(
        "from app import add\ndef test_ok():\n    assert add(1, 0) == 1\n",
        encoding="utf-8",
    )
    repro = ReproTestSpec(
        test_file_path="tests/repro/test_add.py",
        test_code="from app import add\ndef test_add():\n    assert add(2, 3) == 5\n",
        red_baseline_verified=True,
    )
    return repo, repro


def test_patch_evaluator_deadline_does_not_block_on_slow_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, repro = _make_sample_repo(tmp_path)
    slow_cand = CandidatePatch(
        candidate_id="cand_slow",
        persona=PersonaType.SURGICAL_MINIMALIST,
        explanation="slow worker",
        lines_added=1,
        lines_deleted=1,
        diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a - b\n+    return a + b\n",
    )

    def _slow_cmd(**_kwargs) -> ExecutionOutcome:
        time.sleep(3.5)
        return ExecutionOutcome(exit_code=0, stdout="1 passed", stderr="", duration_seconds=3.5)

    monkeypatch.setattr("bugarena.evaluation.test_runner.run_sandboxed_command", _slow_cmd)

    t0 = time.monotonic()
    evals, champ = PatchEvaluator(repo).evaluate_candidates(
        [slow_cand],
        repro,
        total_deadline_seconds=0.25,
    )
    elapsed = time.monotonic() - t0
    assert elapsed < 1.5, f"evaluate_candidates blocked on pool exit ({elapsed:.2f}s)"
    assert champ is None
    assert len(evals) == 1
    assert evals[0].disqualified is True
    assert "deadline" in (evals[0].disqualification_reason or "").lower()


def test_patch_evaluator_isolates_unexpected_worker_exception(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, repro = _make_sample_repo(tmp_path)
    cand_bad = CandidatePatch(
        candidate_id="cand_boom",
        persona=PersonaType.SURGICAL_MINIMALIST,
        explanation="triggers boom",
        lines_added=1,
        lines_deleted=1,
        diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a - b\n+    return a + b\n",
    )
    cand_good = CandidatePatch(
        candidate_id="cand_good",
        persona=PersonaType.DEFENSIVE_GUARDIAN,
        explanation="clean fix",
        lines_added=1,
        lines_deleted=1,
        diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def add(a, b):\n-    return a - b\n+    return a + b\n",
    )

    orig_apply = EphemeralSandboxManager.apply_patch
    calls = 0

    def _flaky_apply(self, sandbox_path: Path, patch_diff: str) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("unexpected worker crash")
        return orig_apply(self, sandbox_path, patch_diff)

    monkeypatch.setattr(EphemeralSandboxManager, "apply_patch", _flaky_apply)

    evals, champ = PatchEvaluator(repo).evaluate_candidates([cand_bad, cand_good], repro, max_workers=1)
    by_id = {e.candidate_id: e for e in evals}
    assert by_id["cand_boom"].disqualified is True
    assert "Evaluation worker error" in (by_id["cand_boom"].disqualification_reason or "")
    assert by_id["cand_good"].disqualified is False
    assert by_id["cand_good"].verification_status == "verified"
    assert champ == "cand_good"


def test_delete_patch_rejects_partial_nonexistent_and_plus_lines(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "multi.py").write_text("a = 1\nb = 2\n", encoding="utf-8")
    (repo / "gone.py").write_text("x = 1\n", encoding="utf-8")
    mgr = EphemeralSandboxManager(repo)

    # Partial deletion leaves remaining content -> must raise ValueError
    partial_del = "--- a/multi.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-a = 1\n"
    with mgr.create_sandbox() as sb, pytest.raises(ValueError, match="remaining"):
        mgr.apply_patch(sb, partial_del)

    # Deletion hunk containing '+' line -> must raise in both apply_patch and parser
    plus_in_del = "--- a/gone.py\n+++ /dev/null\n@@ -1,1 +0,1 @@\n-x = 1\n+y = 2\n"
    with mgr.create_sandbox() as sb, pytest.raises(ValueError, match="'\\+'"):
        mgr.apply_patch(sb, plus_in_del)
    with pytest.raises(PatchValidationError, match="'\\+'"):
        parse_and_validate_patch(plus_in_del, PersonaType.SURGICAL_MINIMALIST, "bad del")

    # Deleting nonexistent file -> must raise ValueError
    missing_del = "--- a/no_such.py\n+++ /dev/null\n@@ -0,0 +0,0 @@\n"
    with mgr.create_sandbox() as sb, pytest.raises(ValueError, match="nonexistent"):
        mgr.apply_patch(sb, missing_del)

    # Both /dev/null -> rejected by parser
    both_null = "--- /dev/null\n+++ /dev/null\n@@ -0,0 +0,0 @@\n"
    with pytest.raises(PatchValidationError):
        parse_and_validate_patch(both_null, PersonaType.SURGICAL_MINIMALIST, "both null")

    # Valid full deletion still unlinks cleanly
    full_del = "--- a/gone.py\n+++ /dev/null\n@@ -1,1 +0,0 @@\n-x = 1\n"
    with mgr.create_sandbox() as sb:
        mgr.apply_patch(sb, full_del)
        assert not (sb / "gone.py").exists()


@pytest.mark.asyncio
async def test_anthropic_type_error_guard_and_grok_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "ant-fake")
    monkeypatch.setenv("XAI_API_KEY", "xai-fake")
    real_async = httpx.AsyncClient
    dispatcher = MultiModelDispatcher(timeout_seconds=5.0)

    for bad_body in (None, {"content": None}, {"content": [None]}, {"content": [{"text": None}]}):
        monkeypatch.setattr(
            disp_mod.httpx,
            "AsyncClient",
            lambda _b=bad_body, **kw: real_async(
                transport=httpx.MockTransport(lambda _req: httpx.Response(200, json=_b)),
                **kw,
            ),
        )
        diff, msg = await dispatcher._call_anthropic("claude-3-5-sonnet", "sys", "usr")
        assert diff == ""
        assert isinstance(msg, str)

    # _call_grok success + HTTP 500 + malformed JSON
    monkeypatch.setattr(
        disp_mod.httpx,
        "AsyncClient",
        lambda **kw: real_async(
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    200,
                    json={"choices": [{"message": {"content": "```diff\n--- a/x.py\n+++ b/x.py\n@@ -1,1 +1,1 @@\n-a=1\n+a=2\n```"}}]},
                )
            ),
            **kw,
        ),
    )
    diff_g, _ = await dispatcher._call_grok("xai/grok-3-mini", "sys", "usr")
    assert "+a=2" in diff_g

    monkeypatch.setattr(
        disp_mod.httpx,
        "AsyncClient",
        lambda **kw: real_async(
            transport=httpx.MockTransport(lambda _req: httpx.Response(500, text="grok down")),
            **kw,
        ),
    )
    diff_ge, msg_ge = await dispatcher._call_grok("grok-3-mini", "sys", "usr")
    assert diff_ge == "" and "Grok API error" in msg_ge

    monkeypatch.setattr(
        disp_mod.httpx,
        "AsyncClient",
        lambda **kw: real_async(
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, text="{broken")),
            **kw,
        ),
    )
    diff_gb, msg_gb = await dispatcher._call_grok("grok-3-mini", "sys", "usr")
    assert diff_gb == "" and "Grok API error" in msg_gb


@pytest.mark.asyncio
async def test_agent_runner_routes_grok_claude_ollama_and_forwards_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("XAI_API_KEY", "xai-key")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "ant-key")
    monkeypatch.setenv("GROQ_API_KEY", "groq-key")

    seen: list[tuple[str, float | None]] = []
    real_async = httpx.AsyncClient

    def _capture_client(**kwargs):
        timeout_val = kwargs.get("timeout")

        def _handler(req: httpx.Request) -> httpx.Response:
            seen.append((str(req.url), timeout_val))
            if "11434" in str(req.url):
                return httpx.Response(200, json={"response": "[]"})
            if "anthropic" in str(req.url):
                return httpx.Response(200, json={"content": [{"text": "[]"}]})
            return httpx.Response(200, json={"choices": [{"message": {"content": "[]"}}]})

        return real_async(transport=httpx.MockTransport(_handler), **kwargs)

    monkeypatch.setattr(disp_mod.httpx, "AsyncClient", _capture_client)
    runner = AgentRunner()

    for model_pref, expected_host, expected_timeout in (
        ("grok-3-mini", "api.x.ai", 17.5),
        ("claude-3-5-sonnet", "api.anthropic.com", 22.0),
        ("ollama/llama3.2", "11434", 11.0),
    ):
        spec = AgentSpec(
            name="python-reviewer",
            role_prompt="Review",
            allowed_tools=("ast_scan",),
            model_pref=model_pref,
            timeout=expected_timeout,
        )
        out = await runner._call_dispatcher_text(spec, "prompt")
        assert out == "[]"
        assert expected_host in seen[-1][0]
        assert seen[-1][1] == expected_timeout


def test_agent_registry_caching_respects_prompts_dir_and_mtime(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg_mod.clear_registry_cache()
    prompts = tmp_path / "prompts"
    prompts.mkdir()
    target_md = prompts / "python_reviewer.md"
    other_md = prompts / "code_reviewer.md"
    target_md.write_text("Prompt v1", encoding="utf-8")
    other_md.write_text("Other prompt", encoding="utf-8")

    monkeypatch.setattr(reg_mod, "PROMPTS_DIR", prompts)

    read_paths: list[str] = []
    real_read_text = Path.read_text

    def _spy_read_text(self: Path, *args, **kwargs) -> str:
        read_paths.append(self.name)
        return real_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _spy_read_text)

    s1 = reg_mod.get_agent_spec("python-reviewer")
    s2 = reg_mod.get_agent_spec("python-reviewer")
    assert s1.role_prompt == "Prompt v1"
    assert s2.role_prompt == "Prompt v1"
    assert read_paths == ["python_reviewer.md"]
    assert "code_reviewer.md" not in read_paths

    # Editing file with bumped mtime_ns invalidates cache cleanly
    target_md.write_text("Prompt v2", encoding="utf-8")
    cur_stat = target_md.stat()
    os.utime(target_md, ns=(cur_stat.st_atime_ns, cur_stat.st_mtime_ns + 1_000_000))
    s3 = reg_mod.get_agent_spec("python-reviewer")
    assert s3.role_prompt == "Prompt v2"
    assert read_paths == ["python_reviewer.md", "python_reviewer.md"]

    # Unknown role raises KeyError without touching disk
    before_reads = len(read_paths)
    with pytest.raises(KeyError):
        reg_mod.get_agent_spec("nonexistent-role")
    assert len(read_paths) == before_reads
