"""Milestone M3 regression & unit tests for bugarena.inspect, bugarena.services, and bugarena.server."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest

import bugarena.rpc_worker as srv
import bugarena.services as services_pkg
from bugarena.browser.cursor import AccessPolicy
from bugarena.inspect import collectors, precision, runner
from bugarena.inspect.matrix import InspectCoverageMatrix
from bugarena.inspect.precision import LearnedRulesStore, PrecisionRun
from bugarena.inspect.site_audit import SiteAuditCoordinator
from bugarena.models.agent import CandidatePatch, PersonaType
from bugarena.models.bug import BugSpec, SuspectLocation
from bugarena.models.repro import ReproTestSpec
from bugarena.services import DEFAULT_REPAIR_REGISTRY
from bugarena.truth import EvidenceVault


def test_precision_run_save_and_learned_rules_atomic_no_tmp_leftover(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    run_dir = tmp_path / "run_atomic"
    run_dir.mkdir()
    policy = AccessPolicy.from_answers({"site_url": "https://example.com", "authorization": "own"})
    session = {"run_id": "r_atomic", "run_dir": str(run_dir), "policy": policy, "scope_paths": ["/"]}
    vault = EvidenceVault(run_dir)

    async def _noop_obs(**_kw: Any) -> dict[str, Any]:
        return {}

    pr = PrecisionRun(session, "strict", 5, _noop_obs, vault, None)
    pr.save()
    assert (run_dir / "precision_ledger.json").is_file()
    assert not (run_dir / "precision_ledger.tmp").exists()

    rules_path = tmp_path / "learned_rules.json"
    store = LearnedRulesStore(rules_path)
    assert rules_path.is_file()

    def _boom_replace(_src: str, _dst: Path) -> None:
        raise PermissionError("locked")

    monkeypatch.setattr(os, "replace", _boom_replace)
    with pytest.raises(PermissionError):
        pr.save()
    with pytest.raises(PermissionError):
        store.add_rule(pattern="p1", not_a_bug="nb", how_to_recognize="htr")

    leftovers = [p.name for p in run_dir.glob("*.tmp")] + [p.name for p in tmp_path.glob("*.tmp")]
    assert leftovers == []


def test_inspect_matrix_escapes_newlines_and_pipes(tmp_path: Path) -> None:
    matrix = InspectCoverageMatrix(tmp_path)
    matrix.mark_panel("Elements", covered=False, reason="Line 1\nLine 2 | piped\r\nLine 3")
    md_path = matrix.write_markdown()
    txt = md_path.read_text(encoding="utf-8")
    assert b"\r\n" not in md_path.read_bytes()
    assert "Line 1 Line 2 \\| piped Line 3" in txt


@pytest.mark.asyncio
async def test_collect_sources_deduplicates_get_script_source_cdp_calls(tmp_path: Path) -> None:
    get_source_calls: list[str] = []

    class _SrcCDP:
        def __init__(self) -> None:
            self.events = {
                "Debugger.scriptParsed": [
                    {"scriptId": "s1", "url": "https://example.com/app.js", "sourceMapURL": "app.js.map"},
                    {"scriptId": "s1_dup", "url": "https://example.com/app.js", "sourceMapURL": "app.js.map"},
                    {"scriptId": "s2", "url": "https://cdn.other.com/ext.js"},
                ]
            }

        async def send(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
            if method == "Debugger.getScriptSource":
                sid = str((params or {}).get("scriptId"))
                get_source_calls.append(sid)
                return {"scriptSource": "console.log(1);\ndocument.write('x');\n"}
            if method == "Profiler.takePreciseCoverage":
                return {"result": [{"scriptId": "s1"}]}
            return {}

    def _map_handler(req: httpx.Request) -> httpx.Response:
        if str(req.url) == "https://example.com/app.js.map":
            return httpx.Response(200, json={"version": 3, "mappings": "AAAA"})
        return httpx.Response(404)

    vault = EvidenceVault(tmp_path)
    with patch(
        "bugarena.inspect.collectors.httpx.AsyncClient",
        return_value=httpx.AsyncClient(transport=httpx.MockTransport(_map_handler)),
    ):
        res = await collectors.collect_sources(_SrcCDP(), vault, "https://example.com/", "chrome")  # type: ignore[arg-type]

    assert get_source_calls == ["s1"]
    assert len(res["findings"]) == 1
    assert "document.write" in res["findings"][0]["title"]
    assert "https://example.com/app.js" in res["source_map_contents"]


@pytest.mark.asyncio
async def test_site_audit_round_honesty_audit_runs_once_not_quadratic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dummy_chrome = tmp_path / "chrome.exe"
    dummy_chrome.write_text("exe", encoding="utf-8")

    coord = SiteAuditCoordinator(output_root=tmp_path)
    conf = coord.sessions.session_confirm({
        "site_url": "http://127.0.0.1:8080/",
        "authorization": "own",
        "browsers": ["chrome"],
        "chrome_path": str(dummy_chrome),
    })
    rid = conf["run_id"]
    rt = coord.ensure_watch_runtime(rid)
    vault = rt["vault"]
    ev = vault.record_artifact(
        json.dumps({"issue": "Sample defect evidence line"}),
        ext=".json",
        tool_name="cdp.console",
        args_summary="http://127.0.0.1:8080/",
    )

    class _FakeCursor:
        browser_name = "chrome"
        cursor_name = "[mcp_chrome]"
        cdp = None
        pid = 0
        headless = True

        async def close(self) -> None:
            pass

    async def _fake_launch(**_kw: Any) -> _FakeCursor:
        return _FakeCursor()

    async def _fake_inspect(**_kw: Any) -> dict[str, Any]:
        findings = [
            {
                "panel": "Console",
                "title": "Sample defect evidence line on route /1",
                "severity": "Medium",
                "detail": "Sample defect evidence line",
                "evidence_refs": [ev.evidence_id],
                "where_found": {"url": "http://127.0.0.1:8080/", "panel": "Console"},
                "quote_hint": "Sample defect evidence line",
                "browsers_affected": ["chrome"],
            },
            {
                "panel": "Console",
                "title": "Sample defect evidence line affects all users always",
                "severity": "Medium",
                "detail": "Sample defect evidence line",
                "evidence_refs": [ev.evidence_id],
                "where_found": {"url": "http://127.0.0.1:8080/", "panel": "Console"},
                "quote_hint": "Sample defect evidence line",
                "browsers_affected": ["chrome"],
            },
            {
                "panel": "Network",
                "title": "Sample defect evidence line in skipped panel",
                "severity": "Medium",
                "detail": "Sample defect evidence line",
                "evidence_refs": [ev.evidence_id],
                "where_found": {"url": "http://127.0.0.1:8080/", "panel": "Network"},
                "quote_hint": "Sample defect evidence line",
                "browsers_affected": ["chrome"],
            },
            {
                "panel": "Elements",
                "title": "Sample defect evidence line on button",
                "severity": "Low",
                "detail": "Sample defect evidence line",
                "evidence_refs": [ev.evidence_id],
                "where_found": {"url": "http://127.0.0.1:8080/", "panel": "Elements"},
                "quote_hint": "Sample defect evidence line",
                "browsers_affected": ["chrome"],
            },
            {
                "panel": "Security",
                "title": "Sample defect evidence line header check",
                "severity": "Low",
                "detail": "Sample defect evidence line",
                "evidence_refs": [ev.evidence_id],
                "where_found": {"url": "http://127.0.0.1:8080/", "panel": "Security"},
                "quote_hint": "Sample defect evidence line",
                "browsers_affected": ["chrome"],
            },
        ]
        cov_panels = [
            {"panel": "Console", "covered": True, "skipped_by_user": False, "reason": "ok", "evidence_ids": [ev.evidence_id], "findings_count": 2},
            {"panel": "Network", "covered": False, "skipped_by_user": True, "reason": "user skipped", "evidence_ids": [], "findings_count": 0},
            {"panel": "Elements", "covered": True, "skipped_by_user": False, "reason": "ok", "evidence_ids": [ev.evidence_id], "findings_count": 1},
            {"panel": "Security", "covered": True, "skipped_by_user": False, "reason": "ok", "evidence_ids": [ev.evidence_id], "findings_count": 1},
        ]
        return {
            "findings": findings,
            "screenshots": {},
            "source_maps": {},
            "source_map_contents": {},
            "coverage": {"panels": cov_panels},
        }

    audit_calls = 0
    orig_audit = coord.run_honesty_audit

    def _spy_audit(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
        nonlocal audit_calls
        audit_calls += 1
        return orig_audit(*args, **kwargs)

    monkeypatch.setenv("BUGARENA_NO_BROWSER_OPEN", "1")
    monkeypatch.setattr("bugarena.inspect.site_audit.BrowserCursor.launch", _fake_launch)
    monkeypatch.setattr("bugarena.inspect.site_audit.run_full_site_inspection", _fake_inspect)
    monkeypatch.setattr(coord, "run_honesty_audit", _spy_audit)

    try:
        res = await coord.start_and_run_round(rid, headless=True)
    finally:
        coord.close_watch_runtime(rid)

    assert audit_calls == 1
    assert res["claims_count"] == 5
    # F-0002 ("all users always") and F-0003 ("Network" skipped) were downgraded, leaving 3 CONFIRMED
    assert res["confirmed_count"] == 3


def test_server_bug_reproduce_bounds_bug_description(tmp_path: Path) -> None:
    captured_desc: list[str] = []

    def _fake_gen(*, suspect: Any, bug_description: str, **_kw: Any) -> str:
        captured_desc.append(bug_description)
        return "def test_x(): assert False\n"

    fake_spec = ReproTestSpec(
        test_file_path="tests/repro/test_x.py",
        test_code="def test_x(): assert False\n",
        red_baseline_verified=True,
    )
    long_desc = "A" * 70000
    with (
        patch("bugarena.services.repair_workflow.generate_reproduction_test_code", side_effect=_fake_gen),
        patch("bugarena.services.repair_workflow.validate_red_baseline", return_value=fake_spec),
    ):
        res = srv.bug_reproduce(str(tmp_path), "app.py", long_desc)
    assert res["status"] == "REPRODUCED_RED"
    assert len(captured_desc) == 1
    assert len(captured_desc[0]) == 65536


def test_server_autonomous_repair_lru_bug_and_tournament_registries(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "m.py").write_text("def f():\n    return 1 / 0\n", encoding="utf-8")

    with srv._REGISTRY_LOCK:
        srv._BUG_REGISTRY.clear()
        srv._TOURNAMENT_REGISTRY.clear()

    # Fill _BUG_REGISTRY to capacity, promote oldest via _get_bug, and ensure it survives next insert
    for i in range(srv.MAX_REGISTRY_SIZE):
        srv._store_bug(f"bug_{i}", BugSpec(bug_id=f"bug_{i}", repo_path=str(repo)))
    assert srv._get_bug("bug_0") is not None
    srv._store_bug("bug_extra", BugSpec(bug_id="bug_extra", repo_path=str(repo)))
    assert "bug_0" in srv._BUG_REGISTRY
    assert "bug_1" not in srv._BUG_REGISTRY

    # Now verify bugarena_autonomous_repair updates and promotes t_id to MRU without deadlocking
    fake_bug = BugSpec(
        bug_id="bug_auto_1",
        repo_path=str(repo),
        suspects=[
            SuspectLocation(
                file_path="m.py",
                function_name="f",
                line_range=(1, 2),
                confidence=0.9,
                bug_type="ZeroDivisionError",
                reasoning="div by zero",
                code_snippet="return 1 / 0",
            )
        ],
    )

    class _FakeEngine:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def discover_from_trace(self, **_kw: Any) -> BugSpec:
            return fake_bug

    fake_repro = ReproTestSpec(
        test_file_path="tests/repro/test_auto.py",
        test_code="def test_auto(): assert False\n",
        red_baseline_verified=True,
    )

    class _FakeEval:
        def __init__(self, **_kw: Any) -> None:
            pass

        def evaluate_candidates(self, **_kw: Any) -> tuple[list[Any], None]:
            return [], None

    diff = "--- a/m.py\n+++ b/m.py\n@@ -1,2 +1,2 @@\n def f():\n-    return 1 / 0\n+    return 0\n"
    with (
        patch("bugarena.services.repair_workflow.BugDiscoveryEngine", _FakeEngine),
        patch("bugarena.services.repair_workflow.validate_red_baseline", return_value=fake_repro),
        patch("bugarena.services.repair_workflow.PatchEvaluator", _FakeEval),
    ):
        res = srv.bugarena_autonomous_repair(
            repo_path=str(repo),
            error_log="ZeroDivisionError",
            bug_description="zero div",
            candidate_patches_raw=[{"candidate_id": "c1", "diff": diff}],
        )

    tid = res["tournament_id"]
    with srv._REGISTRY_LOCK:
        assert list(srv._TOURNAMENT_REGISTRY.keys())[-1] == tid
        assert srv._TOURNAMENT_REGISTRY[tid].bug_spec == fake_bug


@pytest.mark.asyncio
async def test_server_sync_repair_tools_auto_generate_inside_running_event_loop(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    repro = ReproTestSpec(
        test_file_path="tests/repro/test_loop.py",
        test_code="def test_loop(): assert False\n",
        red_baseline_verified=True,
    )
    srv._store_repro(repo, repro.test_file_path, repro)
    diff = "--- a/a.py\n+++ b/a.py\n@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n"
    cand = CandidatePatch(
        candidate_id="c_gen",
        persona=PersonaType.SURGICAL_MINIMALIST,
        diff=diff,
        explanation="fix",
        lines_added=1,
        lines_deleted=1,
    )

    class _FakeRunner:
        async def run_tournament(self, _bug: BugSpec, _repro: ReproTestSpec) -> tuple[str, list[CandidatePatch]]:
            await asyncio.sleep(0)
            return "t_gen", [cand]

    with patch("bugarena.rpc_worker.TournamentRunner", _FakeRunner):
        t_res = srv.agent_fix_tournament(
            repo_path=str(repo),
            repro_test_file=repro.test_file_path,
            candidate_patches_raw=[],
            auto_generate=True,
        )
    assert t_res["candidate_count"] == 1
    assert t_res["candidates"][0]["candidate_id"] == "c_gen"

    fake_bug = BugSpec(
        bug_id="bug_loop",
        repo_path=str(repo),
        suspects=[
            SuspectLocation(
                file_path="a.py",
                function_name="f",
                line_range=(1, 1),
                confidence=0.9,
                bug_type="Err",
                reasoning="x",
                code_snippet="x = 1",
            )
        ],
    )

    class _FakeEngine:
        def __init__(self, *_a: Any, **_kw: Any) -> None:
            pass

        def discover_from_trace(self, **_kw: Any) -> BugSpec:
            return fake_bug

    class _FakeEval:
        def __init__(self, **_kw: Any) -> None:
            pass

        def evaluate_candidates(self, **_kw: Any) -> tuple[list[Any], None]:
            return [], None

    with (
        patch("bugarena.rpc_worker.TournamentRunner", _FakeRunner),
        patch("bugarena.services.repair_workflow.BugDiscoveryEngine", _FakeEngine),
        patch("bugarena.services.repair_workflow.validate_red_baseline", return_value=repro),
        patch("bugarena.services.repair_workflow.PatchEvaluator", _FakeEval),
    ):
        a_res = srv.bugarena_autonomous_repair(
            repo_path=str(repo),
            error_log="Err",
            bug_description="broken",
            candidate_patches_raw=[],
            auto_generate=True,
        )
    assert a_res["tournament_id"]


@pytest.mark.asyncio
async def test_server_agent_scoreboard_env_and_cwd_resolution(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("BUGARENA_AGENT_SCORES_PATH", raising=False)
    monkeypatch.delenv("BUGARENA_STATE_DIR", raising=False)
    assert await srv.agent_scoreboard() == {"agents": {}}

    # CWD .bugarena/agent_scores.json
    cwd_scores = tmp_path / ".bugarena" / "agent_scores.json"
    cwd_scores.parent.mkdir(parents=True)
    cwd_scores.write_text(json.dumps({"agents": {"dom": {"email": "bob@example.com"}}}), encoding="utf-8")
    res_cwd = await srv.agent_scoreboard()
    assert "bob@example.com" not in str(res_cwd)
    assert "dom" in res_cwd["agents"]

    # BUGARENA_STATE_DIR override
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    (state_dir / "agent_scores.json").write_text(json.dumps({"agents": {"from_state": {}}}), encoding="utf-8")
    monkeypatch.setenv("BUGARENA_STATE_DIR", str(state_dir))
    assert "from_state" in (await srv.agent_scoreboard())["agents"]

    # BUGARENA_AGENT_SCORES_PATH override takes highest priority
    explicit = tmp_path / "explicit_scores.json"
    explicit.write_text(json.dumps({"agents": {"from_env": {}}}), encoding="utf-8")
    monkeypatch.setenv("BUGARENA_AGENT_SCORES_PATH", str(explicit))
    assert "from_env" in (await srv.agent_scoreboard())["agents"]


def test_server_scrub_payload_preserves_session_token_bools_and_paths(tmp_path: Path) -> None:
    run_dir = str(tmp_path / "UserRun")
    payload = {
        "session_token": "tok_live_keep_me",
        "api_keys_present": {"GEMINI_API_KEY": False, "OPENAI_API_KEY": True},
        "run_dir": run_dir,
        "report_md": str(tmp_path / "REPORT.md"),
        "bootstrap_code": "boot-secret-123",
        "watch_token": "wt-secret-456",
        "note": "Contact alice@example.com with ghp_1234567890abcdef1234",
    }
    cleaned = srv._scrub_payload(payload, base_dir=tmp_path)
    assert cleaned["session_token"] == "tok_live_keep_me"
    assert cleaned["api_keys_present"] == {"GEMINI_API_KEY": False, "OPENAI_API_KEY": True}
    assert cleaned["run_dir"] == run_dir
    assert cleaned["report_md"] == str(tmp_path / "REPORT.md")
    assert cleaned["bootstrap_code"] == "[REDACTED]"
    assert cleaned["watch_token"] == "[REDACTED]"
    assert "alice@example.com" not in cleaned["note"]
    assert "ghp_1234567890abcdef1234" not in cleaned["note"]


def test_m3_backward_compatible_imports_and_services_coverage() -> None:
    assert callable(services_pkg.handle_bug_detect)
    assert callable(services_pkg.handle_session_confirm)
    assert srv._BUG_REGISTRY is DEFAULT_REPAIR_REGISTRY.bugs
    assert srv._TOURNAMENT_REGISTRY is DEFAULT_REPAIR_REGISTRY.tournaments
    assert srv._REPRO_REGISTRY is DEFAULT_REPAIR_REGISTRY.repros
    assert srv._REGISTRY_LOCK is DEFAULT_REPAIR_REGISTRY.lock
    assert hasattr(collectors, "httpx")
    assert hasattr(collectors, "collect_sources")
    assert hasattr(runner, "observe_precision_route")
    assert hasattr(runner, "run_full_site_inspection")
    assert hasattr(precision, "PrecisionRun")
    assert hasattr(precision, "LearnedRulesStore")
