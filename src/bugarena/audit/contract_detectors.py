"""Dispatcher, model contract, and server schema offline detector."""

from __future__ import annotations

from pathlib import Path

from bugarena.audit.draft_factory import _draft, _find_line, _read_rel
from bugarena.audit.ledger import FindingDraft, SeverityLevel
from bugarena.audit.tools import execute_grounding_tool


def _detect_dispatcher_and_models(repo: Path, allowed: tuple[str, ...], role: str) -> list[FindingDraft]:
    findings: list[FindingDraft] = []
    execute_grounding_tool(
        "ast_scan",
        allowed,
        repo,
        rel_paths=[
            "src/bugarena/models/bug.py",
            "src/bugarena/models/tournament.py",
            "src/bugarena/models/report.py",
            "src/bugarena/tournament/providers/dispatcher.py",
        ],
    )

    # 1. Dispatcher routing & null/temperature bugs (ECC-016 / BA-010, ECC-035 / BA-011)
    disp_text, disp_lines = _read_rel(repo, "src/bugarena/tournament/providers/dispatcher.py")
    idx_groq = disp_text.find('"groq" in model.lower()') if disp_text else -1
    idx_ollama = disp_text.find('"ollama" in model.lower()') if disp_text else -1
    if disp_text and 0 <= idx_groq < idx_ollama:
        ln = _find_line(disp_lines, r'"ollama" in model\.lower\(\)')
        findings.append(
            _draft(
                title="MultiModelDispatcher misroutes ollama/{llama,qwen} to Groq, rewrites overrides, crashes on null content",
                file="src/bugarena/tournament/providers/dispatcher.py",
                line_start=ln - 10,
                line_end=ln + 5,
                symbol="MultiModelDispatcher.generate_patch",
                category="logic",
                what_it_is="generate_patch checks qwen/llama before ollama/, rewrites explicit gemini/groq overrides, _call_anthropic omits groq/deepseek, _call_openai sends temperature to o3-mini, and content: None crashes strip().",
                what_it_does="Local Ollama calls hit api.groq.com, DeepSeek-only DEFENSIVE_GUARDIAN picks gemma, and null API content raises AttributeError.",
                root_cause="Model routing inspects family substrings ahead of provider prefix and extracts text without None guards.",
                inputs="model_override='ollama/llama3.2' or response choices[0].message.content=None",
                expected="Routes ollama/ to localhost:11434 and returns ('', error) cleanly on None",
                actual="Hits api.groq.com and crashes AttributeError",
                probe_script="""
import asyncio, os, sys
from unittest.mock import patch
import httpx
from bugarena.models.agent import PersonaType
from bugarena.models.bug import BugSpec
from bugarena.models.repro import ReproTestSpec
from bugarena.tournament.providers.dispatcher import MultiModelDispatcher, extract_diff_and_explanation

seen = []
def handler(request):
    seen.append(str(request.url))
    return httpx.Response(200, json={"response": "ok", "choices": [{"message": {"content": None}}]})

async def main():
    os.environ["GROQ_API_KEY"] = "test_key"
    d = MultiModelDispatcher()
    bug = BugSpec(bug_id="b", repo_path=".")
    repro = ReproTestSpec(test_file_path="t.py", test_code="pass", red_baseline_verified=True)
    orig_client = httpx.AsyncClient
    def patched_client(**kw):
        kw["transport"] = httpx.MockTransport(handler)
        return orig_client(**kw)
    with patch("httpx.AsyncClient", side_effect=patched_client):
        try:
            await d.generate_patch(PersonaType.SURGICAL_MINIMALIST, bug, repro, model_override="ollama/llama3.2")
        except AttributeError as exc:
            print(f"REPRODUCED: AttributeError {exc} seen={seen}")
            return 1
    if any("groq.com" in u for u in seen):
        print(f"REPRODUCED: ollama/llama3.2 routed to {seen}")
        return 1
    print(f"DISPROVED: routed cleanly to {seen}")
    return 0

sys.exit(asyncio.run(main()))
""",
                suggested_fix="Route 'ollama/' and 'localhost' first, stop clobbering explicit overrides, add DeepSeek to DEFENSIVE_GUARDIAN, delegate _call_anthropic cleanly, guard None text, omit temperature for o-series.",
                risks="Test callers checking 'default'/'gemini'/'groq' sentinel aliases still map cleanly.",
                regression_test_idea="MockTransport tests for ollama/llama3.2, explicit overrides, None content, o3-mini, and _call_anthropic fallback",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    if disp_text and "diff --git" not in disp_text.split("DIFF_BLOCK_REGEX")[1][:150]:
        ln = _find_line(disp_lines, r"DIFF_BLOCK_REGEX")
        findings.append(
            _draft(
                title="extract_diff_and_explanation fails on diff --git fences and leaks closing fence/prose",
                file="src/bugarena/tournament/providers/dispatcher.py",
                line_start=ln,
                line_end=ln + 16,
                symbol="extract_diff_and_explanation",
                category="logic",
                what_it_is="DIFF_BLOCK_REGEX rejects 'diff --git' headers and RAW_DIFF_REGEX captures closing ``` fence and trailing prose.",
                what_it_does="Valid LLM outputs with git diff headers either return empty diff or unparsable patch diffs.",
                root_cause="DIFF_BLOCK_REGEX requires '--- ' as first line in fence and RAW_DIFF_REGEX greedily matches until end of text.",
                inputs="```diff\\ndiff --git a/a.py b/a.py\\n--- a/a.py\\n+++ b/a.py\\n@@ -1 +1 @@\\n-x\\n+y\\n```\\nTrailing",
                expected="Extracts clean diff without ``` or Trailing",
                actual="RAW_DIFF_REGEX matches and leaks ```\\nTrailing into diff",
                probe_script="""
import sys
from bugarena.tournament.providers.dispatcher import extract_diff_and_explanation
txt = "```diff\\ndiff --git a/a.py b/a.py\\n--- a/a.py\\n+++ b/a.py\\n@@ -1 +1 @@\\n-x\\n+y\\n```\\nTrailing prose."
diff, expl = extract_diff_and_explanation(txt)
if "```" in diff or "Trailing" in diff or not diff:
    print(f"REPRODUCED: diff leaked={diff!r}")
    sys.exit(1)
print("DISPROVED: extracted clean git diff")
""",
                suggested_fix="Allow optional 'diff --git' and 'index' lines in DIFF_BLOCK_REGEX (with \\r?\\n) and stop RAW_DIFF_REGEX before ``` fences or non-diff prose.",
                risks="None.",
                regression_test_idea="Test fenced/unfenced diff --git blocks with CRLF and trailing commentary",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 2. Models immutability / extra="forbid" / StrEnum (ECC-023)
    bug_text, _ = _read_rel(repo, "src/bugarena/models/bug.py")
    if bug_text and 'extra="forbid"' not in bug_text:
        findings.append(
            _draft(
                title="Domain models allow mutable Sequence/list fields, extra keys, and Enum string drift",
                file="src/bugarena/models/bug.py",
                line_start=1,
                line_end=44,
                symbol="BugSpec / PersonaType / FixReport",
                category="data-integrity",
                what_it_is="Models accept list inputs stored as mutable sequences, omit extra='forbid', and PersonaType(str, Enum) formats str(p) as 'PersonaType.X' on Python 3.11+.",
                what_it_does="Frozen models remain shallow-mutable via suspects[0] append and silent extra kwargs like FixReport(champion_candidate_id=...) pass undetected.",
                root_cause="Domain models use Sequence annotations instead of tuple and omit extra='forbid' and StrEnum.",
                inputs="BugSpec(bug_id='b', repo_path='.', suspects=[...]); str(PersonaType.SURGICAL_MINIMALIST)",
                expected="Immutable tuple fields, StrEnum formatting 'surgical_minimalist', ValidationError on extra keys",
                actual="In-place suspects list mutation succeeds and extra keys silently dropped",
                probe_script="""
import sys
from pydantic import ValidationError
from bugarena.models.agent import PersonaType
from bugarena.models.bug import BugSpec
from bugarena.models.report import FixReport
b = BugSpec(bug_id="b", repo_path=".", suspects=[])
extra_ok = True
try:
    FixReport(tournament_id="t", summary_markdown="m", git_patch_diff="", unknown_kw=1)
except ValidationError:
    extra_ok = False
if isinstance(b.suspects, list) or str(PersonaType.SURGICAL_MINIMALIST) != "surgical_minimalist" or extra_ok:
    print(f"REPRODUCED: list={isinstance(b.suspects, list)} str_enum={str(PersonaType.SURGICAL_MINIMALIST)} extra_accepted={extra_ok}")
    sys.exit(1)
print("DISPROVED: immutable tuples, StrEnum, and extra=forbid active")
""",
                suggested_fix="Use tuple annotations, StrEnum, ConfigDict(frozen=True, extra='forbid'), and invariant validators across models/*.",
                risks="Callers passing invalid extra kwargs will now get ValidationError instead of silent data loss.",
                regression_test_idea="Test extra=forbid, tuple immutability, and StrEnum string value",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    # 3. FixReport mismatch + format='diff'/'json' overwrite + server concurrency/dup IDs
    srv_text, srv_lines = _read_rel(repo, "src/bugarena/server.py")
    if srv_text and "champion_candidate_id=tournament.champion_candidate_id" in srv_text:
        ln = _find_line(srv_lines, r"fix_report = FixReport\(")
        findings.append(
            _draft(
                title="FixReport kwarg mismatch drops champion_patch/eval and json/diff writes .md files",
                file="src/bugarena/server.py",
                line_start=ln - 8,
                line_end=ln + 25,
                symbol="generate_fix_report",
                category="data-integrity",
                what_it_is="generate_fix_report passes unknown kwarg champion_candidate_id to FixReport (leaving champion_patch/eval None) and writes Markdown even when format='json' or 'diff'.",
                what_it_does="API clients lose structured champion telemetry and get unexpected .md files on disk.",
                root_cause="server.py passes mismatched kwargs to FixReport and unconditionally calls save_markdown_report before branching on format.",
                inputs="generate_fix_report(t_id, format='json')",
                expected="FixReport contains champion_patch/champion_eval; format='json' writes JSON with .json extension; diff returns diff without bogus .md",
                actual="champion_patch/eval are None and Markdown is written for json/diff",
                probe_script="""
import tempfile, sys
from pathlib import Path
import bugarena.server as srv
with tempfile.TemporaryDirectory() as d:
    r = Path(d) / "r"; r.mkdir()
    (r / "m.py").write_text("def f():\\n    return 1\\n")
    t = srv.agent_fix_tournament(str(r), "tests/t.py", [{"candidate_id": "c1", "persona": "surgical_minimalist", "explanation": "ok", "diff": "--- a/m.py\\n+++ b/m.py\\n@@ -1,2 +1,2 @@\\n def f():\\n-    return 1\\n+    return 2\\n"}])
    srv.evaluate_patches(str(r), t["tournament_id"], "tests/t.py", "from m import f\\ndef test_r(): assert f() == 2\\n")
    res = srv.generate_fix_report(t["tournament_id"], format="json")
    rep = res.get("report", {})
    md_files = list((r / "reports").glob("*.md")) if (r / "reports").exists() else []
    if rep.get("champion_patch") is None or md_files:
        print(f"REPRODUCED: champion_patch={rep.get('champion_patch') is not None} md_for_json={len(md_files)}")
        sys.exit(1)
    print("DISPROVED: FixReport populated and format='json' handled properly")
""",
                suggested_fix="Pass champion_patch and champion_eval to FixReport, populate report_file_path on TournamentRecord, validate format, write .json for json, skip write for diff unless output_file given.",
                risks="None.",
                regression_test_idea="Test FixReport fields populated and json/diff formats",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    if srv_text and "tournament = _TOURNAMENT_REGISTRY.get(tournament_id)" in srv_text:
        ln = _find_line(srv_lines, r"tournament = _TOURNAMENT_REGISTRY\.get")
        findings.append(
            _draft(
                title="Unlocked _TOURNAMENT_REGISTRY read, FIFO eviction instead of LRU, and duplicate candidate_id handling",
                file="src/bugarena/server.py",
                line_start=35,
                line_end=ln + 5,
                symbol="_store_tournament / evaluate_patches / agent_fix_tournament",
                category="concurrency",
                what_it_is="evaluate_patches reads _TOURNAMENT_REGISTRY unlocked, registries use FIFO without move_to_end, and agent_fix_tournament accepts duplicate candidate_ids and explanation=None crash.",
                what_it_does="Active entries evict prematurely, duplicate IDs collide in cand_map, and null explanations crash with ValidationError.",
                root_cause="Registries lack move_to_end/locked read-modify-write and agent_fix_tournament skips duplicate/null guards.",
                inputs="explanation=None or duplicate candidate_id or 101 stores after reading key 0",
                expected="Returns structured error on duplicate candidate_id, handles null explanation, protects locks and LRU order",
                actual="Crashes with ValidationError on null explanation and evicts recently read entries",
                probe_script="""
import tempfile, sys
from pathlib import Path
import bugarena.server as srv
with tempfile.TemporaryDirectory() as d:
    r = Path(d) / "r"; r.mkdir()
    try:
        res = srv.agent_fix_tournament(str(r), "t.py", [{"candidate_id": "dup", "explanation": None, "diff": "--- a/a.py\\n+++ b/a.py\\n@@ -1 +1 @@\\n-x\\n+y\\n"}, {"candidate_id": "dup", "explanation": "ok", "diff": "--- a/a.py\\n+++ b/a.py\\n@@ -1 +1 @@\\n-x\\n+z\\n"}])
    except Exception as exc:
        print(f"REPRODUCED: unhandled {type(exc).__name__}: {exc}")
        sys.exit(1)
    if "error" not in res:
        print(f"REPRODUCED: duplicate candidate_id accepted without error: {res}")
        sys.exit(1)
    print("DISPROVED: duplicate IDs and null explanation handled")
""",
                suggested_fix="Lock evaluate_patches reads, call move_to_end for LRU, normalize explanation or '', reject duplicate candidate_id cleanly.",
                risks="Callers submitting duplicate candidate_ids now receive an error dict.",
                regression_test_idea="Test duplicate candidate_id rejection, null explanation, and LRU retention",
                severity=SeverityLevel.HIGH,
                found_by=role,
            )
        )

    return findings
