"""Service handlers for Group A repair tournament MCP tools."""

from __future__ import annotations

import ast
import json
import sys
import uuid
from pathlib import Path
from typing import Any

from bugarena.discovery.engine import BugDiscoveryEngine
from bugarena.evaluation.test_runner import PatchEvaluator
from bugarena.models.agent import PersonaType
from bugarena.models.bug import BugSpec, SuspectLocation
from bugarena.models.report import FixReport
from bugarena.models.tournament import TournamentRecord
from bugarena.reporting.markdown_formatter import (
    format_bug_diagnostic_markdown,
    format_markdown_report,
    save_markdown_report,
)
from bugarena.sandbox.security import (
    SecurityViolationError,
    scrub_sensitive_data,
    validate_safe_path,
)
from bugarena.services.payload_redaction import scrub_tool_payload
from bugarena.services.repair_state import DEFAULT_REPAIR_REGISTRY, RepairRegistry, run_coro_sync
from bugarena.synthesizer.red_validator import ReproductionFalsePositiveError, validate_red_baseline
from bugarena.synthesizer.test_generator import generate_reproduction_test_code
from bugarena.tournament.patch_parser import PatchValidationError, parse_and_validate_patch
from bugarena.tournament.runner import TournamentRunner

_UNSAFE_REPRO_CALLS = frozenset({
    "__import__",
    "eval",
    "exec",
    "compile",
    "open",
    "system",
    "popen",
    "write_text",
    "write_bytes",
    "unlink",
    "rmdir",
})
_UNSAFE_REPRO_IMPORTS = frozenset({
    "os",
    "subprocess",
    "shutil",
    "socket",
    "ctypes",
    "importlib",
    "http",
    "urllib",
    "requests",
    "httpx",
})

_ORIG_TOURNAMENT_RUNNER = TournamentRunner


def _resolve_tournament_runner_cls() -> type[TournamentRunner]:
    srv = sys.modules.get("bugarena.rpc_worker")
    if srv is not None:
        srv_cls = getattr(srv, "TournamentRunner", None)
        if srv_cls is not None and srv_cls is not _ORIG_TOURNAMENT_RUNNER:
            return srv_cls
    return TournamentRunner


def validate_repro_code_ast(repro_code: str) -> None:
    """Validate caller-supplied repro_code AST when no pre-verified tournament.repro_spec exists."""
    try:
        tree = ast.parse(repro_code)
    except SyntaxError as exc:
        raise ValueError(f"Invalid syntax in repro_code: {exc}") from exc

    for node in tree.body:
        if not isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.Assign, ast.AnnAssign, ast.Expr)):
            raise SecurityViolationError(f"Unsupported top-level statement {type(node).__name__} in repro_code")
        if isinstance(node, ast.Expr) and not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
            raise SecurityViolationError("Top-level executable expressions are disallowed in repro_code")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in _UNSAFE_REPRO_IMPORTS:
                    raise SecurityViolationError(f"Unsafe module import {alias.name!r} in repro_code")
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in _UNSAFE_REPRO_IMPORTS:
                raise SecurityViolationError(f"Unsafe module import {node.module!r} in repro_code")
        elif isinstance(node, ast.Name) and node.id in _UNSAFE_REPRO_CALLS:
            raise SecurityViolationError(f"Unsafe identifier {node.id!r} in repro_code")
        elif isinstance(node, ast.Attribute) and (node.attr.startswith("__") or node.attr in _UNSAFE_REPRO_CALLS):
            raise SecurityViolationError(f"Unsafe attribute {node.attr!r} in repro_code")


def handle_bug_detect(
    repo_path: str,
    error_log: str,
    hint: str = "",
    max_candidates: int = 3,
    *,
    registry: RepairRegistry = DEFAULT_REPAIR_REGISTRY,
) -> dict[str, Any]:
    if repo_path.startswith("-"):
        raise ValueError(f"Invalid repo_path: '{repo_path}' cannot start with '-'")

    bounded_error_log = error_log[-65536:] if len(error_log) > 65536 else error_log
    bounded_max = min(max(1, max_candidates), 10)

    engine = BugDiscoveryEngine(repo_path)
    bug_spec = engine.discover_from_trace(
        error_log=bounded_error_log, hint=hint or None, max_candidates=bounded_max
    )
    registry.store_bug(bug_spec.bug_id, bug_spec)
    return {
        "bug_id": bug_spec.bug_id,
        "repo_path": bug_spec.repo_path,
        "suspects": scrub_tool_payload([s.model_dump() for s in bug_spec.suspects], base_dir=repo_path),
        "trace_count": len(bug_spec.traces),
    }


def handle_bug_reproduce(
    repo_path: str,
    suspect_file: str,
    bug_description: str,
    function_name: str = "",
    call_expr: str = "",
    expected_behavior: str = "",
    *,
    registry: RepairRegistry = DEFAULT_REPAIR_REGISTRY,
) -> dict[str, Any]:
    if repo_path.startswith("-"):
        raise ValueError(f"Invalid repo_path: '{repo_path}' cannot start with '-'")
    if suspect_file:
        validate_safe_path(repo_path, suspect_file)
    bounded_desc = bug_description[:65536] if len(bug_description) > 65536 else bug_description
    suspect = SuspectLocation(
        file_path=suspect_file,
        function_name=function_name or "target",
        line_range=(1, 1),
        confidence=0.9,
        bug_type="Defect",
        reasoning=bounded_desc,
        code_snippet="",
    )
    test_code = generate_reproduction_test_code(
        suspect=suspect,
        bug_description=bounded_desc,
        call_expr=call_expr or None,
        expected_behavior=expected_behavior or None,
    )
    test_rel_path = f"tests/repro/test_issue_{uuid.uuid4().hex[:6]}.py"

    try:
        spec = validate_red_baseline(
            base_repo_path=repo_path,
            test_rel_path=test_rel_path,
            test_code=test_code,
        )
        registry.store_repro(repo_path, test_rel_path, spec)
        failure_parts = []
        if spec.initial_outcome:
            if spec.initial_outcome.stdout.strip():
                failure_parts.append(spec.initial_outcome.stdout.strip())
            if spec.initial_outcome.stderr.strip():
                failure_parts.append(spec.initial_outcome.stderr.strip())
        return {
            "status": "REPRODUCED_RED",
            "test_file_path": spec.test_file_path,
            "test_code": spec.test_code,
            "red_baseline_verified": spec.red_baseline_verified,
            "failure_output": "\n".join(failure_parts),
        }
    except ReproductionFalsePositiveError as err:
        return {
            "status": "FALSE_POSITIVE_REPRO",
            "test_file_path": test_rel_path,
            "test_code": test_code,
            "red_baseline_verified": False,
            "error": str(err),
        }


def handle_agent_fix_tournament(
    repo_path: str,
    repro_test_file: str,
    candidate_patches_raw: list[dict[str, Any]],
    auto_generate: bool = False,
    *,
    registry: RepairRegistry = DEFAULT_REPAIR_REGISTRY,
) -> dict[str, Any]:
    if repo_path.startswith("-"):
        return {"error": f"Invalid repo_path: '{repo_path}' cannot start with '-'"}
    if len(candidate_patches_raw) > 20:
        return {"error": f"Too many candidate patches ({len(candidate_patches_raw)} > 20 max)."}

    tournament_id = f"tourn_{uuid.uuid4().hex[:8]}"
    linked_repro = registry.lookup_repro(repo_path, repro_test_file)

    if auto_generate and not candidate_patches_raw and linked_repro is not None:
        runner_cls = _resolve_tournament_runner_cls()
        t_runner = runner_cls()
        b_spec = BugSpec(bug_id=f"bug_{uuid.uuid4().hex[:8]}", repo_path=str(Path(repo_path).resolve()))
        _tid, candidates = run_coro_sync(t_runner.run_tournament(b_spec, linked_repro))
    else:
        candidates = []
        seen_ids: set[str] = set()
        for item in candidate_patches_raw:
            if not isinstance(item, dict) or not isinstance(item.get("diff"), str):
                return {
                    "error": "Each candidate patch must be a dictionary containing a 'diff' string."
                }
            if len(item["diff"]) > 200_000:
                return {"error": "Candidate diff exceeds 200KB limit."}
            raw_persona = item.get("persona")
            persona_key = "surgical_minimalist" if raw_persona is None else raw_persona
            try:
                persona = PersonaType(persona_key)
            except ValueError:
                return {
                    "error": f"Invalid persona '{raw_persona}'. Allowed personas: {[p.value for p in PersonaType]}"
                }

            raw_expl = item.get("explanation")
            clean_expl = "" if raw_expl is None else str(raw_expl)
            raw_cid = item.get("candidate_id")
            if raw_cid is not None and not isinstance(raw_cid, str):
                return {"error": f"candidate_id must be a string, got {type(raw_cid).__name__}"}

            try:
                cand = parse_and_validate_patch(
                    raw_diff=item["diff"],
                    persona=persona,
                    explanation=clean_expl,
                    candidate_id=raw_cid,
                    protected_paths=[repro_test_file],
                )
            except (PatchValidationError, ValueError) as err:
                return {
                    "error": f"Invalid diff syntax in candidate '{raw_cid}': {err}"
                }

            if cand.candidate_id in seen_ids:
                return {"error": f"Duplicate candidate_id: '{cand.candidate_id}'"}
            seen_ids.add(cand.candidate_id)
            candidates.append(cand)

    tournament = TournamentRecord(
        tournament_id=tournament_id,
        repo_path=repo_path,
        candidates=candidates,
        evaluations=[],
        champion_candidate_id=None,
        repro_spec=linked_repro,
    )
    registry.store_tournament(tournament_id, tournament)

    return {
        "tournament_id": tournament_id,
        "candidate_count": len(candidates),
        "candidates": [c.model_dump() for c in candidates],
    }


def handle_evaluate_patches(
    repo_path: str,
    tournament_id: str,
    repro_test_file: str,
    repro_code: str,
    *,
    registry: RepairRegistry = DEFAULT_REPAIR_REGISTRY,
) -> dict[str, Any]:
    tournament = registry.get_tournament(tournament_id)
    if not tournament:
        return {"error": f"Tournament ID '{tournament_id}' not found."}

    if tournament.repro_spec is not None:
        if (
            repro_test_file != tournament.repro_spec.test_file_path
            or repro_code != tournament.repro_spec.test_code
        ):
            raise SecurityViolationError(
                "repro_test_file or repro_code does not match the tournament's verified repro_spec."
            )
        repro_spec = tournament.repro_spec
    else:
        validate_repro_code_ast(repro_code)
        repro_spec = validate_red_baseline(
            base_repo_path=repo_path,
            test_rel_path=repro_test_file,
            test_code=repro_code,
        )

    evaluator = PatchEvaluator(base_repo_path=repo_path)
    evaluations, champion_id = evaluator.evaluate_candidates(
        candidates=tournament.candidates,
        repro_spec=repro_spec,
    )

    with registry.lock:
        latest = registry.tournaments.get(tournament_id) or tournament
        updated_tournament = TournamentRecord(
            tournament_id=latest.tournament_id,
            repo_path=latest.repo_path,
            candidates=latest.candidates,
            evaluations=evaluations,
            champion_candidate_id=champion_id,
            bug_spec=latest.bug_spec,
            repro_spec=latest.repro_spec or repro_spec,
            bug_description=latest.bug_description,
            report_file_path=latest.report_file_path,
        )
        registry.tournaments[tournament_id] = updated_tournament
        registry.tournaments.move_to_end(tournament_id)

    return {
        "tournament_id": tournament_id,
        "champion_candidate_id": champion_id,
        "leaderboard": [e.model_dump() for e in evaluations],
    }


def handle_generate_fix_report(
    tournament_id: str,
    format: str = "markdown",
    output_file: str = "",
    *,
    registry: RepairRegistry = DEFAULT_REPAIR_REGISTRY,
) -> dict[str, Any]:
    tournament = registry.get_tournament(tournament_id)
    if not tournament:
        return {"error": f"Tournament ID '{tournament_id}' not found."}

    report_md = format_markdown_report(tournament)
    champion_patch = None
    if tournament.champion_candidate_id:
        champion_patch = next(
            (
                c.diff
                for c in tournament.candidates
                if c.candidate_id == tournament.champion_candidate_id
            ),
            None,
        )

    if format not in ("markdown", "json", "diff"):
        raise ValueError(f"Unsupported format {format!r}; expected 'markdown', 'json', or 'diff'.")

    saved_path: Path | None = None
    if format == "json":
        default_json = str(
            Path(tournament.repo_path) / "reports" / f"bug_report_{tournament.tournament_id}.json"
        )
        out_path = output_file or default_json
        safe_out = validate_safe_path(tournament.repo_path, out_path)
        json_payload = {
            "tournament_id": tournament.tournament_id,
            "champion_candidate_id": tournament.champion_candidate_id,
            "evaluations": [e.model_dump() for e in tournament.evaluations],
            "champion_diff": champion_patch,
        }
        saved_path = save_markdown_report(
            json.dumps(json_payload, indent=2), safe_out, base_dir=tournament.repo_path
        )
    elif format == "markdown":
        out_path = output_file or str(
            Path(tournament.repo_path) / "reports" / f"bug_report_{tournament.tournament_id}.md"
        )
        safe_out = validate_safe_path(tournament.repo_path, out_path)
        saved_path = save_markdown_report(report_md, safe_out, base_dir=tournament.repo_path)
    elif output_file:
        safe_out = validate_safe_path(tournament.repo_path, output_file)
        saved_path = save_markdown_report(
            champion_patch or "", safe_out, base_dir=tournament.repo_path
        )

    champion_cand = (
        next((c for c in tournament.candidates if c.candidate_id == tournament.champion_candidate_id), None)
        if tournament.champion_candidate_id
        else None
    )
    champion_eval = (
        next((e for e in tournament.evaluations if e.candidate_id == tournament.champion_candidate_id), None)
        if tournament.champion_candidate_id
        else None
    )

    fix_report = FixReport(
        tournament_id=tournament.tournament_id,
        champion_patch=champion_cand,
        champion_eval=champion_eval,
        summary_markdown=report_md,
        git_patch_diff=champion_patch or "",
        report_file_path=str(saved_path) if saved_path else None,
    )
    if saved_path is not None:
        registry.store_tournament(
            tournament.tournament_id,
            tournament.model_copy(update={"report_file_path": str(saved_path)}),
        )

    if format == "json":
        return {
            "tournament_id": tournament.tournament_id,
            "champion_candidate_id": tournament.champion_candidate_id,
            "evaluations": [e.model_dump() for e in tournament.evaluations],
            "champion_diff": champion_patch,
            "report_file_path": str(saved_path) if saved_path else "",
            "report": fix_report.model_dump(),
        }
    if format == "diff":
        return {
            "diff": champion_patch or "",
            "git_patch_diff": champion_patch or "",
            "report_file_path": str(saved_path) if saved_path else "",
        }
    return {
        "report_markdown": report_md,
        "summary_markdown": report_md,
        "champion_diff": champion_patch or "",
        "git_patch_diff": champion_patch or "",
        "report_file_path": str(saved_path) if saved_path else "",
        "report": fix_report.model_dump(),
    }


def handle_generate_bug_report(
    repo_path: str,
    error_log: str,
    bug_description: str = "",
    hint: str = "",
    output_file: str = "",
    *,
    registry: RepairRegistry = DEFAULT_REPAIR_REGISTRY,
) -> dict[str, Any]:
    if repo_path.startswith("-"):
        raise ValueError(f"Invalid repo_path: '{repo_path}' cannot start with '-'")
    bounded_log = error_log[-65536:] if len(error_log) > 65536 else error_log
    engine = BugDiscoveryEngine(repo_path)
    bug_spec = engine.discover_from_trace(error_log=bounded_log, hint=hint or None)
    registry.store_bug(bug_spec.bug_id, bug_spec)

    repro_spec = registry.lookup_repro(repo_path)

    report_md = (
        f"# Bug Diagnostic Report\n"
        f"**Bug ID**: `{bug_spec.bug_id}`  \n"
        f"**Repository**: `{bug_spec.repo_path}`  \n\n"
    )
    report_md += format_bug_diagnostic_markdown(
        bug_spec=bug_spec,
        repro_spec=repro_spec,
        bug_description=bug_description,
    )

    report_md = scrub_sensitive_data(report_md, base_dir=repo_path)
    out_path = output_file or str(Path(repo_path) / "reports" / f"bug_report_{bug_spec.bug_id}.md")
    safe_out = validate_safe_path(repo_path, out_path)
    saved_path = save_markdown_report(report_md, safe_out, base_dir=repo_path)

    return {
        "bug_id": bug_spec.bug_id,
        "report_markdown": report_md,
        "report_file_path": str(saved_path),
        "suspects": scrub_tool_payload([s.model_dump() for s in bug_spec.suspects], base_dir=repo_path),
    }


def handle_autonomous_repair(
    repo_path: str,
    error_log: str,
    bug_description: str,
    candidate_patches_raw: list[dict[str, Any]],
    hint: str = "",
    call_expr: str = "",
    expected_behavior: str = "",
    output_report_file: str = "",
    auto_generate: bool = False,
    *,
    registry: RepairRegistry = DEFAULT_REPAIR_REGISTRY,
) -> dict[str, Any]:
    bounded_error = error_log[-65536:] if len(error_log) > 65536 else error_log
    bounded_desc = bug_description[:65536] if len(bug_description) > 65536 else bug_description
    candidate_warning = ""
    if len(candidate_patches_raw) > 20:
        candidate_warning = (
            f"Truncated candidate_patches_raw from {len(candidate_patches_raw)} to 20."
        )
        bounded_candidates = candidate_patches_raw[:20]
    else:
        bounded_candidates = candidate_patches_raw

    # 1. Detection
    detect_res = handle_bug_detect(repo_path, bounded_error, hint=hint, registry=registry)
    suspects = detect_res["suspects"]
    if not suspects:
        return {
            "status": "NO_SUSPECTS_FOUND",
            "bug_id": detect_res["bug_id"],
            "error": "No source suspect locations could be localized from error_log.",
        }
    primary_file = suspects[0]["file_path"]
    primary_func = suspects[0]["function_name"]

    # 2. Reproduction
    repro_res = handle_bug_reproduce(
        repo_path=repo_path,
        suspect_file=primary_file,
        bug_description=bounded_desc,
        function_name=primary_func,
        call_expr=call_expr,
        expected_behavior=expected_behavior,
        registry=registry,
    )
    if repro_res.get("status") != "REPRODUCED_RED":
        return {
            "status": repro_res.get("status", "FAILED_REPRO"),
            "error": repro_res.get("error", "Reproduction test did not verify a Red-baseline."),
            "repro_res": repro_res,
        }

    test_rel_path = repro_res["test_file_path"]
    test_code = repro_res["test_code"]

    # Optional gated LLM candidate generation via TournamentRunner
    if not bounded_candidates and auto_generate:
        b_spec = registry.get_bug(detect_res["bug_id"])
        r_spec = registry.lookup_repro(repo_path, test_rel_path)
        if b_spec and r_spec:
            runner_cls = _resolve_tournament_runner_cls()
            t_runner = runner_cls()
            _tid, gen_cands = run_coro_sync(t_runner.run_tournament(b_spec, r_spec))
            bounded_candidates = [
                {
                    "candidate_id": c.candidate_id,
                    "persona": c.persona.value,
                    "explanation": c.explanation,
                    "diff": c.diff,
                }
                for c in gen_cands
            ]

    # 3. Tournament registration
    tourn_res = handle_agent_fix_tournament(
        repo_path=repo_path,
        repro_test_file=test_rel_path,
        candidate_patches_raw=bounded_candidates,
        registry=registry,
    )
    if "error" in tourn_res:
        return tourn_res
    t_id = tourn_res["tournament_id"]

    # Enrich tournament record with bug and repro specs BEFORE acquiring registry.lock (non-reentrant!)
    linked_bug_spec = registry.get_bug(detect_res["bug_id"])
    r_spec_linked = registry.lookup_repro(repo_path, test_rel_path)
    with registry.lock:
        existing_t = registry.tournaments.get(t_id)
        if existing_t:
            updated_t = TournamentRecord(
                tournament_id=existing_t.tournament_id,
                repo_path=existing_t.repo_path,
                candidates=existing_t.candidates,
                evaluations=existing_t.evaluations,
                champion_candidate_id=existing_t.champion_candidate_id,
                bug_spec=linked_bug_spec,
                repro_spec=r_spec_linked,
                bug_description=bounded_desc,
            )
            registry.tournaments[t_id] = updated_t
            registry.tournaments.move_to_end(t_id)

    # 4. Evaluation
    eval_res = handle_evaluate_patches(
        repo_path=repo_path,
        tournament_id=t_id,
        repro_test_file=test_rel_path,
        repro_code=test_code,
        registry=registry,
    )
    if "error" in eval_res:
        return eval_res

    # 5. Report
    report_res = handle_generate_fix_report(
        t_id, format="markdown", output_file=output_report_file, registry=registry
    )

    out_dict: dict[str, Any] = {
        "tournament_id": t_id,
        "champion_candidate_id": eval_res["champion_candidate_id"],
        "leaderboard": eval_res["leaderboard"],
        "report_markdown": report_res["report_markdown"],
        "summary_markdown": report_res["summary_markdown"],
        "champion_diff": report_res["champion_diff"],
        "git_patch_diff": report_res["git_patch_diff"],
        "report_file_path": report_res["report_file_path"],
    }
    if candidate_warning:
        out_dict["warning"] = candidate_warning
    return out_dict
