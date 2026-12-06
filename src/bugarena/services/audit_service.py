"""Service handlers for Group B repository audit & fix-loop MCP tools."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from bugarena.audit.fix_loop import run_fix_loop_session
from bugarena.audit.loop import LoopOperator
from bugarena.sandbox.security import validate_safe_path
from bugarena.services.payload_redaction import scrub_tool_payload


async def handle_audit_start(
    operator: LoopOperator,
    repo_path: str,
    mode: str = "read_only",
    max_rounds: int = 6,
    agents: list[str] | None = None,
) -> dict[str, Any]:
    if repo_path.startswith("-"):
        raise ValueError(f"Invalid repo_path: '{repo_path}' cannot start with '-'")
    res = await asyncio.to_thread(
        operator.start,
        repo_path,
        mode=mode,
        max_rounds=max_rounds,
        agents=agents,
    )
    return scrub_tool_payload(res, base_dir=repo_path)


async def handle_audit_round(
    operator: LoopOperator,
    run_id: str,
    auto_generate: bool = False,
) -> dict[str, Any]:
    if not run_id or run_id.startswith("-"):
        raise ValueError("Invalid run_id")
    res = await operator.run_round(run_id, auto_generate=auto_generate)
    return scrub_tool_payload(res)


async def handle_audit_status(operator: LoopOperator, run_id: str) -> dict[str, Any]:
    if not run_id or run_id.startswith("-"):
        raise ValueError("Invalid run_id")
    res = await asyncio.to_thread(operator.status, run_id)
    return scrub_tool_payload(res)


async def handle_finding_verify(
    operator: LoopOperator, run_id: str, finding_id: str
) -> dict[str, Any]:
    if not run_id or not finding_id:
        raise ValueError("run_id and finding_id are required")
    res = await asyncio.to_thread(operator.verify_one, run_id, finding_id)
    return scrub_tool_payload(res)


async def handle_audit_report(
    operator: LoopOperator,
    run_id: str,
    format: str = "markdown",
    output_file: str | None = None,
) -> dict[str, Any]:
    if format not in ("markdown", "json"):
        raise ValueError(f"Invalid format {format!r}; expected 'markdown' or 'json'")
    _rdir, state, _ledger, _cov = await asyncio.to_thread(operator.load_run, run_id)
    validated_out: Path | None = None
    if output_file:
        validated_out = validate_safe_path(state.repo_path, output_file)
    res = await asyncio.to_thread(
        operator.report,
        run_id,
        format=format,
        output_file=validated_out,
    )
    return scrub_tool_payload(res, base_dir=state.repo_path)


async def handle_fix_loop_start(
    operator: LoopOperator,
    run_id: str,
    finding_ids: list[str] | None = None,
    auto_generate: bool = False,
) -> dict[str, Any]:
    if not run_id or run_id.startswith("-"):
        raise ValueError("Invalid run_id")
    res = await run_fix_loop_session(
        operator,
        run_id,
        finding_ids=finding_ids,
        auto_generate=auto_generate,
    )
    return scrub_tool_payload(res)
