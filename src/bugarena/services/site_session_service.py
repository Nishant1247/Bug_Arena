"""Service handlers for Group C site-audit session, verification, scoreboard, and skill-merge tools."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import Context, MCPServer
from pydantic import Field, create_model

from bugarena.audit.loop import LoopOperator
from bugarena.browser.discovery import discover_browsers, extract_browser_overrides
from bugarena.inspect.precision import PrecisionProfile
from bugarena.inspect.site_audit import SiteAuditCoordinator
from bugarena.linking import link_site_and_project_findings
from bugarena.reporting.v2_report import build_precision_report, build_v2_report_bundle
from bugarena.services.payload_redaction import scrub_tool_payload
from bugarena.skills_merge import merge_both_skills as merge_both_skills_impl
from bugarena.tournament.providers.cross_vendor import analyze_findings_cross_vendor
from bugarena.truth import AgentScoreboard, ClaimLedger, EvidenceVault
from bugarena.verify import build_verify_pack


def resolve_global_scores_path(coordinator: SiteAuditCoordinator | None = None) -> Path:
    """Resolve cumulative agent_scores.json honoring env overrides -> CWD -> explicit coordinator root."""
    explicit = os.environ.get("BUGARENA_AGENT_SCORES_PATH", "").strip()
    if explicit:
        return Path(explicit)
    state_dir = os.environ.get("BUGARENA_STATE_DIR", "").strip()
    if state_dir:
        return Path(state_dir) / "agent_scores.json"
    cwd_path = Path.cwd() / ".bugarena" / "agent_scores.json"
    if cwd_path.is_file():
        return cwd_path
    if coordinator is not None:
        root = Path(coordinator.sessions.default_output_root)
        if root.is_absolute():
            alt = root.parent / ".bugarena" / "agent_scores.json"
            if alt.is_file():
                return alt
    return cwd_path


def authorize_v2_tool(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    tool_name: str,
    session_token: str,
) -> dict[str, Any]:
    sess = coordinator.sessions.get_session(run_id)
    if not session_token or not secrets.compare_digest(session_token, sess["session_token"]):
        raise PermissionError("Invalid session_token; run session_confirm first.")
    if not coordinator.sessions.is_tool_allowed(run_id, tool_name):
        raise PermissionError(f"Tool '{tool_name}' is not permitted by session active_tools / tools_denied.")
    return sess


async def request_ide_browser_permission(
    ctx: Context | None,
    *,
    target_url: str,
    overrides: dict[str, str] | None = None,
) -> tuple[list[str], dict[str, str]]:
    """Ask the IDE user interactively via MCP elicitation which discovered browser(s) to permit."""
    if ctx is None or getattr(ctx, "request_context", None) is None or not hasattr(ctx, "elicit"):
        return [], {}

    found = [b for b in discover_browsers(overrides=overrides) if b.found]
    fields: dict[str, Any] = {
        f"allow_{b.name}": (
            bool,
            Field(default=False, description=f"Permit {b.name} ({b.executable})"),
        )
        for b in found
    }
    fields["custom_browser_name"] = (
        str,
        Field(default="", description="Optional unlisted browser name (e.g. edge, helium)"),
    )
    fields["custom_browser_path"] = (
        str,
        Field(default="", description="Optional executable path for custom browser"),
    )
    PermissionSchema = create_model("IDEBrowserPermissionRequest", **fields)
    names_label = ", ".join(b.name for b in found) or "none auto-detected"
    try:
        elicit_res = await ctx.elicit(
            f"Grant BugArena isolated CDP access for {target_url or 'target site'}? "
            f"Detected browsers: {names_label}. All options start unchecked.",
            PermissionSchema,
        )
    except Exception:  # noqa: BLE001
        return [], {}
    if getattr(elicit_res, "action", None) != "accept" or getattr(elicit_res, "data", None) is None:
        return [], {}
    data = elicit_res.data
    chosen = [b.name for b in found if getattr(data, f"allow_{b.name}", False)]
    custom_overrides: dict[str, str] = {}
    c_name = str(getattr(data, "custom_browser_name", "") or "").strip().lower()
    c_path = str(getattr(data, "custom_browser_path", "") or "").strip()
    if c_name and c_path:
        chosen.append(c_name)
        custom_overrides[c_name] = c_path
    return chosen, custom_overrides


async def handle_session_prepare(
    coordinator: SiteAuditCoordinator,
    user_hint: str | None = None,
) -> dict[str, Any]:
    res = await asyncio.to_thread(coordinator.sessions.session_prepare, user_hint)
    return scrub_tool_payload(res)


async def handle_session_confirm(
    coordinator: SiteAuditCoordinator,
    mcp: MCPServer,
    answers: dict[str, Any],
    ctx: Context | None = None,
) -> dict[str, Any]:
    enriched = dict(answers)
    if enriched.get("browsers") is None:
        overrides = extract_browser_overrides(enriched)
        chosen, extra_ovr = await request_ide_browser_permission(
            ctx,
            target_url=str(enriched.get("site_url") or ""),
            overrides=overrides,
        )
        if chosen:
            enriched["browsers"] = chosen
            for k, v in extra_ovr.items():
                enriched[f"{k}_path"] = v
    registered = await mcp.list_tools()
    tool_names = tuple(t.name for t in registered)
    res = await asyncio.to_thread(
        coordinator.sessions.session_confirm,
        enriched,
        all_tool_names=tool_names,
    )
    return scrub_tool_payload(res)


async def precision_round(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    profile: PrecisionProfile | None,
    cap: int | None,
    *,
    url: str | None = None,
) -> dict[str, Any] | None:
    state = coordinator.precision_status(run_id)
    if not state and profile is None:
        if cap is not None:
            raise ValueError("Select a precision_profile to set max_iterations.")
        return None
    policy = coordinator.sessions.get_session(run_id)["policy"]
    if url is not None and url != policy.site_url:
        raise ValueError("Start a precision audit with the site_url from session_confirm.")
    selected = PrecisionProfile(profile or state["profile"])
    limit = cap if cap is not None else state.get("max_iterations", 60)
    if not 1 <= limit <= 60:
        raise ValueError("max_iterations must be between 1 and 60.")
    if state and (selected != state["profile"] or limit != state["max_iterations"]):
        raise ValueError("Precision profile and iteration limit are fixed for this run.")
    result = await coordinator.precision_round(run_id, selected.value, limit)
    return scrub_tool_payload(result)


async def handle_site_audit_start(
    coordinator: SiteAuditCoordinator,
    url: str,
    run_id: str,
    session_token: str,
    headless: bool | None = None,
    panels: str | list[str] = "all",
    watch_mode: str | None = None,
    ctx: Context | None = None,
    precision_profile: PrecisionProfile | None = None,
    max_iterations: int | None = None,
) -> dict[str, Any]:
    sess = authorize_v2_tool(coordinator, run_id, "site_audit_start", session_token)
    sess["policy"].assert_action_allowed("navigate", target_url=url)
    if not sess["browsers"]:
        chosen, extra_ovr = await request_ide_browser_permission(ctx, target_url=url)
        if chosen:
            coordinator.sessions.grant_browsers(run_id, chosen, overrides=extra_ovr)
    precision = await precision_round(coordinator, run_id, precision_profile, max_iterations, url=url)
    if precision is not None:
        return precision
    res = await coordinator.start_and_run_round(
        run_id,
        headless=headless,
        panels=panels,
        target_url=url,
        watch_mode=watch_mode,
        ctx=ctx,
    )
    return scrub_tool_payload(res)


async def handle_site_audit_round(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    headless: bool | None = None,
    panels: str | list[str] = "all",
    session_token: str = "",
    watch_mode: str | None = None,
    ctx: Context | None = None,
    precision_profile: PrecisionProfile | None = None,
    max_iterations: int | None = None,
) -> dict[str, Any]:
    sess = authorize_v2_tool(coordinator, run_id, "site_audit_round", session_token)
    if not sess["browsers"]:
        chosen, extra_ovr = await request_ide_browser_permission(
            ctx, target_url=sess["policy"].site_url
        )
        if chosen:
            coordinator.sessions.grant_browsers(run_id, chosen, overrides=extra_ovr)
    precision = await precision_round(coordinator, run_id, precision_profile, max_iterations)
    if precision is not None:
        return precision
    res = await coordinator.start_and_run_round(
        run_id,
        headless=headless,
        panels=panels,
        watch_mode=watch_mode,
        ctx=ctx,
    )
    return scrub_tool_payload(res)


async def handle_site_audit_status(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "site_audit_status", session_token)
    precision = coordinator.precision_status(run_id)
    if precision:
        return scrub_tool_payload(precision)
    res = await asyncio.to_thread(coordinator.status, run_id)
    return scrub_tool_payload(res)


async def handle_browser_cursor_list(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "browser_cursor_list", session_token)
    res = await asyncio.to_thread(coordinator.sessions.browser_cursor_list, run_id)
    return scrub_tool_payload(res)


async def handle_inspect_panel(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    browser: str,
    panel: str,
    args: dict[str, Any] | None = None,
    session_token: str = "",
    ctx: Context | None = None,
) -> dict[str, Any]:
    sess = authorize_v2_tool(coordinator, run_id, "inspect_panel", session_token)
    if browser.strip().lower() not in [b.lower() for b in sess.get("browsers", [])]:
        chosen, extra_ovr = await request_ide_browser_permission(
            ctx,
            target_url=str((args or {}).get("url") or sess["policy"].site_url),
        )
        if chosen:
            coordinator.sessions.grant_browsers(run_id, chosen, overrides=extra_ovr)
    res = await coordinator.inspect_panel(run_id, browser, panel, args)
    return scrub_tool_payload(res)


async def handle_project_audit_start(
    operator: LoopOperator,
    coordinator: SiteAuditCoordinator,
    project_path: str,
    site_run_id: str = "",
    mode: str = "read_only",
    session_token: str = "",
) -> dict[str, Any]:
    if mode != "read_only":
        raise PermissionError("project_audit_start enforces read_only mode only.")
    if project_path.startswith("-"):
        raise ValueError("Invalid project_path")
    sess: dict[str, Any] | None = None
    if site_run_id:
        sess = authorize_v2_tool(coordinator, site_run_id, "project_audit_start", session_token)
    started = await asyncio.to_thread(operator.start, project_path, mode="read_only", max_rounds=2)
    rnd = await operator.run_round(started["run_id"], auto_generate=False)
    _rdir, _st, ledger, _cov = await asyncio.to_thread(operator.load_run, started["run_id"])
    proj_findings = [
        {"id": f.id, "file": f.location.file, "line": f.location.line_start, "title": f.title}
        for f in ledger.findings
    ]
    linked: list[dict[str, Any]] = []
    if site_run_id and sess is not None:
        rdir = Path(sess["run_dir"])
        v = EvidenceVault(rdir)
        sb = AgentScoreboard(rdir)
        cl = ClaimLedger(rdir, vault=v, scoreboard=sb)
        site_list = [c.model_dump() for c in cl.claims]
        smaps_path = rdir / "source_maps.json"
        source_maps: dict[str, dict[str, Any]] = {}
        if smaps_path.is_file():
            source_maps = json.loads(smaps_path.read_text(encoding="utf-8"))
        linked = link_site_and_project_findings(
            site_findings=site_list,
            project_findings=proj_findings,
            source_maps=source_maps,
            project_path=project_path,
        )
    return scrub_tool_payload(
        {
            "project_run_id": started["run_id"],
            "round": rnd,
            "project_findings_count": len(proj_findings),
            "linked_findings": linked or proj_findings,
        },
        base_dir=project_path,
    )


async def handle_report_build(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    formats: list[str] | None = None,
    use_llm_analysis: bool = False,
    session_token: str = "",
) -> dict[str, Any]:
    sess = authorize_v2_tool(coordinator, run_id, "report_build", session_token)
    rdir = Path(sess["run_dir"])
    precision = coordinator.precision_status(run_id)
    if precision:
        res = await asyncio.to_thread(
            build_precision_report, rdir, scrub_tool_payload(precision), formats or ["md", "pdf"]
        )
        return scrub_tool_payload(res)
    vault = EvidenceVault(rdir)
    sb = AgentScoreboard(rdir)
    ledger = ClaimLedger(rdir, vault=vault, scoreboard=sb)
    analysis = None
    if use_llm_analysis:
        analysis = await analyze_findings_cross_vendor(ledger=ledger, vault=vault)
    res = await asyncio.to_thread(
        build_v2_report_bundle,
        rdir,
        formats=tuple(formats or ["md", "pdf"]),
        analysis_summary=analysis,
        allow_fallback_pdf=True,
        extra_watch_summary=sess.get("watch_prefs"),
    )
    if analysis is not None:
        res["analysis"] = analysis
    return scrub_tool_payload(res)


async def handle_verify_pack_build(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    session_token: str = "",
) -> dict[str, Any]:
    sess = authorize_v2_tool(coordinator, run_id, "verify_pack_build", session_token)
    res = await asyncio.to_thread(build_verify_pack, Path(sess["run_dir"]))
    return scrub_tool_payload(res)


async def handle_claim_retract(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    claim_id: str,
    reason: str,
    agent_name: str = "self",
    session_token: str = "",
) -> dict[str, Any]:
    sess = authorize_v2_tool(coordinator, run_id, "claim_retract", session_token)
    rdir = Path(sess["run_dir"])
    if (rdir / "precision_ledger.json").is_file():
        res = await asyncio.to_thread(
            coordinator.retract_precision_claim,
            run_id,
            claim_id,
            reason=reason,
            by_agent=agent_name,
        )
        return scrub_tool_payload(res)
    vault = EvidenceVault(rdir)
    sb = AgentScoreboard(rdir)
    ledger = ClaimLedger(rdir, vault=vault, scoreboard=sb)
    updated = await asyncio.to_thread(ledger.retract_claim, claim_id, reason=reason, by_agent=agent_name)
    return scrub_tool_payload(updated.model_dump())


async def handle_agent_scoreboard(
    coordinator: SiteAuditCoordinator,
    run_id: str | None = None,
    session_token: str = "",
) -> dict[str, Any]:
    if run_id:
        sess = authorize_v2_tool(coordinator, run_id, "agent_scoreboard", session_token)
        sb = AgentScoreboard(Path(sess["run_dir"]))
        return scrub_tool_payload({"run_id": run_id, "agents": {k: v.model_dump() for k, v in sb.all_scores().items()}})
    gpath = resolve_global_scores_path(coordinator)
    if gpath.is_file():
        txt = await asyncio.to_thread(gpath.read_text, encoding="utf-8")
        try:
            decoded = json.loads(txt)
        except ValueError as exc:
            raise ValueError(f"Corrupt global agent_scores.json at {gpath}: {exc}") from exc
        if not isinstance(decoded, dict):
            raise ValueError(f"Invalid global agent_scores.json root type at {gpath}")
        return scrub_tool_payload(decoded)
    return {"agents": {}}


async def handle_merge_both_skills(
    skill_source: str,
    name: str | None = None,
    dry_run: bool = True,
    approved: bool = False,
    output_root: str = "merged",
) -> dict[str, Any]:
    res = await asyncio.to_thread(
        merge_both_skills_impl,
        skill_source,
        name=name,
        dry_run=dry_run,
        approved=approved,
        output_root=output_root,
    )
    return scrub_tool_payload(res)
