"""Service handlers for Group D Watch Mode MCP tools."""

from __future__ import annotations

import asyncio
import os
import webbrowser
from typing import Any

from bugarena.inspect.site_audit import SiteAuditCoordinator
from bugarena.services.payload_redaction import scrub_tool_payload
from bugarena.services.site_session_service import authorize_v2_tool


async def handle_watch_open(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    open_browser: bool = True,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "watch_open", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    dash = rt["dashboard"]
    await asyncio.to_thread(dash.start)
    boot_url = dash.create_bootstrap_url()
    opened = False
    if open_browser and os.environ.get("BUGARENA_NO_BROWSER_OPEN") != "1":
        opened = await asyncio.to_thread(webbrowser.open, boot_url)
    return {
        "run_id": run_id,
        "dashboard_base_url": dash.base_url,
        "dashboard_url": boot_url,
        "browser_opened": bool(opened),
    }


async def handle_run_pause(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    reason: str = "",
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "run_pause", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    await asyncio.to_thread(rt["controller"].pause, actor="mcp_tool", reason=reason)
    return scrub_tool_payload({"run_id": run_id, "controller": rt["controller"].snapshot()})


async def handle_run_resume(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "run_resume", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    await asyncio.to_thread(rt["controller"].resume, actor="mcp_tool")
    return scrub_tool_payload({"run_id": run_id, "controller": rt["controller"].snapshot()})


async def handle_run_step(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "run_step", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    await asyncio.to_thread(rt["controller"].step, actor="mcp_tool")
    return scrub_tool_payload({"run_id": run_id, "controller": rt["controller"].snapshot()})


async def handle_run_stop(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    reason: str = "",
    session_token: str = "",
) -> dict[str, Any]:
    sess = authorize_v2_tool(coordinator, run_id, "run_stop", session_token)
    if sess["policy"].user_only_stop:
        raise PermissionError(
            "run_stop is disabled because user_only_stop=True; only the user can stop the run via the Watch Mode dashboard."
        )
    rt = coordinator.ensure_watch_runtime(run_id)
    await asyncio.to_thread(rt["controller"].stop, actor="mcp_tool", reason=reason)
    snap = rt["controller"].snapshot()
    end_res = await coordinator.end_live_session(run_id)
    return scrub_tool_payload({"run_id": run_id, "controller": snap, "live_session": end_res})


async def handle_run_speed(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    factor: float,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "run_speed", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    spd = await asyncio.to_thread(rt["controller"].set_speed, factor, actor="mcp_tool")
    return scrub_tool_payload({"run_id": run_id, "speed_factor": spd})


async def handle_plan_get(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "plan_get", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    pm = rt["plan"]
    return scrub_tool_payload({
        "run_id": run_id,
        "steps": [s.model_dump() for s in pm.list_steps()],
        "proposals": pm.suggest_unnecessary_steps(),
        "interventions": pm.interventions(),
    })


async def handle_plan_edit(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    edits: dict[str, Any] | list[dict[str, Any]],
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "plan_edit", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    pm = rt["plan"]
    edit_list = [edits] if isinstance(edits, dict) else list(edits)
    results = []
    for item in edit_list:
        if not isinstance(item, dict) or not item.get("action"):
            raise ValueError("Each edit must be a dict containing 'action'")
        res = await asyncio.to_thread(pm.apply_edit, **item)
        results.append(res)
    return scrub_tool_payload({
        "run_id": run_id,
        "results": results,
        "steps": [s.model_dump() for s in pm.list_steps()],
    })


async def handle_run_mode(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    mode: str,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "run_mode", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    new_mode = await asyncio.to_thread(rt["controller"].set_mode, mode, actor="mcp_tool")
    return scrub_tool_payload({
        "run_id": run_id,
        "interaction_mode": new_mode.value,
        "user_assisted": rt["controller"].user_assisted,
    })


async def handle_run_note(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    text: str,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "run_note", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    await asyncio.to_thread(rt["controller"].add_note, text, actor="mcp_tool")
    return scrub_tool_payload({"run_id": run_id, "recorded": True})


async def handle_window_layout(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    layout: str,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "window_layout", session_token)
    res = await coordinator.re_tile_windows(run_id, layout)
    return scrub_tool_payload(res)


async def handle_run_events(
    coordinator: SiteAuditCoordinator,
    run_id: str,
    since: int = 0,
    session_token: str = "",
) -> dict[str, Any]:
    authorize_v2_tool(coordinator, run_id, "run_events", session_token)
    rt = coordinator.ensure_watch_runtime(run_id)
    evs = await asyncio.to_thread(rt["bus"].poll, since_seq=since)
    return scrub_tool_payload({"run_id": run_id, "events": [e.model_dump() for e in evs]})
