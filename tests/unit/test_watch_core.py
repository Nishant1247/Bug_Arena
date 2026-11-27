"""Tests for Watch Mode Phase W2: RunEventBus, RunController, RunPlanManager."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from bugarena.browser.cursor import AccessPolicy
from bugarena.watch.control import ControlState, InteractionMode, PaceMode, RunController
from bugarena.watch.events import RunEventBus
from bugarena.watch.plan import RunPlanManager, ScopeWideningError, StepState


def test_event_bus_hash_chain_redaction_and_rate_limit(tmp_path: Path):
    secret_tok = "WATCH_SECRET_XYZ_987654"
    bus = RunEventBus(tmp_path, sensitive_patterns=(secret_tok,))
    e1 = bus.emit("step_start", cursor="[mcp_chrome]", panel="Console", step_id="S-001", message="start Console")
    e2 = bus.emit("info", cursor="[mcp_chrome]", message=f"leaked {secret_tok} sk-1234567890abcdef123456")

    assert e1.seq == 1
    assert e2.seq == 2
    assert e2.prev_hash == e1.entry_hash
    assert secret_tok not in e2.message
    assert "sk-1234567890abcdef123456" not in e2.message
    assert bus.verify_chain()["valid"] is True
    assert len(bus.poll(since_seq=1)) == 1

    # Rate limit <= 1/sec per cursor for MCP narration; independent cursor still passes
    assert bus.should_emit_progress("[mcp_chrome]", now=100.0) is True
    assert bus.should_emit_progress("[mcp_chrome]", now=100.3) is False
    assert bus.should_emit_progress("[mcp_brave]", now=100.3) is True
    assert bus.should_emit_progress("[mcp_chrome]", now=101.1) is True


@pytest.mark.asyncio
async def test_controller_pause_resume_atomic_step_speed_stop_and_copilot(tmp_path: Path):
    bus = RunEventBus(tmp_path)
    ctrl = RunController(event_bus=bus, speed_factor=1.0)

    # Atomic 1-step permit across concurrent cursors in STEPPING / PAUSED state
    ctrl.pause(actor="user")
    assert ctrl.state == ControlState.PAUSED

    acquired: list[str] = []

    async def worker(name: str, sid: str) -> None:
        ok = await ctrl.wait_for_step_permission(name, sid)
        if ok:
            acquired.append(f"{name}:{sid}")

    t1 = asyncio.create_task(worker("[mcp_chrome]", "S-1"))
    t2 = asyncio.create_task(worker("[mcp_brave]", "S-2"))
    await asyncio.sleep(0.05)
    assert acquired == []

    # Issue a single atomic step permit -> only ONE waiter proceeds
    ctrl.step(actor="user")
    await asyncio.sleep(0.08)
    assert len(acquired) == 1

    # Resume -> remaining waiter proceeds
    ctrl.resume(actor="user")
    await asyncio.wait_for(asyncio.gather(t1, t2), timeout=2.0)
    assert len(acquired) == 2

    # Speed bounds validated
    with pytest.raises(ValueError):
        ctrl.set_speed(0.5)
    with pytest.raises(ValueError):
        ctrl.set_speed(15.0)
    ctrl.set_speed(4.0)
    assert ctrl.speed_factor == 4.0

    # Co-pilot monotonically flags user_assisted
    assert ctrl.interaction_mode == InteractionMode.VIEW_ONLY
    assert ctrl.user_assisted is False
    ctrl.set_mode(InteractionMode.CO_PILOT)
    assert ctrl.user_assisted is True
    ctrl.set_mode(InteractionMode.VIEW_ONLY)
    assert ctrl.user_assisted is True  # stays True until explicit clean reset
    ctrl.clear_user_assisted()
    assert ctrl.user_assisted is False

    # Step-by-step pace pauses before each step automatically
    ctrl2 = RunController(event_bus=bus, pace=PaceMode.STEP_BY_STEP)
    w_task = asyncio.create_task(ctrl2.wait_for_step_permission("[mcp_chrome]", "S-9"))
    await asyncio.sleep(0.05)
    assert not w_task.done()
    ctrl2.stop(actor="user")
    assert await asyncio.wait_for(w_task, timeout=1.0) is False


def test_plan_manager_locks_required_steps_warns_dependents_and_blocks_widening(tmp_path: Path):
    bus = RunEventBus(tmp_path)
    policy = AccessPolicy.from_answers({
        "site_url": "https://example.com",
        "authorization": "neither",  # forces passive
        "access_level": "passive",
        "scope": {"mode": "single_page", "max_pages": 5, "allow_subdomains": False},
    })
    pm = RunPlanManager(
        run_dir=tmp_path,
        policy=policy,
        browsers=["chrome"],
        panels=["Elements", "Console", "Cross-browser diff", "Interaction flows"],
        event_bus=bus,
        user_prefs_path=tmp_path / "user_prefs.json",
    )
    steps = pm.list_steps()
    auth_step = next(s for s in steps if s.action_kind == "auth_gate")
    verify_step = next(s for s in steps if s.action_kind == "evidence_verify")
    elem_step = next(s for s in steps if s.panel == "Elements")
    con_step = next(s for s in steps if s.panel == "Console")

    # Required steps cannot be skipped/removed
    with pytest.raises(PermissionError, match="required"):
        pm.apply_edit("skip", step_id=auth_step.id)
    with pytest.raises(PermissionError, match="required"):
        pm.apply_edit("remove", step_id=verify_step.id)

    # Required steps cannot be reordered out of topological bounds
    with pytest.raises(PermissionError, match="order"):
        pm.apply_edit("reorder", step_id=auth_step.id, target_index=len(steps) - 1)

    # Unnecessary step optimizer proposes skipping Cross-browser diff (<2 browsers) & Interaction flows (passive)
    proposals = pm.suggest_unnecessary_steps()
    prop_panels = {p["panel"] for p in proposals}
    assert "Cross-browser diff" in prop_panels
    assert "Interaction flows" in prop_panels

    # Dependency warning when removing/skipping a parent without confirm_cascade
    warn = pm.apply_edit("skip", step_id=elem_step.id, reason="no DOM needed", confirm_cascade=False)
    assert warn["requires_confirmation"] is True
    assert warn["affected_dependents"]

    applied = pm.apply_edit("skip", step_id=elem_step.id, reason="no DOM needed", confirm_cascade=True)
    assert applied["applied"] is True
    assert pm.get_step(elem_step.id).state == StepState.SKIPPED_BY_USER

    # Narrowing succeeds immediately and emits user_intervention
    narrow = pm.apply_edit("narrow_exclude_panel", panel="Console", reason="fast run")
    assert narrow["applied"] is True
    assert pm.get_step(con_step.id).state == StepState.SKIPPED_BY_USER

    # Widening attempts MUST fail ScopeWideningError
    for widen_action, kw in [
        ("widen_origin", {"url": "https://other.example.org"}),
        ("widen_max_pages", {"max_pages": 25}),
        ("widen_access_level", {"access_level": "full_access"}),
        ("widen_browser", {"browser": "brave"}),
    ]:
        with pytest.raises(ScopeWideningError):
            pm.apply_edit(widen_action, **kw)

    # Interventions recorded honestly in RunEventBus
    interventions = [e for e in bus.poll() if e.kind == "user_intervention"]
    assert len(interventions) >= 2
