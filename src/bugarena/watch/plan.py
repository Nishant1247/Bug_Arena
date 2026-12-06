"""Editable RunPlan model with dependency checks, required locks, optimizer suggestions, and scope guards."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from bugarena.browser.cursor import AccessPolicy
from bugarena.watch.events import RunEventBus


def _all_panels() -> tuple[str, ...]:
    from bugarena.inspect.matrix import ALL_PANELS

    return ALL_PANELS


class ScopeWideningError(PermissionError):
    """Raised when an edit attempts to widen scope without explicit session_confirm amendment."""


class StepState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    DONE = "done"
    SKIPPED_BY_USER = "skipped_by_user"
    FAILED = "failed"
    DEFERRED = "deferred"


_PAINT_DEPENDENT_PANELS = frozenset({"Rendering and layers", "Performance", "Elements"})
_DEFAULT_ESTIMATED_SECONDS: dict[str, float] = {
    "auth_gate": 0.2,
    "navigate": 2.0,
    "Elements": 1.5,
    "Console": 0.8,
    "Issues panel": 0.6,
    "Sources": 1.5,
    "Network": 0.8,
    "Performance": 2.0,
    "Memory": 1.5,
    "Application": 1.0,
    "Security": 0.8,
    "Lighthouse-style": 1.2,
    "Rendering and layers": 2.5,
    "Sensors and emulation": 2.0,
    "Interaction flows": 3.0,
    "Cross-browser diff": 1.0,
    "evidence_scrub": 0.3,
    "evidence_verify": 0.5,
    "honesty_audit": 0.3,
}


class PlanStep(BaseModel):
    """One inspect, navigation, or truth-gate step in a Watch Mode audit run."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str
    cursor: str
    panel: str = ""
    url: str = ""
    action_kind: str = "panel"
    rationale: str = ""
    estimated_seconds: float = Field(default=1.0, ge=0.0)
    depends_on: tuple[str, ...] = ()
    required: bool = False
    paint_dependent: bool = False
    state: StepState = StepState.PENDING
    skip_reason: str = ""
    edited_at: str = ""


class RunPlanManager:
    """Manages editable step plans, dependency warnings, user prefs, and scope-widening rejections."""

    def __init__(
        self,
        *,
        run_dir: Path | str,
        policy: AccessPolicy,
        browsers: list[str] | tuple[str, ...],
        panels: str | list[str] = "all",
        event_bus: RunEventBus | None = None,
        user_prefs_path: Path | str = ".bugarena/user_prefs.json",
    ):
        self.run_dir = Path(run_dir).resolve()
        self.policy = policy
        self.browsers = tuple(b.lower() for b in browsers)
        self._bus = event_bus
        self.user_prefs_path = Path(user_prefs_path)
        self._lock = threading.Lock()
        self._interventions: list[dict[str, Any]] = []
        self._excluded_urls: set[str] = set()
        self._excluded_browsers: set[str] = set()
        self._steps: list[PlanStep] = self._build_initial_steps(panels)

    def _load_prefs(self) -> dict[str, Any]:
        from bugarena.watch.windows import _PREFS_LOCK

        with _PREFS_LOCK:
            if self.user_prefs_path.is_file():
                try:
                    raw = json.loads(self.user_prefs_path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        return raw
                except (OSError, ValueError):
                    pass
        return {}

    def _save_pref_skip(self, key: str, reason: str) -> None:
        from bugarena.watch.windows import _PREFS_LOCK, _atomic_write_json

        with _PREFS_LOCK:
            prefs: dict[str, Any] = {}
            if self.user_prefs_path.is_file():
                try:
                    loaded = json.loads(self.user_prefs_path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        prefs = loaded
                except (OSError, ValueError):
                    pass
            never_list = list(prefs.get("never_run_panels", []))
            if key not in never_list and key in _all_panels():
                never_list.append(key)
            prefs["never_run_panels"] = never_list
            prefs.setdefault("layout", "tile_primary")
            _atomic_write_json(self.user_prefs_path, prefs)
        if self._bus is not None:
            self._bus.emit(
                "user_intervention",
                panel=key,
                message=f"Saved user preference: skip '{key}' ({reason or 'user choice'})",
                data={"action": "save_pref", "panel": key},
            )

    def _build_initial_steps(self, panels: str | list[str]) -> list[PlanStep]:
        all_panels = _all_panels()
        selected = list(all_panels) if panels == "all" else [p for p in panels if p in all_panels]
        prefs = self._load_prefs()
        never_panels = set(prefs.get("never_run_panels", []))
        steps: list[PlanStep] = []
        seq = 0

        def _next_id() -> str:
            nonlocal seq
            seq += 1
            return f"S-{seq:03d}"

        auth_id = _next_id()
        steps.append(
            PlanStep(
                id=auth_id,
                cursor="[system]",
                action_kind="auth_gate",
                rationale="Enforce session scope, origin lock, and robots.txt authorization before traffic.",
                estimated_seconds=_DEFAULT_ESTIMATED_SECONDS["auth_gate"],
                required=True,
            )
        )

        collector_ids: list[str] = []
        nav_ids: list[str] = []
        for b in self.browsers:
            cursor = f"[mcp_{b}]"
            nav_id = _next_id()
            nav_ids.append(nav_id)
            steps.append(
                PlanStep(
                    id=nav_id,
                    cursor=cursor,
                    url=self.policy.site_url,
                    action_kind="navigate",
                    rationale=f"Load {self.policy.site_url} inside isolated {cursor} window.",
                    estimated_seconds=_DEFAULT_ESTIMATED_SECONDS["navigate"],
                    depends_on=(auth_id,),
                    required=False,
                )
            )
            elem_id: str | None = None
            for p_name in selected:
                if p_name == "Cross-browser diff":
                    continue
                sid = _next_id()
                deps = (nav_id,)
                if p_name in ("Interaction flows", "Memory") and elem_id is not None:
                    deps = (nav_id, elem_id)
                skipped_pref = p_name in never_panels
                steps.append(
                    PlanStep(
                        id=sid,
                        cursor=cursor,
                        panel=p_name,
                        url=self.policy.site_url,
                        action_kind="panel",
                        rationale=f"Inspect {p_name} DevTools signals on {self.policy.site_url}.",
                        estimated_seconds=_DEFAULT_ESTIMATED_SECONDS.get(p_name, 1.0),
                        depends_on=deps,
                        required=False,
                        paint_dependent=(p_name in _PAINT_DEPENDENT_PANELS),
                        state=StepState.SKIPPED_BY_USER if skipped_pref else StepState.PENDING,
                        skip_reason="Skipped via saved user preference" if skipped_pref else "",
                    )
                )
                collector_ids.append(sid)
                if p_name == "Elements":
                    elem_id = sid

        if "Cross-browser diff" in selected:
            sid = _next_id()
            skipped_pref = "Cross-browser diff" in never_panels
            steps.append(
                PlanStep(
                    id=sid,
                    cursor="[system]",
                    panel="Cross-browser diff",
                    url=self.policy.site_url,
                    action_kind="panel",
                    rationale="Compare DOM, console errors, and status discrepancies across granted browsers.",
                    estimated_seconds=_DEFAULT_ESTIMATED_SECONDS["Cross-browser diff"],
                    depends_on=tuple(nav_ids),
                    required=False,
                    state=StepState.SKIPPED_BY_USER if skipped_pref else StepState.PENDING,
                    skip_reason="Skipped via saved user preference" if skipped_pref else "",
                )
            )
            collector_ids.append(sid)

        scrub_id = _next_id()
        verify_id = _next_id()
        honesty_id = _next_id()
        for gid, kind, rationale, deps in [
            (scrub_id, "evidence_scrub", "Scrub cookies, tokens, and PII from artifacts.", tuple(collector_ids)),
            (verify_id, "evidence_verify", "Verify SHA-256 vault chain and claim citations.", (scrub_id,)),
            (honesty_id, "honesty_audit", "Ensure no skipped step or unverified claim is misrepresented.", (verify_id,)),
        ]:
            steps.append(
                PlanStep(
                    id=gid,
                    cursor="[truth]",
                    action_kind=kind,
                    rationale=rationale,
                    estimated_seconds=_DEFAULT_ESTIMATED_SECONDS[kind],
                    depends_on=deps,
                    required=True,
                )
            )
        return steps

    def list_steps(self) -> list[PlanStep]:
        with self._lock:
            return list(self._steps)

    def get_step(self, step_id: str) -> PlanStep:
        with self._lock:
            for s in self._steps:
                if s.id == step_id:
                    return s
        raise KeyError(f"Unknown plan step '{step_id}'")

    def is_browser_excluded(self, browser: str) -> bool:
        with self._lock:
            return browser.strip().lower() in self._excluded_browsers

    def reset_for_new_round(self) -> None:
        with self._lock:
            for idx, s in enumerate(self._steps):
                if s.state in (StepState.DONE, StepState.FAILED, StepState.DEFERRED, StepState.RUNNING):
                    self._steps[idx] = s.model_copy(update={"state": StepState.PENDING, "skip_reason": ""})

    def interventions(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._interventions)

    def suggest_unnecessary_steps(self) -> list[dict[str, Any]]:
        proposals: list[dict[str, Any]] = []
        with self._lock:
            for s in self._steps:
                if s.required or s.state != StepState.PENDING:
                    continue
                if s.panel == "Cross-browser diff" and len(self.browsers) < 2:
                    proposals.append({
                        "step_id": s.id,
                        "panel": s.panel,
                        "cursor": s.cursor,
                        "estimated_seconds": s.estimated_seconds,
                        "reason": "Only one browser is granted; cross-browser diff has nothing to compare.",
                    })
                elif s.panel == "Interaction flows" and self.policy.access_level == "passive":
                    proposals.append({
                        "step_id": s.id,
                        "panel": s.panel,
                        "cursor": s.cursor,
                        "estimated_seconds": s.estimated_seconds,
                        "reason": "Session is in passive mode; active click interactions are blocked by policy.",
                    })
        return proposals

    def update_step_state(self, step_id: str, new_state: StepState, *, reason: str = "") -> PlanStep:
        with self._lock:
            for idx, s in enumerate(self._steps):
                if s.id == step_id:
                    updated = s.model_copy(update={"state": new_state, "skip_reason": reason or s.skip_reason})
                    self._steps[idx] = updated
                    return updated
        raise KeyError(f"Unknown plan step '{step_id}'")

    def next_runnable_step(self, cursor: str) -> PlanStep | None:
        with self._lock:
            by_id = {s.id: s for s in self._steps}
            for s in self._steps:
                if s.cursor != cursor or s.state != StepState.PENDING:
                    continue
                if any(
                    by_id[dep].state in (StepState.PENDING, StepState.RUNNING)
                    for dep in s.depends_on
                    if dep in by_id
                ):
                    continue
                return s
        return None

    def skipped_panels(self) -> dict[str, list[dict[str, str]]]:
        with self._lock:
            by_panel: dict[str, list[dict[str, str]]] = {}
            for s in self._steps:
                if s.panel and s.state == StepState.SKIPPED_BY_USER:
                    by_panel.setdefault(s.panel, []).append(
                        {"step_id": s.id, "cursor": s.cursor, "reason": s.skip_reason or "skipped by user", "edited_at": s.edited_at}
                    )
            return by_panel

    def apply_edit(
        self,
        action: str,
        *,
        step_id: str = "",
        panel: str = "",
        url: str = "",
        browser: str = "",
        reason: str = "",
        target_index: int | None = None,
        confirm_cascade: bool = True,
        save_preference: bool = False,
        actor: str = "user",
        **kwargs: Any,
    ) -> dict[str, Any]:
        act = action.strip().lower()
        if act in ("widen_origin", "widen_max_pages", "widen_access_level", "widen_browser", "disable_robots"):
            raise ScopeWideningError(
                f"Action '{act}' attempts to widen session scope and requires explicit session_confirm re-authorization."
            )

        now = datetime.now(UTC).isoformat(timespec="seconds")
        with self._lock:
            if act in ("skip", "remove"):
                target = next((s for s in self._steps if s.id == step_id), None)
                if target is None:
                    raise KeyError(f"Unknown plan step '{step_id}'")
                if target.required:
                    raise PermissionError(f"Step '{step_id}' ({target.action_kind}) is required and cannot be removed or skipped.")
                deps = [
                    s.id
                    for s in self._steps
                    if step_id in s.depends_on and not s.required and s.state in (StepState.PENDING, StepState.DEFERRED)
                ]
                if deps and not confirm_cascade:
                    return {
                        "applied": False,
                        "requires_confirmation": True,
                        "step_id": step_id,
                        "affected_dependents": deps,
                        "warning": f"Skipping {step_id} affects dependent steps: {deps}.",
                    }
                clean_reason = reason.strip() or f"{act} requested by {actor}"
                changed_ids: list[str] = []
                for idx, s in enumerate(self._steps):
                    if s.id == step_id or (s.id in deps and confirm_cascade):
                        self._steps[idx] = s.model_copy(
                            update={"state": StepState.SKIPPED_BY_USER, "skip_reason": clean_reason, "edited_at": now}
                        )
                        changed_ids.append(s.id)
                rec = {"timestamp": now, "actor": actor, "action": act, "step_ids": changed_ids, "reason": clean_reason}
                self._interventions.append(rec)
            elif act == "reorder":
                idx = next((i for i, s in enumerate(self._steps) if s.id == step_id), None)
                if idx is None:
                    raise KeyError(f"Unknown plan step '{step_id}'")
                if self._steps[idx].required:
                    raise PermissionError(f"Required step '{step_id}' cannot be reordered out of topological order.")
                if target_index is None or not (0 <= target_index < len(self._steps)):
                    raise ValueError(f"Invalid target_index {target_index!r}")
                candidate = list(self._steps)
                moved = candidate.pop(idx)
                candidate.insert(target_index, moved.model_copy(update={"edited_at": now}))
                auth_idx = next(i for i, s in enumerate(candidate) if s.action_kind == "auth_gate")
                scrub_idx = next(i for i, s in enumerate(candidate) if s.action_kind == "evidence_scrub")
                if target_index <= auth_idx or target_index >= scrub_idx:
                    raise PermissionError("Cannot reorder step outside authorized collection window.")
                if any(s.id in moved.depends_on for s in candidate[target_index + 1 :]):
                    raise ValueError(f"Cannot reorder '{step_id}' before its dependency parent.")
                for s in candidate[:target_index]:
                    if moved.id in s.depends_on:
                        raise ValueError(f"Cannot reorder '{step_id}' after its dependent step '{s.id}'.")
                self._steps = candidate
                rec = {"timestamp": now, "actor": actor, "action": "reorder", "step_ids": [step_id], "target_index": target_index, "reason": reason}
                self._interventions.append(rec)
            elif act == "narrow_exclude_panel":
                clean_reason = reason.strip() or f"Panel {panel} excluded by {actor}"
                changed_ids = []
                for idx, s in enumerate(self._steps):
                    if s.panel.lower() == panel.strip().lower() and not s.required and s.state in (StepState.PENDING, StepState.DEFERRED):
                        self._steps[idx] = s.model_copy(
                            update={"state": StepState.SKIPPED_BY_USER, "skip_reason": clean_reason, "edited_at": now}
                        )
                        changed_ids.append(s.id)
                rec = {"timestamp": now, "actor": actor, "action": act, "panel": panel, "step_ids": changed_ids, "reason": clean_reason}
                self._interventions.append(rec)
            elif act == "narrow_exclude_url":
                self._excluded_urls.add(url.strip())
                changed_ids = []
                for idx, s in enumerate(self._steps):
                    if s.url == url.strip() and not s.required and s.state in (StepState.PENDING, StepState.DEFERRED):
                        self._steps[idx] = s.model_copy(
                            update={"state": StepState.SKIPPED_BY_USER, "skip_reason": reason or f"URL {url} excluded", "edited_at": now}
                        )
                        changed_ids.append(s.id)
                rec = {"timestamp": now, "actor": actor, "action": act, "url": url, "step_ids": changed_ids, "reason": reason}
                self._interventions.append(rec)
            elif act == "narrow_exclude_browser":
                b_low = browser.strip().lower()
                self._excluded_browsers.add(b_low)
                changed_ids = []
                for idx, s in enumerate(self._steps):
                    if s.cursor == f"[mcp_{b_low}]" and not s.required and s.state in (StepState.PENDING, StepState.DEFERRED):
                        self._steps[idx] = s.model_copy(
                            update={"state": StepState.SKIPPED_BY_USER, "skip_reason": reason or f"Browser {b_low} excluded", "edited_at": now}
                        )
                        changed_ids.append(s.id)
                rec = {"timestamp": now, "actor": actor, "action": act, "browser": b_low, "step_ids": changed_ids, "reason": reason}
                self._interventions.append(rec)
            elif act == "restore":
                changed_ids = []
                by_id = {s.id: s for s in self._steps}
                for idx, s in enumerate(self._steps):
                    if s.id == step_id and s.state == StepState.SKIPPED_BY_USER:
                        blocked_parent = [
                            d for d in s.depends_on if d in by_id and by_id[d].state == StepState.SKIPPED_BY_USER
                        ]
                        if blocked_parent:
                            raise ValueError(f"Cannot restore '{step_id}' while dependency {blocked_parent} is skipped.")
                        self._steps[idx] = s.model_copy(update={"state": StepState.PENDING, "skip_reason": "", "edited_at": now})
                        changed_ids.append(s.id)
                if not changed_ids:
                    raise KeyError(f"Step '{step_id}' is not skipped or does not exist.")
                rec = {"timestamp": now, "actor": actor, "action": "restore", "step_ids": changed_ids, "reason": reason}
                self._interventions.append(rec)
            else:
                raise ValueError(f"Unsupported plan edit action: {action!r}")

        if save_preference and panel:
            self._save_pref_skip(panel, reason)
        if self._bus is not None:
            self._bus.emit(
                "user_intervention",
                panel=panel,
                step_id=step_id,
                message=f"Plan intervention '{act}': {rec.get('reason', '')}".strip(),
                data=rec,
            )
        return {"applied": True, "intervention": rec, "steps_count": len(self._steps)}
