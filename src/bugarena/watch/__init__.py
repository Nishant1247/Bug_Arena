"""BugArena Watch Mode package: visible windows, live control, input shield, dashboard, and replay."""

from bugarena.watch.control import ControlState, InteractionMode, PaceMode, RunController
from bugarena.watch.events import RunEvent, RunEventBus
from bugarena.watch.plan import PlanStep, RunPlanManager, ScopeWideningError, StepState

__all__ = [
    "ControlState",
    "InteractionMode",
    "PaceMode",
    "PlanStep",
    "RunController",
    "RunEvent",
    "RunEventBus",
    "RunPlanManager",
    "ScopeWideningError",
    "StepState",
]
