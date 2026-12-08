"""Thread-safe / async-bridged Watch Mode RunController state machine."""

from __future__ import annotations

import asyncio
import threading
from enum import StrEnum
from typing import Any

from bugarena.watch.events import RunEventBus


class ControlState(StrEnum):
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    STEPPING = "STEPPING"
    STOPPED = "STOPPED"


class InteractionMode(StrEnum):
    VIEW_ONLY = "view_only"
    CO_PILOT = "co_pilot"


class PaceMode(StrEnum):
    AUTOPILOT = "autopilot"
    STEP_BY_STEP = "step_by_step"


class RunController:
    """Shared state machine for pause, resume, atomic 1-step, speed, mode, and stop."""

    def __init__(
        self,
        *,
        event_bus: RunEventBus | None = None,
        speed_factor: float = 1.0,
        interaction_mode: InteractionMode | str = InteractionMode.VIEW_ONLY,
        pace: PaceMode | str = PaceMode.AUTOPILOT,
        user_only_stop: bool = False,
    ):
        if not (1.0 <= float(speed_factor) <= 10.0):
            raise ValueError("speed_factor must be between 1.0 and 10.0")
        self._bus = event_bus
        self._lock = threading.Lock()
        self._state = ControlState.RUNNING
        self._speed_factor = float(speed_factor)
        self._interaction_mode = InteractionMode(interaction_mode)
        self._pace = PaceMode(pace)
        self._user_only_stop = bool(user_only_stop)
        self._step_permits = 0
        self._user_assisted = self._interaction_mode == InteractionMode.CO_PILOT
        self._waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = []
        self._last_step_cursor = ""
        self._last_step_id = ""
        self._awaiting_login = False
        self._login_url = ""
        self._login_reason = ""
        self._on_mode_change: list[Any] = []

    @property
    def state(self) -> ControlState:
        with self._lock:
            return self._state

    @property
    def speed_factor(self) -> float:
        with self._lock:
            return self._speed_factor

    @property
    def interaction_mode(self) -> InteractionMode:
        with self._lock:
            return self._interaction_mode

    @property
    def pace(self) -> PaceMode:
        with self._lock:
            return self._pace

    @property
    def user_assisted(self) -> bool:
        with self._lock:
            return self._user_assisted

    @property
    def user_only_stop(self) -> bool:
        with self._lock:
            return self._user_only_stop

    def add_mode_callback(self, cb: Any) -> None:
        with self._lock:
            self._on_mode_change.append(cb)

    def _wake_waiters_locked(self) -> None:
        for loop, ev in self._waiters:
            if not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(ev.set)
                except RuntimeError:
                    pass

    def _emit_ctrl(self, action: str, *, actor: str = "user", detail: str = "", extra: dict[str, Any] | None = None) -> None:
        if self._bus is not None:
            self._bus.emit(
                "user_intervention" if actor == "user" else "control",
                message=f"{actor} action '{action}': {detail}".strip(),
                data={"actor": actor, "action": action, **(extra or {})},
                user_assisted=self.user_assisted,
            )

    def pause(self, *, actor: str = "user", reason: str = "") -> ControlState:
        with self._lock:
            if self._state != ControlState.STOPPED:
                self._state = ControlState.PAUSED
                self._step_permits = 0
                self._wake_waiters_locked()
            st = self._state
        self._emit_ctrl("pause", actor=actor, detail=reason or "Paused at step boundary")
        return st

    def request_user_login(
        self,
        *,
        url: str = "",
        reason: str = "",
        actor: str = "auth_wall",
    ) -> ControlState:
        """Pause execution and surface awaiting_user_login so the MCP user logs in manually."""
        with self._lock:
            if self._state != ControlState.STOPPED:
                self._awaiting_login = True
                self._login_url = str(url or "")
                self._login_reason = str(reason or "Authentication required; log in manually in the open browser.")
                self._state = ControlState.PAUSED
                self._step_permits = 0
                self._wake_waiters_locked()
            st = self._state
        if self._bus is not None:
            self._bus.emit(
                "login_required",
                message=f"awaiting_user_login: {self._login_reason}",
                data={"status": "awaiting_user_login", "url": self._login_url, "actor": actor},
                user_assisted=self.user_assisted,
            )
        return st

    def resume(self, *, actor: str = "user") -> ControlState:
        with self._lock:
            if self._state != ControlState.STOPPED:
                self._awaiting_login = False
                self._login_url = ""
                self._login_reason = ""
                self._state = ControlState.RUNNING
                self._pace = PaceMode.AUTOPILOT
                self._wake_waiters_locked()
            st = self._state
        self._emit_ctrl("resume", actor=actor, detail="Resumed autopilot execution")
        return st

    def step(self, *, actor: str = "user") -> ControlState:
        with self._lock:
            if self._state != ControlState.STOPPED:
                self._state = ControlState.STEPPING
                self._step_permits += 1
                self._wake_waiters_locked()
            st = self._state
        self._emit_ctrl("step", actor=actor, detail="Issued single-step execution permit")
        return st

    def stop(self, *, actor: str = "user", reason: str = "") -> ControlState:
        with self._lock:
            if self._user_only_stop and actor != "user":
                raise PermissionError(
                    "Stop control is restricted to the user via the Watch Mode dashboard (user_only_stop=True)."
                )
            self._awaiting_login = False
            self._login_url = ""
            self._login_reason = ""
            self._state = ControlState.STOPPED
            self._step_permits = 0
            self._wake_waiters_locked()
            st = self._state
        self._emit_ctrl("stop", actor=actor, detail=reason or "Stopped by user")
        return st

    def set_speed(self, factor: float, *, actor: str = "user") -> float:
        val = float(factor)
        if not (1.0 <= val <= 10.0):
            raise ValueError(f"Speed factor must be within [1.0, 10.0], got {factor!r}")
        with self._lock:
            self._speed_factor = round(val, 2)
            self._wake_waiters_locked()
            res = self._speed_factor
        self._emit_ctrl("speed", actor=actor, detail=f"Set slow-motion factor to {res}x", extra={"factor": res})
        return res

    def set_mode(self, mode: InteractionMode | str, *, actor: str = "user") -> InteractionMode:
        target = InteractionMode(mode)
        with self._lock:
            self._interaction_mode = target
            if target == InteractionMode.CO_PILOT:
                self._user_assisted = True
            callbacks = list(self._on_mode_change)
        self._emit_ctrl(
            "mode",
            actor=actor,
            detail=f"Interaction mode -> {target.value}",
            extra={"mode": target.value, "user_assisted": self.user_assisted},
        )
        for cb in callbacks:
            cb(target)
        return target

    def mark_user_action(self, cursor: str, detail: str, *, payload: dict[str, Any] | None = None) -> None:
        with self._lock:
            self._user_assisted = True
        if self._bus is not None:
            self._bus.emit(
                "user_action",
                cursor=cursor,
                message=detail,
                data=payload or {},
                user_assisted=True,
            )

    def clear_user_assisted(self) -> None:
        with self._lock:
            if self._interaction_mode == InteractionMode.VIEW_ONLY:
                self._user_assisted = False

    def add_note(self, text: str, *, actor: str = "user") -> None:
        bounded = str(text or "").strip()[:1000]
        if not bounded:
            raise ValueError("Note text cannot be empty")
        if self._bus is not None:
            self._bus.emit("note", message=bounded, data={"actor": actor}, user_assisted=self.user_assisted)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "state": self._state.value,
                "status": "awaiting_user_login" if self._awaiting_login else self._state.value,
                "awaiting_user_login": self._awaiting_login,
                "login_url": self._login_url,
                "login_reason": self._login_reason,
                "speed_factor": self._speed_factor,
                "interaction_mode": self._interaction_mode.value,
                "pace": self._pace.value,
                "user_assisted": self._user_assisted,
                "user_only_stop": self._user_only_stop,
                "pending_permits": self._step_permits,
                "last_step_cursor": self._last_step_cursor,
                "last_step_id": self._last_step_id,
            }

    async def wait_for_step_permission(
        self,
        cursor_name: str,
        step_id: str,
        *,
        base_delay_s: float = 0.0,
    ) -> bool:
        """Gate execution cleanly at step boundaries across concurrent cursors."""
        loop = asyncio.get_running_loop()
        wait_ev = asyncio.Event()
        with self._lock:
            self._waiters.append((loop, wait_ev))
        try:
            while True:
                with self._lock:
                    if self._state == ControlState.STOPPED:
                        return False
                    if self._state == ControlState.RUNNING and self._pace == PaceMode.AUTOPILOT:
                        self._last_step_cursor = cursor_name
                        self._last_step_id = step_id
                        spd = self._speed_factor
                        break
                    if self._step_permits > 0:
                        self._step_permits -= 1
                        self._last_step_cursor = cursor_name
                        self._last_step_id = step_id
                        if self._state == ControlState.STEPPING:
                            self._state = ControlState.PAUSED
                        spd = self._speed_factor
                        break
                    wait_ev.clear()
                await wait_ev.wait()

            # Slow-motion factor wait (interruptible by stop or resume speedup)
            extra_delay = max(0.0, base_delay_s) * max(0.0, spd - 1.0)
            if extra_delay > 0.0:
                deadline = loop.time() + extra_delay
                while loop.time() < deadline:
                    with self._lock:
                        if self._state == ControlState.STOPPED:
                            return False
                        cur_spd = self._speed_factor
                    if cur_spd <= 1.0:
                        break
                    await asyncio.sleep(min(0.1, deadline - loop.time()))
            return True
        finally:
            with self._lock:
                self._waiters = [(lp, ev) for lp, ev in self._waiters if ev is not wait_ev]
