"""View-only CDP input blocking, isolated-world co-pilot input detection, and origin lock."""

from __future__ import annotations

import contextlib
import json
from typing import TYPE_CHECKING, Any

from bugarena.browser.cursor import AccessPolicy, AuthorizationError
from bugarena.watch.control import InteractionMode, RunController
from bugarena.watch.events import RunEventBus
from bugarena.watch.windows import remove_watch_chrome

if TYPE_CHECKING:
    from bugarena.browser.cdp import CDPClient

_ISOLATED_WORLD_NAME = "bugarena_watch_isolated"
_BINDING_NAME = "__ba_watch_user_action"

_LISTENER_JS = (
    "(() => {"
    "if (window.__ba_watch_listener_installed) return;"
    "window.__ba_watch_listener_installed = true;"
    "const send = (ev) => {"
    "  if (!ev || ev.isTrusted !== true) return;"
    "  let tgt = '';"
    "  try {"
    "    const el = ev.target;"
    "    if (el && el.tagName) {"
    "      tgt = el.tagName + (el.id ? '#' + el.id : '');"
    "    }"
    "  } catch (_) {}"
    "  const payload = JSON.stringify({kind: String(ev.type || ''), trusted: true, target: tgt, href: String(location.href || '')});"
    f"  if (typeof window[{json.dumps(_BINDING_NAME)}] === 'function') {{"
    f"    window[{json.dumps(_BINDING_NAME)}](payload);"
    "  }"
    "};"
    "for (const t of ['pointerdown', 'click', 'keydown', 'input', 'submit']) {"
    "  window.addEventListener(t, send, {capture: true, passive: true});"
    "}"
    "})();"
)


class PageShield:
    """Enforces view-only/co-pilot input controls, DOM capture cleanup, and origin locking."""

    def __init__(
        self,
        *,
        cdp: CDPClient,
        cursor_name: str,
        policy: AccessPolicy,
        controller: RunController,
        event_bus: RunEventBus | None = None,
        blocked_ports: tuple[int, ...] = (),
        initial_url: str = "",
    ):
        self.cdp = cdp
        self.cursor_name = cursor_name
        self.policy = policy
        self.controller = controller
        self.event_bus = event_bus
        self.blocked_ports = tuple(blocked_ports)
        self.last_allowed_url = initial_url or policy.site_url
        self._attached = False

    async def attach(self) -> None:
        if self._attached:
            return
        self._attached = True

        with contextlib.suppress(Exception):
            await self.cdp.send("Runtime.enable")
        with contextlib.suppress(Exception):
            await self.cdp.send("Page.enable")
        with contextlib.suppress(Exception):
            await self.cdp.send("Target.setDiscoverTargets", {"discover": True})

        try:
            await self.cdp.send(
                "Runtime.addBinding",
                {"name": _BINDING_NAME, "executionContextName": _ISOLATED_WORLD_NAME},
            )
        except Exception:  # noqa: BLE001
            with contextlib.suppress(Exception):
                await self.cdp.send("Runtime.addBinding", {"name": _BINDING_NAME})

        with contextlib.suppress(Exception):
            await self.cdp.send(
                "Page.addScriptToEvaluateOnNewDocument",
                {"source": _LISTENER_JS, "worldName": _ISOLATED_WORLD_NAME},
            )

        await self._install_in_current_frame()
        self.cdp.on_event("Runtime.bindingCalled", self._on_binding_called)
        self.cdp.on_event("Page.frameNavigated", self._on_frame_navigated)
        self.cdp.on_event("Target.targetCreated", self._on_target_created)
        await self.sync_mode(self.controller.interaction_mode)

    async def _install_in_current_frame(self) -> None:
        frame_id: str | None = None
        with contextlib.suppress(Exception):
            tree = await self.cdp.send("Page.getFrameTree")
            frame = ((tree or {}).get("frameTree") or {}).get("frame") or {}
            frame_id = frame.get("id")
            cur_url = str(frame.get("url") or "")
            if cur_url.startswith(("http://", "https://")) and self._is_url_allowed(cur_url):
                self.last_allowed_url = cur_url

        if frame_id:
            with contextlib.suppress(Exception):
                iso = await self.cdp.send(
                    "Page.createIsolatedWorld",
                    {
                        "frameId": frame_id,
                        "worldName": _ISOLATED_WORLD_NAME,
                        "grantUniveralAccess": False,
                    },
                )
                ctx_id = iso.get("executionContextId")
                if ctx_id:
                    await self.cdp.send(
                        "Runtime.evaluate",
                        {"expression": _LISTENER_JS, "contextId": ctx_id},
                    )
                    return
        with contextlib.suppress(Exception):
            await self.cdp.send("Runtime.evaluate", {"expression": _LISTENER_JS})

    def _is_url_allowed(self, url: str) -> bool:
        try:
            self.policy.assert_action_allowed(
                "navigate",
                target_url=url,
                blocked_ports=self.blocked_ports,
            )
            return True
        except AuthorizationError:
            return False

    async def sync_mode(self, mode: InteractionMode | str) -> None:
        target = InteractionMode(mode)
        if target == InteractionMode.VIEW_ONLY:
            with contextlib.suppress(Exception):
                await self.cdp.send("Input.setIgnoreInputEvents", {"ignore": True})
            await self._render_overlay()
        else:
            with contextlib.suppress(Exception):
                await self.cdp.send("Input.setIgnoreInputEvents", {"ignore": False})
            await self._remove_overlay()
            await self._install_in_current_frame()

    async def _render_overlay(self) -> None:
        js = (
            "(() => { if (!document.documentElement) return;"
            "let ov = document.getElementById('__bugarena_shield_overlay');"
            "if (!ov) { ov = document.createElement('div'); ov.id = '__bugarena_shield_overlay';"
            "ov.style.cssText = 'position:fixed;inset:0;z-index:2147483645;background:rgba(15,23,42,0.03);pointer-events:auto;cursor:not-allowed;';"
            "let pill = document.createElement('div'); pill.id = '__bugarena_shield_pill';"
            "pill.style.cssText = 'position:fixed;bottom:12px;left:12px;padding:6px 10px;border-radius:6px;"
            "background:rgba(15,23,42,0.85);color:#f8fafc;font:12px system-ui,sans-serif;pointer-events:none;';"
            "pill.textContent = 'View only. Press Pause/Co-pilot on dashboard to take over.';"
            "ov.appendChild(pill); document.documentElement.appendChild(ov); }})();"
        )
        with contextlib.suppress(Exception):
            await self.cdp.send("Runtime.evaluate", {"expression": js})

    async def _remove_overlay(self) -> None:
        with contextlib.suppress(Exception):
            await self.cdp.send(
                "Runtime.evaluate",
                {"expression": "document.getElementById('__bugarena_shield_overlay')?.remove();"},
            )

    async def remove_for_capture(self) -> None:
        """Temporarily strip shield and chrome overlays for clean DOM/screenshot capture while preserving ignore lock."""
        await self._remove_overlay()
        await remove_watch_chrome(self.cdp)

    async def restore_after_capture(self) -> None:
        if self.controller.interaction_mode == InteractionMode.VIEW_ONLY:
            await self._render_overlay()

    async def _on_binding_called(self, params: dict[str, Any]) -> None:
        if params.get("name") != _BINDING_NAME:
            return
        if self.controller.interaction_mode != InteractionMode.CO_PILOT:
            return
        try:
            payload = json.loads(str(params.get("payload") or "{}"))
        except ValueError:
            return
        if not isinstance(payload, dict) or payload.get("trusted") is not True:
            return
        kind = str(payload.get("kind") or "interaction")
        tgt = str(payload.get("target") or "")
        self.controller.mark_user_action(
            self.cursor_name,
            f"Trusted user {kind} on {tgt or 'page'}",
            payload={"kind": kind, "target": tgt, "href": str(payload.get("href") or "")},
        )

    async def _on_frame_navigated(self, params: dict[str, Any]) -> None:
        frame = params.get("frame") or {}
        if frame.get("parentId"):
            return
        url = str(frame.get("url") or "")
        if not url or url in ("about:blank",):
            return
        if self._is_url_allowed(url):
            self.last_allowed_url = url
            with contextlib.suppress(Exception):
                await self._install_in_current_frame()
            await self.sync_mode(self.controller.interaction_mode)
            return

        if self.event_bus is not None:
            self.event_bus.emit(
                "origin_lock_reverted",
                cursor=self.cursor_name,
                message=f"Blocked/reverted off-origin navigation to {url}",
                data={"blocked_url": url, "reverted_to": self.last_allowed_url},
                user_assisted=self.controller.user_assisted,
            )
        with contextlib.suppress(Exception):
            await self.cdp.send("Page.navigate", {"url": self.last_allowed_url})

    async def _on_target_created(self, params: dict[str, Any]) -> None:
        info = params.get("targetInfo") or {}
        if info.get("type") != "page":
            return
        opener = info.get("openerId")
        url = str(info.get("url") or "")
        tid = str(info.get("targetId") or "")
        if opener and tid and (not url or not self._is_url_allowed(url)):
            if self.event_bus is not None:
                self.event_bus.emit(
                    "origin_lock_reverted",
                    cursor=self.cursor_name,
                    message=f"Closed unauthorized popup target {url or tid}",
                    data={"target_id": tid, "blocked_url": url},
                    user_assisted=self.controller.user_assisted,
                )
            with contextlib.suppress(Exception):
                await self.cdp.send("Target.closeTarget", {"targetId": tid})


async def install_page_shield(
    *,
    cdp: CDPClient,
    cursor_name: str,
    policy: AccessPolicy,
    controller: RunController,
    event_bus: RunEventBus | None = None,
    blocked_ports: tuple[int, ...] = (),
    initial_url: str = "",
) -> PageShield:
    """Create, attach, and activate PageShield on a BrowserCursor CDP session."""
    shield = PageShield(
        cdp=cdp,
        cursor_name=cursor_name,
        policy=policy,
        controller=controller,
        event_bus=event_bus,
        blocked_ports=blocked_ports,
        initial_url=initial_url,
    )
    await shield.attach()
    return shield
