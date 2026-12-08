"""Authenticated local-only Starlette/Uvicorn Watch Mode dashboard server."""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import socket
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import uvicorn
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import (
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from starlette.routing import Route

from bugarena.audit.handbook_workflow import compute_per_category_metrics
from bugarena.browser.cursor import AccessPolicy
from bugarena.truth import AgentScoreboard, ClaimLedger, EvidenceVault
from bugarena.watch.control import InteractionMode, RunController
from bugarena.watch.dashboard.static_html import DASHBOARD_CSS, DASHBOARD_JS, render_dashboard_html
from bugarena.watch.events import RunEventBus
from bugarena.watch.plan import RunPlanManager, ScopeWideningError


class _ControlPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str
    factor: float | None = Field(default=None, ge=1.0, le=10.0)
    mode: str | None = None
    reason: str = ""


class _PlanPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: str
    step_id: str = ""
    panel: str = ""
    url: str = ""
    browser: str = ""
    reason: str = ""
    target_index: int | None = None
    confirm_cascade: bool = True
    save_preference: bool = False


class _NotePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=1000)


class _LayoutPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    layout: str


_COOKIE_NAME = "ba_watch_session"
_CSP_HEADER = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'; object-src 'none'"
)


class _SecurityMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any, owner: WatchDashboardServer):
        super().__init__(app)
        self.owner = owner

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        resp = await self._dispatch_inner(request, call_next)
        return self._apply_headers(resp)

    async def _dispatch_inner(self, request: Request, call_next: Any) -> Response:
        expected_host = f"127.0.0.1:{self.owner.port}".lower()
        expected_origin = f"http://{expected_host}"

        host_hdr = (request.headers.get("host") or "").strip().lower()
        if host_hdr != expected_host:
            return JSONResponse({"error": "Invalid Host header"}, status_code=403)

        if request.method == "OPTIONS":
            return JSONResponse({"error": "OPTIONS not permitted"}, status_code=405)

        sfs = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sfs == "cross-site":
            return JSONResponse({"error": "Cross-site requests rejected"}, status_code=403)

        # Reject query ?token= / ?watch_token= everywhere
        if "token" in request.query_params or "watch_token" in request.query_params:
            return JSONResponse({"error": "Query tokens are prohibited"}, status_code=403)

        path = request.url.path
        if path == "/auth":
            return await call_next(request)

        # Enforce token cookie or X-Watch-Token header on every other route
        cookie_val = request.cookies.get(_COOKIE_NAME, "")
        hdr_tok = request.headers.get("x-watch-token", "")
        has_cookie = bool(cookie_val) and secrets.compare_digest(cookie_val, self.owner.cookie_secret)
        has_hdr = bool(hdr_tok) and secrets.compare_digest(hdr_tok, self.owner.watch_token)
        if not (has_cookie or has_hdr):
            code = 403 if (cookie_val or hdr_tok) else 401
            return JSONResponse({"error": "Unauthorized Watch Dashboard session"}, status_code=code)

        if request.method in ("GET", "HEAD"):
            orig = request.headers.get("origin")
            if orig is not None and orig.lower() != expected_origin:
                return JSONResponse({"error": "Invalid Origin header"}, status_code=403)
        elif request.method == "POST":
            orig = (request.headers.get("origin") or "").strip().lower()
            if orig != expected_origin:
                return JSONResponse({"error": "Missing or invalid Origin header"}, status_code=403)
            ctype = (request.headers.get("content-type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/json":
                return JSONResponse({"error": "Content-Type must be application/json"}, status_code=415)
            csrf_hdr = request.headers.get("x-csrf-token", "")
            if not csrf_hdr or not secrets.compare_digest(csrf_hdr, self.owner.csrf_token):
                return JSONResponse({"error": "Invalid or missing CSRF token"}, status_code=403)
        else:
            return JSONResponse({"error": "Method not allowed"}, status_code=405)

        return await call_next(request)

    @staticmethod
    def _apply_headers(resp: Response) -> Response:
        resp.headers["Content-Security-Policy"] = _CSP_HEADER
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cache-Control"] = "no-store"
        return resp


class WatchDashboardServer:
    """Local-only authenticated Watch Mode dashboard served via Uvicorn in a background thread."""

    def __init__(
        self,
        *,
        run_id: str,
        run_dir: Path | str,
        policy: AccessPolicy,
        event_bus: RunEventBus,
        controller: RunController,
        plan_manager: RunPlanManager,
        vault: EvidenceVault | None = None,
        ledger: ClaimLedger | None = None,
        scoreboard: AgentScoreboard | None = None,
        layout_callback: Callable[[str], Any] | None = None,
        cursors_provider: Callable[[], list[dict[str, Any]]] | None = None,
        port: int = 0,
    ):
        self.run_id = run_id
        self.run_dir = Path(run_dir).resolve()
        self.policy = policy
        self.event_bus = event_bus
        self.controller = controller
        self.plan_manager = plan_manager
        self.vault = vault
        self.ledger = ledger
        self.scoreboard = scoreboard
        self.layout_callback = layout_callback
        self.cursors_provider = cursors_provider

        self.watch_token = secrets.token_urlsafe(32)
        self.cookie_secret = secrets.token_urlsafe(32)
        self.csrf_token = secrets.token_urlsafe(32)
        self._codes_lock = threading.Lock()
        self._bootstrap_codes: dict[str, float] = {}
        self.event_bus.register_sensitive(self.watch_token, self.cookie_secret, self.csrf_token)

        self._started_ts = time.monotonic()
        self._socket: socket.socket | None = None
        self.port = int(port) if port > 0 else 0
        raw_layout = str(plan_manager._load_prefs().get("layout", "tile_primary")).strip().lower()
        self._current_layout = raw_layout if raw_layout in ("tile_primary", "secondary", "cascade") else "tile_primary"

        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self._start_error: BaseException | None = None
        self._serve_done = threading.Event()
        self.app = self._build_app()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def create_bootstrap_url(self, *, ttl_seconds: float = 60.0) -> str:
        code = secrets.token_urlsafe(24)
        self.event_bus.register_sensitive(code)
        with self._codes_lock:
            now = time.monotonic()
            self._bootstrap_codes = {k: exp for k, exp in self._bootstrap_codes.items() if exp > now}
            self._bootstrap_codes[code] = now + max(5.0, ttl_seconds)
        return f"{self.base_url}/auth?code={code}"

    def _consume_code(self, code: str) -> bool:
        if not code:
            return False
        now = time.monotonic()
        with self._codes_lock:
            matched_key = None
            for k in list(self._bootstrap_codes.keys()):
                if secrets.compare_digest(k, code):
                    matched_key = k
                    break
            if matched_key is None:
                return False
            exp = self._bootstrap_codes.pop(matched_key, 0.0)
            return exp > now

    def _build_state(self) -> dict[str, Any]:
        ctrl_snap = self.controller.snapshot()
        return {
            "run_id": self.run_id,
            "status": ctrl_snap.get("status", ctrl_snap.get("state", "RUNNING")),
            "elapsed_s": round(time.monotonic() - self._started_ts, 1),
            "layout": self._current_layout,
            "policy": {
                "site_url": self.policy.site_url,
                "allowed_origin": self.policy.allowed_origin,
                "authorization": self.policy.authorization,
                "access_level": self.policy.access_level,
                "deep_scan": self.policy.deep_scan,
                "allow_subdomains": self.policy.allow_subdomains,
                "max_pages": self.policy.max_pages,
                "respect_robots_txt": self.policy.respect_robots_txt,
                "user_only_stop": self.policy.user_only_stop,
            },
            "controller": ctrl_snap,
            "cursors": self.cursors_provider() if self.cursors_provider else [],
            "plan": [s.model_dump() for s in self.plan_manager.list_steps()],
            "proposals": self.plan_manager.suggest_unnecessary_steps(),
            "events": [e.model_dump() for e in self.event_bus.poll()],
            "interventions": self.plan_manager.interventions(),
            "claims": [c.model_dump() for c in (self.ledger.claims if self.ledger else ())],
            "evaluation_metrics": [
                m.model_dump()
                for m in compute_per_category_metrics([
                    {
                        "category": c.where_found.get("panel", "General"),
                        "predicted": True,
                        "actual_vulnerable": c.status.value in ("CONFIRMED", "UNVERIFIED"),
                        "verification_correct": c.status.value == "CONFIRMED",
                    }
                    for c in (self.ledger.claims if self.ledger else ())
                ])
            ],
            "scoreboard": {k: v.model_dump() for k, v in (self.scoreboard.all_scores().items() if self.scoreboard else ())},
        }

    def _build_app(self) -> Starlette:
        async def handle_auth(request: Request) -> Response:
            code = request.query_params.get("code", "")
            if not self._consume_code(code):
                return JSONResponse({"error": "Invalid or expired bootstrap code"}, status_code=403)
            resp = RedirectResponse(url="/", status_code=303)
            resp.set_cookie(
                key=_COOKIE_NAME,
                value=self.cookie_secret,
                httponly=True,
                samesite="strict",
                path="/",
            )
            return resp

        async def handle_home(_request: Request) -> Response:
            return HTMLResponse(render_dashboard_html(self.run_id, self.csrf_token))

        async def handle_js(_request: Request) -> Response:
            return Response(DASHBOARD_JS, media_type="application/javascript; charset=utf-8")

        async def handle_css(_request: Request) -> Response:
            return Response(DASHBOARD_CSS, media_type="text/css; charset=utf-8")

        async def handle_state(_request: Request) -> Response:
            return JSONResponse(self._build_state())

        async def handle_events(request: Request) -> Response:
            since_raw = request.query_params.get("since", "0")
            since = int(since_raw) if since_raw.isdigit() else 0
            return JSONResponse({"events": [e.model_dump() for e in self.event_bus.poll(since_seq=since)]})

        async def handle_stream(request: Request) -> Response:
            loop = asyncio.get_running_loop()
            q = self.event_bus.subscribe(loop=loop)

            async def _gen():
                try:
                    yield f"data: {json.dumps({'kind': 'hello', 'seq': 0})}\n\n"
                    while True:
                        if self._server is not None and self._server.should_exit:
                            break
                        if await request.is_disconnected():
                            break
                        try:
                            ev = await asyncio.wait_for(q.get(), timeout=1.0)
                            yield f"data: {ev.model_dump_json()}\n\n"
                        except TimeoutError:
                            yield ": ping\n\n"
                finally:
                    self.event_bus.unsubscribe(q)

            return StreamingResponse(_gen(), media_type="text/event-stream")

        async def handle_control(request: Request) -> Response:
            try:
                raw = await request.json()
                body = _ControlPayload.model_validate(raw)
            except (ValueError, ValidationError) as exc:
                return JSONResponse({"error": f"Invalid control payload: {exc}"}, status_code=400)
            act = body.action.lower().strip()
            if act == "pause":
                self.controller.pause(reason=body.reason)
            elif act == "resume":
                self.controller.resume()
            elif act == "step":
                self.controller.step()
            elif act == "stop":
                self.controller.stop(reason=body.reason)
            elif act == "speed":
                if body.factor is None:
                    return JSONResponse({"error": "Missing factor"}, status_code=400)
                self.controller.set_speed(body.factor)
            elif act == "mode":
                try:
                    self.controller.set_mode(InteractionMode(body.mode or ""))
                except ValueError as exc:
                    return JSONResponse({"error": str(exc)}, status_code=400)
            else:
                return JSONResponse({"error": f"Unknown control action {body.action!r}"}, status_code=400)
            return JSONResponse({"ok": True, "controller": self.controller.snapshot()})

        async def handle_plan(request: Request) -> Response:
            try:
                raw = await request.json()
                body = _PlanPayload.model_validate(raw)
            except (ValueError, ValidationError) as exc:
                return JSONResponse({"error": f"Invalid plan payload: {exc}"}, status_code=400)
            try:
                res = self.plan_manager.apply_edit(**body.model_dump())
                return JSONResponse(res)
            except (ScopeWideningError, PermissionError) as exc:
                return JSONResponse({"error": str(exc)}, status_code=403)
            except (KeyError, ValueError) as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)

        async def handle_note(request: Request) -> Response:
            try:
                body = _NotePayload.model_validate(await request.json())
                self.controller.add_note(body.text)
            except (ValueError, ValidationError) as exc:
                return JSONResponse({"error": f"Invalid note payload: {exc}"}, status_code=400)
            return JSONResponse({"ok": True})

        async def handle_layout(request: Request) -> Response:
            try:
                body = _LayoutPayload.model_validate(await request.json())
            except (ValueError, ValidationError) as exc:
                return JSONResponse({"error": str(exc)}, status_code=400)
            if self.layout_callback:
                try:
                    await asyncio.to_thread(self.layout_callback, body.layout)
                except ValueError as exc:
                    return JSONResponse({"error": str(exc)}, status_code=400)
            self._current_layout = body.layout
            self.event_bus.emit("user_intervention", message=f"Window layout -> {body.layout}", data={"action": "layout", "layout": body.layout})
            return JSONResponse({"ok": True, "layout": body.layout})

        app = Starlette(
            routes=[
                Route("/auth", handle_auth, methods=["GET"]),
                Route("/", handle_home, methods=["GET"]),
                Route("/static/app.js", handle_js, methods=["GET"]),
                Route("/static/style.css", handle_css, methods=["GET"]),
                Route("/api/state", handle_state, methods=["GET"]),
                Route("/api/events", handle_events, methods=["GET"]),
                Route("/stream", handle_stream, methods=["GET"]),
                Route("/api/control", handle_control, methods=["POST"]),
                Route("/api/plan", handle_plan, methods=["POST"]),
                Route("/api/note", handle_note, methods=["POST"]),
                Route("/api/layout", handle_layout, methods=["POST"]),
            ]
        )
        app.add_middleware(_SecurityMiddleware, owner=self)
        return app

    def start(self) -> str:
        if self._thread is not None and self._thread.is_alive():
            return self.base_url
        if self.port <= 0 and self._socket is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                sock.bind(("127.0.0.1", 0))
                sock.listen(64)
                self._socket = sock
                self.port = int(sock.getsockname()[1])
            except BaseException:
                with contextlib.suppress(OSError):
                    sock.close()
                raise
        cfg = uvicorn.Config(
            self.app,
            host="127.0.0.1",
            port=self.port,
            proxy_headers=False,
            server_header=False,
            access_log=False,
            log_level="warning",
            timeout_graceful_shutdown=1,
        )
        self._server = uvicorn.Server(cfg)
        self._start_error = None
        self._serve_done.clear()

        def _serve() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                socks = [self._socket] if self._socket is not None else None
                loop.run_until_complete(self._server.serve(sockets=socks))  # type: ignore[union-attr]
            except BaseException as exc:  # noqa: BLE001
                self._start_error = exc
            finally:
                self._serve_done.set()
                loop.close()

        self._thread = threading.Thread(target=_serve, daemon=True, name=f"watch-dash-{self.run_id}")
        self._thread.start()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not getattr(self._server, "started", False):
            if self._start_error is not None:
                err = self._start_error
                self.stop()
                raise RuntimeError(f"WatchDashboardServer failed to start: {err}") from err
            if self._serve_done.is_set():
                self.stop()
                raise RuntimeError("WatchDashboardServer exited before reporting started")
            time.sleep(0.02)
        if not getattr(self._server, "started", False):
            self.stop()
            raise TimeoutError("Timed out waiting for WatchDashboardServer startup")
        return self.base_url

    def stop(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        if self._socket is not None:
            with contextlib.suppress(OSError):
                self._socket.close()
            self._socket = None
