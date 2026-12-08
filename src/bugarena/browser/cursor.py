"""Isolated per-browser cursors ([mcp_<browser>]) and Session Authorization Gate."""

from __future__ import annotations

import asyncio
import contextlib
import os
import re
import secrets
import subprocess
import tempfile
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from bugarena.browser.cdp import CDPClient
from bugarena.core.filesystem import remove_readonly_tree
from bugarena.core.process import kill_process_tree


def _parse_bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("true", "yes", "y", "1", "on"):
        return True
    if text in ("false", "no", "n", "0", "off", ""):
        return False
    return default


class AuthorizationError(PermissionError):
    """Raised when an action violates session authorization or passive-mode limits."""


class CursorIsolationError(PermissionError):
    """Raised when a cursor attempts unauthorized port or capability access."""


_PASSIVE_ALLOWED_ACTIONS = frozenset({
    "navigate",
    "read_dom",
    "read_console",
    "read_network",
    "read_storage",
    "read_security",
    "screenshot",
    "print_pdf",
    "robots_check",
})

_ACTIVE_ACTIONS = frozenset({
    "form_submit",
    "click_interaction",
    "type_input",
    "fuzz",
    "auth_probe",
})

_CURSOR_COLORS = {
    "chrome": "#1a73e8",
    "brave": "#fb542b",
    "helium": "#10b981",
}


class AccessPolicy(BaseModel):
    """Immutable authorization and safety policy derived from questionnaire answers."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    site_url: str
    allowed_origin: str
    authorization: str = "neither"  # own | written_permission | neither
    access_level: str = "passive"  # full_access | passive
    max_rps: float = Field(default=2.0, gt=0.0)
    respect_robots_txt: bool = True
    allow_subdomains: bool = False
    max_pages: int = Field(default=10, ge=1, le=200)
    deep_scan: bool = False
    user_only_stop: bool = False

    @classmethod
    def from_answers(cls, answers: dict[str, Any]) -> AccessPolicy:
        site_url = str(answers.get("site_url", "")).strip()
        parsed = urlparse(site_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or not parsed.hostname:
            raise ValueError(f"Valid http/https site_url required, got {site_url!r}")
        auth = str(answers.get("authorization", "neither")).lower().strip()
        if auth not in ("own", "written_permission", "neither"):
            auth = "neither"
        requested_access = str(answers.get("access_level", "passive")).lower().strip()
        # Non-negotiable Section 4 gate: without own/permission, force passive mode
        effective_access = (
            "full_access"
            if (auth in ("own", "written_permission") and requested_access == "full_access")
            else "passive"
        )
        max_rps = float(answers.get("max_rps", 2.0))
        if effective_access == "passive":
            max_rps = min(max_rps, 2.0)
        scope_cfg = answers.get("scope") if isinstance(answers.get("scope"), dict) else {}
        raw_robots = scope_cfg.get("respect_robots_txt")
        if raw_robots is None:
            raw_robots = answers.get("respect_robots_txt")
        respect_robots = True if effective_access == "passive" else _parse_bool(raw_robots, True)
        raw_sub = scope_cfg.get("allow_subdomains")
        if raw_sub is None:
            raw_sub = answers.get("allow_subdomains")
        allow_subdomains = _parse_bool(raw_sub, False)
        raw_max_pages = scope_cfg.get("max_pages")
        if raw_max_pages is None:
            raw_max_pages = answers.get("max_pages")
        max_pages = min(max(1, int(raw_max_pages if raw_max_pages is not None else 10)), 200)
        if "deep_scan" in scope_cfg and scope_cfg["deep_scan"] is not None:
            deep_scan_req = _parse_bool(scope_cfg["deep_scan"], False)
        elif "deep_scan" in answers and answers["deep_scan"] is not None:
            deep_scan_req = _parse_bool(answers["deep_scan"], False)
        else:
            deep_scan_req = str(scope_cfg.get("mode", "")).strip().lower() == "deep_scan"
        deep_scan = bool(effective_access == "full_access" and deep_scan_req)
        user_only_stop = _parse_bool(answers.get("user_only_stop"), False)
        return cls(
            site_url=site_url,
            allowed_origin=f"{parsed.scheme}://{parsed.netloc}",
            authorization=auth,
            access_level=effective_access,
            max_rps=max_rps,
            respect_robots_txt=respect_robots,
            allow_subdomains=allow_subdomains,
            max_pages=max_pages,
            deep_scan=deep_scan,
            user_only_stop=user_only_stop,
        )

    @staticmethod
    def parse_robots_disallow(robots_text: str) -> tuple[str, ...]:
        """Extract Disallow path prefixes under User-agent: * from robots.txt."""
        disallows: list[str] = []
        in_wildcard = False
        for raw_line in (robots_text or "").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line or ":" not in line:
                continue
            key, val = (p.strip() for p in line.split(":", 1))
            k_low = key.lower()
            if k_low == "user-agent":
                in_wildcard = val == "*"
            elif k_low == "disallow" and in_wildcard and val:
                disallows.append(val)
        return tuple(disallows)

    @staticmethod
    def is_path_allowed(target_url: str, robots_disallow: Sequence[str] | None = None) -> bool:
        if not robots_disallow:
            return True
        path = urlparse(target_url).path or "/"
        return not any(path.startswith(prefix) for prefix in robots_disallow)

    def assert_action_allowed(
        self,
        action: str,
        target_url: str | None = None,
        *,
        robots_disallow: Sequence[str] | None = None,
        blocked_ports: Sequence[int] | None = None,
    ) -> None:
        if target_url:
            p = urlparse(target_url)
            allowed = urlparse(self.allowed_origin)
            p_host = (p.hostname or "").lower()
            a_host = (allowed.hostname or "").lower()
            scheme_ok = p.scheme in ("http", "https") and p.scheme == allowed.scheme
            cred_ok = not p.username and not p.password
            def_ports = {"http": 80, "https": 443}
            p_port = p.port if p.port is not None else def_ports.get(p.scheme)
            a_port = allowed.port if allowed.port is not None else def_ports.get(allowed.scheme)
            port_ok = p_port == a_port
            if blocked_ports and p.port in set(blocked_ports):
                raise AuthorizationError(f"Target port {p.port} is reserved/blocked for Watch Dashboard.")
            exact_host = p_host == a_host
            sub_host = self.allow_subdomains and bool(a_host) and p_host.endswith(f".{a_host}")
            if not (scheme_ok and cred_ok and port_ok and (exact_host or sub_host)):
                raise AuthorizationError(f"Target {target_url!r} outside authorized origin {self.allowed_origin!r}")
            if self.respect_robots_txt and robots_disallow and not self.is_path_allowed(target_url, robots_disallow):
                raise AuthorizationError(f"Target {target_url!r} disallowed by robots.txt policy.")
        if self.access_level == "passive" and action in _ACTIVE_ACTIONS:
            raise AuthorizationError(
                f"Action {action!r} blocked: session is in passive mode (requires own/written_permission)."
            )
        if action not in _PASSIVE_ALLOWED_ACTIONS and action not in _ACTIVE_ACTIONS:
            raise AuthorizationError(f"Unknown browser action {action!r}")


def _spawn_browser_proc(args: list[str], kwargs: dict[str, Any]) -> subprocess.Popen[str]:
    return subprocess.Popen(args, **kwargs)


@dataclass
class BrowserCursor:
    """Isolated worker owning one Chromium instance ([mcp_<browser>]) over loopback CDP."""

    browser_name: str
    port: int
    profile_dir: Path
    capability_token: str = field(default_factory=lambda: secrets.token_urlsafe(24))
    pid: int | None = None
    headless: bool = True
    cdp: CDPClient | None = None
    _proc: subprocess.Popen[str] | None = None
    _cleanup_profile: bool = True
    _last_nav_ts: float = 0.0

    @property
    def cursor_name(self) -> str:
        return f"[mcp_{self.browser_name.lower()}]"

    def verify_target(self, *, port: int, capability_token: str) -> None:
        """Reject any connection or command unless port AND capability_token match this cursor."""
        if port != self.port:
            raise CursorIsolationError(
                f"{self.cursor_name} blocked from accessing foreign port {port} (owns {self.port})."
            )
        if not secrets.compare_digest(capability_token, self.capability_token):
            raise CursorIsolationError(f"{self.cursor_name} capability token mismatch.")

    @staticmethod
    def snapshot_browser_pids() -> set[int]:
        """Return PIDs of running Chrome/Brave/Helium processes for before/after isolation checks."""
        targets = {"chrome.exe", "brave.exe", "helium.exe", "chrome", "brave", "helium"}
        pids: set[int] = set()
        if os.name == "nt":
            res = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5.0,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(f"tasklist failed ({res.returncode}): {res.stderr[:200]}")
            for row in res.stdout.splitlines():
                parts = [c.strip().strip('"') for c in row.split(",")]
                if len(parts) >= 2 and parts[0].lower() in targets and parts[1].isdigit():
                    pids.add(int(parts[1]))
        else:
            res = subprocess.run(["ps", "-eo", "pid,comm"], capture_output=True, text=True, timeout=5.0, check=False)
            if res.returncode != 0:
                raise RuntimeError(f"ps failed ({res.returncode}): {res.stderr[:200]}")
            for row in res.stdout.splitlines()[1:]:
                cols = row.strip().split(None, 1)
                if len(cols) == 2 and cols[0].isdigit() and any(t in cols[1].lower() for t in targets):
                    pids.add(int(cols[0]))
        return pids

    @classmethod
    async def launch(
        cls,
        *,
        browser_name: str,
        executable: str,
        headless: bool = True,
        watch_mode: str | None = None,
        window_bounds: dict[str, int] | None = None,
        dedicated_profile: Path | None = None,
        mediated_network: bool = False,
        timeout_seconds: float = 12.0,
    ) -> BrowserCursor:
        """Launch Chromium on 127.0.0.1 ephemeral port with isolated temp --user-data-dir."""
        from bugarena.watch.windows import (
            apply_window_bounds,
            build_launch_args,
            inject_watch_chrome,
            validate_browser_name,
            visible_startupinfo,
        )

        clean_name = validate_browser_name(browser_name)
        if not Path(executable).is_file():
            raise FileNotFoundError(f"Browser executable not found: {executable}")

        effective_headless = (watch_mode == "headless") if watch_mode is not None else headless

        if dedicated_profile is not None:
            profile_dir = Path(dedicated_profile).resolve()
            profile_dir.mkdir(parents=True, exist_ok=True)
            cleanup_profile = False
        else:
            profile_dir = Path(tempfile.mkdtemp(prefix=f"bugarena_{clean_name}_")).resolve()
            cleanup_profile = True

        cli_flags = build_launch_args(
            profile_dir=profile_dir,
            headless=effective_headless,
            window_bounds=window_bounds,
        )
        if mediated_network:
            # CDP supplies approved responses. Other targets (workers, popups, WebSockets)
            # have no direct route to the site or to loopback services.
            cli_flags[:0] = [
                "--proxy-server=http://127.0.0.1:0", "--proxy-bypass-list=<-loopback>",
                "--host-resolver-rules=MAP * ~NOTFOUND", "--disable-quic",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--disable-component-update", "--disable-domain-reliability",
            ]
        args = [executable, *cli_flags]

        stderr_log = profile_dir / "browser_stderr.log"
        stderr_fh = stderr_log.open("w", encoding="utf-8", errors="replace")
        kwargs: dict[str, Any] = {
            "stdout": subprocess.DEVNULL,
            "stderr": stderr_fh,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "shell": False,
        }
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            if not effective_headless:
                si = visible_startupinfo()
                if si is not None:
                    kwargs["startupinfo"] = si
        else:
            kwargs["start_new_session"] = True

        proc: subprocess.Popen[str] | None = None
        port: int | None = None
        cdp: CDPClient | None = None
        deadline = time.monotonic() + timeout_seconds

        try:
            try:
                proc = await asyncio.to_thread(_spawn_browser_proc, args, kwargs)
            finally:
                stderr_fh.close()
            active_port_file = profile_dir / "DevToolsActivePort"
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    err = stderr_log.read_text(encoding="utf-8", errors="replace") if stderr_log.is_file() else ""
                    raise RuntimeError(f"{browser_name} exited early ({proc.returncode}): {err[:400]}")
                if active_port_file.is_file():
                    first_line = active_port_file.read_text(encoding="utf-8", errors="ignore").splitlines()
                    if first_line and first_line[0].strip().isdigit():
                        port = int(first_line[0].strip())
                        break
                await asyncio.sleep(0.15)

            if port is None and stderr_log.is_file():
                err_txt = stderr_log.read_text(encoding="utf-8", errors="replace")
                m = re.search(r"ws://127\.0\.0\.1:(\d+)/", err_txt)
                if m:
                    port = int(m.group(1))
            if port is None:
                raise TimeoutError(f"Timed out waiting for DevToolsActivePort from {browser_name}.")

            cdp = await CDPClient.from_port(port, prefer_page_target=True)
            cursor = cls(
                browser_name=clean_name,
                port=port,
                profile_dir=profile_dir,
                pid=proc.pid,
                headless=effective_headless,
                cdp=cdp,
                _proc=proc,
                _cleanup_profile=cleanup_profile,
            )
            await cdp.send("Page.enable")
            await cdp.send("Runtime.enable")
            if not effective_headless:
                with contextlib.suppress(Exception):
                    await cdp.send("Emulation.setFocusEmulationEnabled", {"enabled": True})
                if window_bounds:
                    await apply_window_bounds(cdp, window_bounds)
                await inject_watch_chrome(
                    cdp,
                    cursor_name=cursor.cursor_name,
                    browser_name=clean_name,
                    state="READY",
                )
                await cursor.inject_visual_badge()
            return cursor
        except BaseException:
            if cdp is not None:
                with contextlib.suppress(Exception):
                    await cdp.close()
            if proc is not None:
                kill_process_tree(proc)
            if cleanup_profile:
                with contextlib.suppress(OSError):
                    remove_readonly_tree(profile_dir)
            raise

    async def inject_visual_badge(self) -> None:
        """Render non-intrusive [mcp_<browser>] cursor overlay in headed mode only."""
        if self.cdp is None:
            return
        import json as _json

        color = _CURSOR_COLORS.get(self.browser_name.lower(), "#7c3aed")
        js = (
            "(() => { let el = document.getElementById('__bugarena_cursor_badge');"
            "if (!el && document.documentElement) { el = document.createElement('div'); el.id = '__bugarena_cursor_badge';"
            "el.style.cssText = 'position:fixed;bottom:10px;right:10px;z-index:2147483647;"
            f"padding:4px 8px;border-radius:6px;background:{color};color:#fff;font:12px monospace;"
            "pointer-events:none;box-shadow:0 2px 6px rgba(0,0,0,0.3)';"
            f"el.textContent = {_json.dumps(self.cursor_name)}; document.documentElement.appendChild(el); }} }})();"
        )
        with contextlib.suppress(Exception):
            await self.cdp.send("Runtime.evaluate", {"expression": js})

    async def remove_visual_badge(self) -> None:
        if self.cdp is None:
            return
        from bugarena.watch.windows import remove_watch_chrome

        await remove_watch_chrome(self.cdp)

    async def navigate(
        self,
        url: str,
        *,
        policy: AccessPolicy,
        robots_disallow: Sequence[str] | None = None,
        blocked_ports: Sequence[int] | None = None,
        readiness_timeout: float = 15.0,
    ) -> dict[str, Any]:
        policy.assert_action_allowed(
            "navigate",
            target_url=url,
            robots_disallow=robots_disallow,
            blocked_ports=blocked_ports,
        )
        min_gap = 1.0 / max(policy.max_rps, 0.1)
        elapsed = time.monotonic() - self._last_nav_ts
        if elapsed < min_gap:
            await asyncio.sleep(min_gap - elapsed)
        self._last_nav_ts = time.monotonic()
        assert self.cdp is not None
        load_before = len(self.cdp.events.get("Page.loadEventFired", []))
        res: dict[str, Any] = {}
        for attempt in range(2):
            res = await self.cdp.send("Page.navigate", {"url": url})
            err_txt = res.get("errorText") if isinstance(res, dict) else None
            if not err_txt:
                break
            if err_txt == "net::ERR_ABORTED" and attempt == 0:
                # Fresh Chromium renderer can abort an immediate first navigation while initializing
                await asyncio.sleep(0.25)
                continue
            raise RuntimeError(f"Page.navigate failed for {url}: {err_txt}")
        loaded = False
        final_href = url
        deadline = time.monotonic() + readiness_timeout
        while time.monotonic() < deadline:
            if len(self.cdp.events.get("Page.loadEventFired", [])) > load_before:
                loaded = True
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            probe_timeout = min(0.75, max(0.15, remaining * 0.45))
            with contextlib.suppress(Exception):
                st = await asyncio.wait_for(
                    self.cdp.send(
                        "Runtime.evaluate",
                        {
                            "expression": "({state: document.readyState, href: window.location.href})",
                            "returnByValue": True,
                        },
                    ),
                    timeout=probe_timeout,
                )
                val = st.get("result", {}).get("value") or {}
                if isinstance(val, dict) and str(val.get("href", "")).startswith(("http://", "https://")):
                    final_href = str(val["href"])
                    if val.get("state") == "complete":
                        loaded = True
            if len(self.cdp.events.get("Page.loadEventFired", [])) > load_before:
                loaded = True
            if loaded:
                break
            sleep_for = min(0.1, max(0.0, deadline - time.monotonic()))
            if sleep_for > 0:
                await asyncio.sleep(sleep_for)
        if not loaded:
            raise TimeoutError(f"Timed out waiting for page load readiness on {url}")
        policy.assert_action_allowed(
            "navigate",
            target_url=final_href,
            robots_disallow=robots_disallow,
            blocked_ports=blocked_ports,
        )
        await asyncio.sleep(0.15)
        if not self.headless:
            from bugarena.watch.windows import inject_watch_chrome

            await inject_watch_chrome(
                self.cdp,
                cursor_name=self.cursor_name,
                browser_name=self.browser_name,
                state="RUNNING",
            )
            await self.inject_visual_badge()
        return res

    async def close(self) -> None:
        try:
            if not self.headless:
                await self.remove_visual_badge()
        finally:
            try:
                if self.cdp is not None:
                    with contextlib.suppress(Exception):
                        await self.cdp.close()
                    self.cdp = None
            finally:
                if self._proc is not None:
                    kill_process_tree(self._proc)
                    self._proc = None
                if self._cleanup_profile:
                    for attempt in range(30):
                        with contextlib.suppress(OSError):
                            remove_readonly_tree(self.profile_dir)
                        if not self.profile_dir.exists():
                            break
                        if attempt < 29:
                            await asyncio.sleep(0.2)
