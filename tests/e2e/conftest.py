"""Shared E2E fixtures, isolation harness, offline fake CDP/cursor, and stdio MCP client."""

from __future__ import annotations

import base64
import contextlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Self

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BASELINE_SCHEMA_PATH = Path(__file__).resolve().parent / "fixtures" / "mcp_tools_baseline.json"
SITE_FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures" / "site_bugs"

# Valid non-blank 64x64-style PNG bytes (>512 bytes so is_blank_frame returns False)
_FAKE_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x10\x00\x00\x00\x10\x08\x02\x00\x00\x00"
    + bytes((i * 37) % 256 for i in range(600))
)


def load_mcp_baseline() -> dict[str, Any]:
    """Load the canonical 38-tool MCP schema baseline snapshot."""
    return json.loads(BASELINE_SCHEMA_PATH.read_text(encoding="utf-8"))


def resolve_bugarena_cli() -> list[str] | None:
    """Resolve the installed `bugarena` console-script executable if present."""
    exe_sibling = Path(sys.executable).with_name(
        "bugarena.exe" if sys.platform.startswith("win") else "bugarena"
    )
    if exe_sibling.is_file():
        return [str(exe_sibling)]
    found = shutil.which("bugarena")
    if found:
        return [found]
    return None


def resolve_ts_mcp_gateway() -> list[str] | None:
    """Resolve the built TypeScript central MCP gateway (`packages/mcp-ts/dist/src/index.js`)."""
    node_bin = shutil.which("node")
    dist_entry = REPO_ROOT / "packages" / "mcp-ts" / "dist" / "src" / "index.js"
    if node_bin and dist_entry.is_file():
        return [node_bin, str(dist_entry)]
    return None


def cli_launch_variants() -> list[tuple[str, list[str] | None]]:
    """Return the TypeScript MCP gateway launch variant."""
    return [
        ("node_mcp_ts_gateway", resolve_ts_mcp_gateway()),
    ]


def serve_fixture_site():
    """Start the local 127.0.0.1:0 site-bugs HTTP fixture server."""
    spec = importlib.util.spec_from_file_location(
        "e2e_site_bugs_server",
        SITE_FIXTURE_DIR / "server.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.serve_fixture_site()


def make_calc_repo(base_dir: Path) -> Path:
    """Create a deterministic offline Python repo with a ZeroDivisionError defect."""
    repo = base_dir / "calc_repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "calc.py").write_text(
        "class Calculator:\n"
        "    def add(self, a: float, b: float) -> float:\n"
        "        return a + b\n\n"
        "    def divide(self, a: float, b: float) -> float:\n"
        "        return a / b\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "from src.calc import Calculator\n\n"
        "def test_add_works():\n"
        "    assert Calculator().add(2, 3) == 5\n",
        encoding="utf-8",
    )
    return repo


def make_audit_repo(base_dir: Path, *, include_httpx: bool = False) -> Path:
    """Create a tiny repo suitable for fast offline multi-agent audit_start/audit_round tests."""
    repo = base_dir / "audit_repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    deps = '["pydantic>=2.0.0", "httpx>=0.27.0"]' if include_httpx else '["pydantic>=2.0.0"]'
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo-audit"\nversion = "0.1.0"\ndependencies = ' + deps + "\n",
        encoding="utf-8",
    )
    (repo / "src" / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hello {name}'\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_smoke.py").write_text(
        "def test_smoke_ok():\n    assert True\n",
        encoding="utf-8",
    )
    return repo


def make_dummy_chrome(base_dir: Path) -> Path:
    """Create a dummy executable path so discover_browsers(overrides={'chrome': ...}) reports found=True."""
    chrome_exe = base_dir / "chrome.exe"
    chrome_exe.write_text("", encoding="utf-8")
    return chrome_exe


class OfflineFakeCDP:
    """Deterministic in-memory CDP client supporting Watch shield, screencast, and panel collectors."""

    def __init__(self, target_url: str = "http://127.0.0.1:8765/") -> None:
        self.target_url = target_url
        self.sent: list[tuple[str, dict[str, Any] | None]] = []
        self.events: dict[str, list[dict[str, Any]]] = {
            "Page.loadEventFired": [{}],
            "Runtime.consoleAPICalled": [
                {
                    "type": "error",
                    "args": [{"value": "Uncaught TypeError: Cannot read properties of null"}],
                    "stackTrace": {
                        "callFrames": [
                            {"url": f"{target_url.rstrip('/')}/app.js", "lineNumber": 1, "columnNumber": 0}
                        ]
                    },
                }
            ],
            "Log.entryAdded": [],
            "Audits.issueAdded": [],
            "Network.requestWillBeSent": [
                {"requestId": "req-1", "request": {"url": f"{target_url.rstrip('/')}/app.js", "method": "GET"}}
            ],
            "Network.responseReceived": [
                {
                    "requestId": "req-1",
                    "response": {
                        "url": f"{target_url.rstrip('/')}/app.js",
                        "status": 200,
                        "headers": {"content-type": "application/javascript"},
                        "mimeType": "application/javascript",
                    },
                }
            ],
            "Network.loadingFailed": [],
            "Security.securityStateChanged": [{"securityState": "neutral"}],
            "Debugger.scriptParsed": [],
        }
        self.handlers: dict[str, list[Any]] = {}

    def on_event(self, method: str, handler: Any, *, store: bool = True) -> None:
        self.handlers.setdefault(method, []).append(handler)

    async def send(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        self.sent.append((method, params))
        if method == "Page.captureScreenshot":
            return {"data": base64.b64encode(_FAKE_PNG_BYTES).decode("ascii")}
        if method == "Page.navigate":
            nav_url = (params or {}).get("url")
            if isinstance(nav_url, str) and nav_url:
                self.target_url = nav_url
            return {"frameId": "frame-1"}
        if method == "Page.getFrameTree":
            return {"frameTree": {"frame": {"id": "frame-1", "url": self.target_url}}}
        if method == "Browser.getWindowForTarget":
            return {"windowId": 1, "bounds": {"windowState": "normal"}}
        if method == "Runtime.evaluate":
            expr = str((params or {}).get("expression") or "")
            if "missingAlt" in expr:
                return {"result": {"value": {"missingAlt": [], "unlabeledInputs": [], "dupIds": [], "badLang": False, "noCharset": False, "links": [], "title": "Fixture Site", "lowContrast": []}}}
            if "visibilityState" in expr:
                return {"result": {"value": "visible"}}
            if "location.href" in expr:
                return {"result": {"value": self.target_url}}
            if "innerWidth" in expr or "scrollWidth" in expr:
                return {"result": {"value": {"innerWidth": 1440, "scrollWidth": 1440, "overflow": False}}}
            if "localStorage" in expr or "sessionStorage" in expr:
                return {"result": {"value": {"localStorage": {}, "sessionStorage": {}}}}
            if "images" in expr or "img" in expr or "alt" in expr:
                return {"result": {"value": []}}
            if "document.title" in expr:
                return {"result": {"value": "Fixture Site"}}
            return {"result": {"value": {}}}
        if method == "Runtime.getHeapUsage":
            return {"usedSize": 1024 * 1024, "totalSize": 4 * 1024 * 1024}
        if method == "Performance.getMetrics":
            return {"metrics": [{"name": "LayoutCount", "value": 3}, {"name": "Nodes", "value": 42}]}
        if method == "Network.getCookies":
            return {"cookies": []}
        if method == "DOM.getDocument":
            return {"root": {"nodeId": 1, "childNodeCount": 1}}
        if method == "DOM.querySelectorAll":
            return {"nodeIds": []}
        if method == "DOM.getOuterHTML":
            return {"outerHTML": "<html><body><h1>Fixture</h1></body></html>"}
        if method == "Accessibility.getFullAXTree":
            return {"nodes": []}
        return {}


class OfflineFakeCursor:
    """In-memory BrowserCursor substitute for offline site_audit_start and inspect_panel tests."""

    def __init__(
        self,
        *,
        browser_name: str = "chrome",
        headless: bool = True,
        target_url: str = "http://127.0.0.1:8765/",
    ) -> None:
        self.browser_name = browser_name
        self.cursor_name = f"[mcp_{browser_name}]"
        self.headless = headless
        self.cdp: OfflineFakeCDP | None = OfflineFakeCDP(target_url=target_url)
        self.pid = 0
        self.port = 0

    async def navigate(self, url: str, **kwargs: Any) -> None:
        if self.cdp is not None:
            await self.cdp.send("Page.navigate", {"url": url})

    async def close(self) -> None:
        return None


def patch_offline_browser_cursor(monkeypatch: pytest.MonkeyPatch, target_url: str) -> None:
    """Monkeypatch BrowserCursor.launch & v2_report.discover_browsers for 100% offline execution."""
    from bugarena.browser.cursor import BrowserCursor
    from bugarena.reporting import v2_report

    async def _fake_launch(
        *,
        browser_name: str,
        executable: str = "",
        headless: bool = True,
        watch_mode: str | None = None,
        window_bounds: Any = None,
        dedicated_profile: Any = None,
        mediated_network: bool = False,
        timeout_seconds: float = 12.0,
    ) -> OfflineFakeCursor:
        return OfflineFakeCursor(
            browser_name=browser_name,
            headless=headless,
            target_url=target_url,
        )

    monkeypatch.setattr(BrowserCursor, "launch", staticmethod(_fake_launch))
    monkeypatch.setattr(v2_report, "discover_browsers", list)


class StdioMCPClient:
    """Line-delimited JSON-RPC 2.0 stdio client for testing bugarena MCP CLI subprocesses."""

    def __init__(self, cmd: list[str], *, cwd: Path, timeout: float = 15.0) -> None:
        self.cmd = cmd
        self.cwd = cwd
        self.timeout = timeout
        self.proc: subprocess.Popen[str] | None = None
        self._stderr_lines: list[str] = []
        self._stderr_thread: threading.Thread | None = None

    def __enter__(self) -> Self:
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONUNBUFFERED"] = "1"
        env["BUGARENA_NO_BROWSER_OPEN"] = "1"
        env["BUGARENA_STATE_DIR"] = str(self.cwd / ".bugarena")
        env["BUGARENA_PYTHON_BIN"] = sys.executable
        self.proc = subprocess.Popen(
            self.cmd,
            cwd=str(self.cwd),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        assert self.proc.stderr is not None

        def _drain_stderr() -> None:
            assert self.proc is not None and self.proc.stderr is not None
            for line in self.proc.stderr:
                self._stderr_lines.append(line)

        self._stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
        self._stderr_thread.start()
        return self

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        req_id: int = 1,
    ) -> dict[str, Any]:
        assert self.proc is not None and self.proc.stdin is not None and self.proc.stdout is not None
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

        deadline = time.monotonic() + self.timeout
        result_box: list[str] = []
        err_box: list[BaseException] = []

        def _read_line() -> None:
            assert self.proc is not None and self.proc.stdout is not None
            try:
                while True:
                    raw = self.proc.stdout.readline()
                    if not raw:
                        err_box.append(EOFError("MCP server closed stdout before responding"))
                        return
                    stripped = raw.strip()
                    if not stripped:
                        continue
                    try:
                        parsed = json.loads(stripped)
                    except ValueError:
                        continue
                    if parsed.get("id") == req_id:
                        result_box.append(stripped)
                        return
            except BaseException as exc:  # noqa: BLE001
                err_box.append(exc)

        reader = threading.Thread(target=_read_line, daemon=True)
        reader.start()
        reader.join(timeout=max(0.1, deadline - time.monotonic()))
        if reader.is_alive():
            raise TimeoutError(f"Timed out waiting for JSON-RPC response to {method!r}")
        if err_box:
            raise err_box[0]
        return json.loads(result_box[0])

    def close_cleanly(self, timeout: float = 10.0) -> tuple[int, str]:
        assert self.proc is not None
        if self.proc.stdin and not self.proc.stdin.closed:
            with contextlib.suppress(OSError):
                self.proc.stdin.close()
        rc = self.proc.wait(timeout=timeout)
        if self._stderr_thread is not None:
            self._stderr_thread.join(timeout=2.0)
        return rc, "".join(self._stderr_lines)

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if self.proc is None:
            return
        with contextlib.suppress(Exception):
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        if self.proc.poll() is None:
            with contextlib.suppress(Exception):
                self.proc.wait(timeout=3.0)
        if self.proc.poll() is None:
            with contextlib.suppress(Exception):
                self.proc.terminate()
                self.proc.wait(timeout=3.0)
        if self.proc.poll() is None:
            with contextlib.suppress(Exception):
                self.proc.kill()
        if self._stderr_thread is not None:
            self._stderr_thread.join(timeout=1.0)


@pytest.fixture(autouse=True)
def isolate_e2e_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Enforce CWD, env, and singleton isolation for every E2E test with zero repo leakage."""
    from bugarena import rpc_worker as srv

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUGARENA_NO_BROWSER_OPEN", "1")
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    for var in (
        "USER_API_BASE_URL",
        "USER_API_KEY_ENV",
        "BUGARENA_PRECISION_BRAIN",
        "BUGARENA_PRECISION_BRAIN_MODEL",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "XAI_API_KEY",
        "GROQ_API_KEY",
    ):
        monkeypatch.delenv(var, raising=False)

    orig_bugs = set(srv._BUG_REGISTRY.keys())
    orig_repros = set(srv._REPRO_REGISTRY.keys())
    orig_tournaments = set(srv._TOURNAMENT_REGISTRY.keys())
    orig_loop_dirs = set(srv._LOOP_OPERATOR._run_dirs.keys())
    orig_sessions = set(srv._SITE_COORDINATOR.sessions._sessions.keys())
    orig_runs = set(srv._SITE_COORDINATOR._runs.keys())
    orig_watch = set(srv._SITE_COORDINATOR._watch.keys())
    orig_locks = set(srv._SITE_COORDINATOR._precision_locks.keys())

    try:
        yield tmp_path
    finally:
        with srv._REGISTRY_LOCK:
            for k in list(srv._BUG_REGISTRY.keys()):
                if k not in orig_bugs:
                    srv._BUG_REGISTRY.pop(k, None)
            for k in list(srv._REPRO_REGISTRY.keys()):
                if k not in orig_repros:
                    srv._REPRO_REGISTRY.pop(k, None)
            for k in list(srv._TOURNAMENT_REGISTRY.keys()):
                if k not in orig_tournaments:
                    srv._TOURNAMENT_REGISTRY.pop(k, None)

        for k in list(srv._LOOP_OPERATOR._run_dirs.keys()):
            if k not in orig_loop_dirs:
                srv._LOOP_OPERATOR._run_dirs.pop(k, None)

        for k in list(srv._SITE_COORDINATOR._watch.keys()):
            if k not in orig_watch:
                srv._SITE_COORDINATOR.close_watch_runtime(k)
        for k in list(srv._SITE_COORDINATOR._runs.keys()):
            if k not in orig_runs:
                srv._SITE_COORDINATOR._runs.pop(k, None)
        for k in list(srv._SITE_COORDINATOR._precision_locks.keys()):
            if k not in orig_locks:
                srv._SITE_COORDINATOR._precision_locks.pop(k, None)
        for k in list(srv._SITE_COORDINATOR.sessions._sessions.keys()):
            if k not in orig_sessions:
                srv._SITE_COORDINATOR.sessions._sessions.pop(k, None)
