"""Integration and negative-evidence tests for zero-retention login handling (Part C)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from bugarena.browser import BrowserCursor, BrowserInstall, live_session
from bugarena.inspect import site_audit as sa_mod
from bugarena.inspect.collectors import collect_application, collect_network_and_security
from bugarena.inspect.dom_collectors import collect_elements
from bugarena.inspect.site_audit import SiteAuditCoordinator
from bugarena.inspect.site_runner import detect_auth_wall, run_full_site_inspection


@pytest.mark.asyncio
async def test_auth_wall_pauses_surfaces_awaiting_user_login_and_resumes_same_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_exe = tmp_path / "chrome.exe"
    fake_exe.write_text("stub", encoding="utf-8")
    monkeypatch.setenv("BUGARENA_NO_BROWSER_OPEN", "1")

    launch_count = [0]
    eval_expressions: list[str] = []
    synth_password = "SYNTHETIC_PW_DO_NOT_RETAIN_999"
    synth_cookie = "SYNTHETIC_SESSION_COOKIE_SECRET_888"

    async def _fake_launch(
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
        launch_count[0] += 1
        pdir = Path(dedicated_profile) if dedicated_profile else tmp_path / "fallback"
        pdir.mkdir(parents=True, exist_ok=True)

        async def _fake_send(method: str, params: dict | None = None, **_kw):
            if method == "Runtime.evaluate":
                expr = str((params or {}).get("expression") or "")
                eval_expressions.append(expr)
                if "hasPassword" in expr:
                    return {"result": {"value": {"href": "https://example.test/login", "hasPassword": True}}}
                if "document.readyState" in expr:
                    return {"result": {"value": {"state": "complete", "href": "https://example.test/login"}}}
                if "missingAlt" in expr:
                    return {"result": {"value": {"missingAlt": [], "unlabeledInputs": [], "dupIds": [], "badLang": False, "noCharset": False, "links": [], "title": "Login", "lowContrast": []}}}
                return {"result": {"value": {}}}
            if method == "Page.captureScreenshot":
                import base64
                return {"data": base64.b64encode(b"\x89PNG\r\n\x1a\nfake_png_bytes").decode("ascii")}
            if method == "Network.getCookies":
                return {"cookies": [{"name": "sid", "value": synth_cookie, "domain": "example.test", "secure": True, "httpOnly": True, "sameSite": "Lax"}]}
            return {}

        fake_cdp = SimpleNamespace(
            events={
                "Network.requestWillBeSent": [
                    {"requestId": "r1", "request": {"url": "https://example.test/login", "method": "GET"}, "timestamp": 1.0}
                ],
                "Network.responseReceived": [
                    {
                        "requestId": "r1",
                        "type": "Document",
                        "response": {
                            "status": 401,
                            "headers": {
                                "set-cookie": f"sid={synth_cookie}; HttpOnly; Secure",
                                "authorization": f"Bearer {synth_cookie}",
                            },
                        },
                    }
                ],
            },
            send=AsyncMock(side_effect=_fake_send),
            close=AsyncMock(),
            on_event=lambda *_a, **_kw: None,
        )
        cur = BrowserCursor(
            browser_name=browser_name,
            port=9225,
            profile_dir=pdir,
            pid=55001,
            headless=headless,
            cdp=fake_cdp,  # type: ignore[arg-type]
            _proc=None,
            _cleanup_profile=dedicated_profile is None,
        )

        async def _fake_close() -> None:
            cur.cdp = None

        cur.close = _fake_close  # type: ignore[method-assign]
        return cur

    monkeypatch.setattr(BrowserCursor, "launch", staticmethod(_fake_launch))
    monkeypatch.setattr(
        sa_mod,
        "discover_browsers",
        lambda overrides=None: [BrowserInstall(name="chrome", executable=str(fake_exe), found=True, version="130.0")],
    )
    monkeypatch.setattr(
        "bugarena.browser.questionnaire.discover_browsers",
        lambda overrides=None: [BrowserInstall(name="chrome", executable=str(fake_exe), found=True, version="130.0")],
    )
    monkeypatch.setattr(sa_mod, "collect_robots_and_sitemap", AsyncMock(return_value={"robots_disallow": (), "evidence_id": "ev_meta"}))
    monkeypatch.setattr("bugarena.inspect.site_runner.collect_robots_and_sitemap", AsyncMock(return_value={"robots_disallow": (), "evidence_id": "ev_meta"}))

    coord = SiteAuditCoordinator(output_root=tmp_path)
    conf = coord.sessions.session_confirm({
        "site_url": "https://example.test",
        "authorization": "own",
        "access_level": "full_access",
        "browsers": ["chrome"],
        "watch_mode": "headless",
    })
    run_id = conf["run_id"]
    run_dir = Path(conf["run_dir"])
    rt = coord.ensure_watch_runtime(run_id, panels=["Elements", "Network", "Application"])

    async def _resume_when_awaiting_login() -> None:
        for _ in range(100):
            st = rt["dashboard"]._build_state()
            if st["status"] == "awaiting_user_login":
                rt["controller"].resume(actor="user")
                return
            await asyncio.sleep(0.02)
        raise AssertionError("Dashboard never surfaced awaiting_user_login")

    cur = await live_session.get_or_launch(
        run_id,
        "chrome",
        executable=str(fake_exe),
        run_dir=run_dir,
        headless=True,
        session_manager=coord.sessions,
    )
    profile_dir = cur.profile_dir
    assert profile_dir.exists()

    try:
        is_wall, reason, _ = await detect_auth_wall(cur.cdp, "https://example.test/login")
        assert is_wall is True
        assert "401" in reason

        resumer = asyncio.create_task(_resume_when_awaiting_login())
        await run_full_site_inspection(
            cursor=cur,
            url="https://example.test/login",
            policy=coord.sessions.get_session(run_id)["policy"],
            vault=rt["vault"],
            transcript=rt["transcript"],
            panels=["Elements", "Network", "Application"],
            controller=rt["controller"],
            event_bus=rt["bus"],
        )
        await resumer

        # Same browser profile reused, never relaunched
        assert launch_count[0] == 1
        assert rt["dashboard"]._build_state()["status"] == "RUNNING"

        # Password input .value must NEVER be read by any Runtime.evaluate expression
        for expr in eval_expressions:
            assert ".value" not in expr or "password" not in expr.lower()

        # Run network & application collectors explicitly with synthetic cookie/header
        collect_network_and_security(cur.cdp, rt["vault"], "https://example.test/login", "chrome")
        await collect_application(cur.cdp, rt["vault"], "https://example.test/login", "chrome")
        await collect_elements(cur.cdp, rt["vault"], "https://example.test/login", "chrome")

        # Negative-evidence grep across every file written under run_dir
        for fpath in run_dir.rglob("*"):
            if fpath.is_file() and fpath.suffix.lower() in (".json", ".jsonl", ".md", ".txt", ".html"):
                txt = fpath.read_text(encoding="utf-8", errors="ignore")
                assert synth_password not in txt, f"Plaintext password leaked in {fpath}"
                assert synth_cookie not in txt, f"Raw cookie value leaked in {fpath}"
    finally:
        await live_session.end_session(run_id, session_manager=coord.sessions)
        assert not profile_dir.exists(), "dedicated_profile must be deleted on end_session"
