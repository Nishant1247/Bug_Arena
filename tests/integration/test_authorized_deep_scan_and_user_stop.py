"""Unit and integration tests for Authorized Deep-Scan & User-Only Stop Control."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import parse_qs, urlparse

import httpx
import pytest

from bugarena import rpc_worker as srv
from bugarena.audit.specialists import SpecialistContext, run_specialist_suite
from bugarena.browser import (
    AccessPolicy,
    AuthorizationError,
    BrowserCursor,
    BrowserInstall,
    live_session,
)
from bugarena.inspect import perf_interaction_collectors as pic_mod
from bugarena.inspect import site_audit as sa_mod
from bugarena.inspect.site_audit import SiteAuditCoordinator
from bugarena.services.watch_service import handle_run_stop
from bugarena.truth import EvidenceVault, TranscriptLogger
from bugarena.watch.control import ControlState, RunController


def test_unauthorized_neither_forces_passive_and_blocks_deep_scan_and_active_actions() -> None:
    policy = AccessPolicy.from_answers({
        "site_url": "https://example.test:8443/app",
        "authorization": "neither",
        "access_level": "full_access",
        "deep_scan": True,
        "scope": {"mode": "deep_scan", "allow_subdomains": True, "max_pages": 100, "respect_robots_txt": False},
        "respect_robots_txt": False,
        "max_rps": 25.0,
    })
    assert policy.access_level == "passive"
    assert policy.deep_scan is False
    assert policy.respect_robots_txt is True
    assert policy.max_rps <= 2.0

    for action in ("form_submit", "click_interaction", "type_input", "fuzz", "auth_probe"):
        with pytest.raises(AuthorizationError, match="passive mode"):
            policy.assert_action_allowed(action, target_url="https://example.test:8443/app")

    # Robots disallow is still enforced in passive mode
    with pytest.raises(AuthorizationError, match="robots.txt"):
        policy.assert_action_allowed(
            "navigate",
            target_url="https://example.test:8443/admin",
            robots_disallow=("/admin",),
        )


@pytest.mark.parametrize("auth_kind", ["own", "written_permission"])
def test_authorized_full_access_enables_deep_scan_with_strict_origin_confinement(auth_kind: str) -> None:
    policy = AccessPolicy.from_answers({
        "site_url": "https://example.test:8443/app",
        "authorization": auth_kind,
        "access_level": "full_access",
        "scope": {
            "mode": "deep_scan",
            "allow_subdomains": True,
            "max_pages": 75,
            "respect_robots_txt": False,
        },
        "max_rps": 5.0,
    })
    assert policy.access_level == "full_access"
    assert policy.deep_scan is True
    assert policy.allow_subdomains is True
    assert policy.max_pages == 75
    assert policy.respect_robots_txt is False

    # Active actions allowed within authorized origin & subdomain
    policy.assert_action_allowed("click_interaction", target_url="https://example.test:8443/checkout")
    policy.assert_action_allowed("form_submit", target_url="https://api.example.test:8443/v1/submit")

    # Origin confinement & credential-in-URL blocking remain strict even in deep_scan
    with pytest.raises(AuthorizationError, match="outside authorized origin"):
        policy.assert_action_allowed("navigate", target_url="https://evil.test:8443/app")
    with pytest.raises(AuthorizationError, match="outside authorized origin"):
        policy.assert_action_allowed("navigate", target_url="https://user:pass@example.test:8443/app")
    with pytest.raises(AuthorizationError, match="outside authorized origin"):
        policy.assert_action_allowed("navigate", target_url="https://example.test:9999/app")


def test_specialists_honor_access_policy_and_robots_consistently() -> None:
    policy = AccessPolicy.from_answers({
        "site_url": "https://example.test",
        "authorization": "neither",
        "access_level": "full_access",
    })
    off_origin_ctx = SpecialistContext(target_url="https://other.test/page", policy=policy)
    with pytest.raises(AuthorizationError, match="outside authorized origin"):
        run_specialist_suite(off_origin_ctx)

    disallowed_ctx = SpecialistContext(
        target_url="https://example.test/private/panel",
        policy=policy,
        robots_disallow=("/private",),
    )
    with pytest.raises(AuthorizationError, match="robots.txt"):
        run_specialist_suite(disallowed_ctx)


def test_run_controller_user_only_stop_blocks_non_user_actor(tmp_path: Path) -> None:
    ctrl = RunController(user_only_stop=True)
    assert ctrl.snapshot()["user_only_stop"] is True

    with pytest.raises(PermissionError, match="Watch Mode dashboard"):
        ctrl.stop(actor="mcp_tool", reason="agent tried to stop")
    assert ctrl.state == ControlState.RUNNING

    # User actor (dashboard) is permitted
    ctrl.stop(actor="user", reason="user clicked stop")
    assert ctrl.state == ControlState.STOPPED


@pytest.mark.asyncio
async def test_user_only_stop_blocks_run_stop_allows_dashboard_and_reuses_cursor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_exe = tmp_path / "chrome.exe"
    fake_exe.write_text("stub", encoding="utf-8")
    monkeypatch.setenv("BUGARENA_NO_BROWSER_OPEN", "1")

    launch_records: list[int] = []
    close_records: list[int] = []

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
        pid = 61000 + len(launch_records) + 1
        launch_records.append(pid)
        pdir = Path(dedicated_profile) if dedicated_profile else tmp_path / f"p_{pid}"
        pdir.mkdir(parents=True, exist_ok=True)
        fake_cdp = SimpleNamespace(
            events={"Runtime.exceptionThrown": [], "Runtime.consoleAPICalled": [], "Log.entryAdded": [], "Audits.issueAdded": []},
            send=AsyncMock(return_value={"result": {"value": {"state": "complete", "href": "https://example.test/"}}}),
            close=AsyncMock(),
            on_event=lambda *_a, **_kw: None,
        )
        cur = BrowserCursor(
            browser_name=browser_name,
            port=9300 + len(launch_records),
            profile_dir=pdir,
            pid=pid,
            headless=headless,
            cdp=fake_cdp,  # type: ignore[arg-type]
            _proc=None,
            _cleanup_profile=dedicated_profile is None,
        )

        async def _fake_close() -> None:
            close_records.append(pid)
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
    monkeypatch.setattr(
        sa_mod,
        "collect_robots_and_sitemap",
        AsyncMock(return_value={"robots_disallow": (), "evidence_id": "ev_meta"}),
    )
    monkeypatch.setattr(
        sa_mod,
        "enable_base_domains",
        AsyncMock(return_value=[]),
    )
    monkeypatch.setattr(
        sa_mod,
        "collect_console_and_issues",
        lambda *_a, **_kw: {"evidence_id": "ev_con", "findings": [], "exc_count": 0},
    )

    async def _fake_inspect(**kwargs):
        cur = kwargs["cursor"]
        assert cur.cdp is not None
        return {
            "browser": cur.browser_name,
            "cursor": cur.cursor_name,
            "url": kwargs["url"],
            "stopped": False,
            "findings": [],
            "source_maps": {},
            "source_map_contents": {},
            "screenshots": {},
            "lighthouse_scores": {},
            "coverage": {
                "panels": [
                    {
                        "panel": "Elements",
                        "covered": True,
                        "skipped_by_user": False,
                        "reason": "",
                        "evidence_ids": [],
                        "findings_count": 0,
                    }
                ]
            },
        }

    monkeypatch.setattr(sa_mod, "run_full_site_inspection", _fake_inspect)

    coord = SiteAuditCoordinator(output_root=tmp_path)
    conf = coord.sessions.session_confirm({
        "site_url": "https://example.test",
        "authorization": "own",
        "access_level": "full_access",
        "deep_scan": True,
        "user_only_stop": True,
        "browsers": ["chrome"],
        "watch_mode": "headless",
    })
    run_id = conf["run_id"]
    token = conf["session_token"]
    assert conf["deep_scan"] is True
    assert conf["user_only_stop"] is True

    try:
        # site_audit_round + inspect_panel reuse the same persistent BrowserCursor
        await coord.start_and_run_round(run_id, headless=True)
        await coord.inspect_panel(run_id, "chrome", "Console", watch_mode="headless")
        await coord.start_and_run_round(run_id, headless=True)
        assert len(launch_records) == 1
        assert close_records == []

        # AI agent run_stop MCP call MUST be rejected when user_only_stop=True
        with pytest.raises(PermissionError, match="Watch Mode dashboard"):
            await handle_run_stop(coord, run_id, reason="agent done", session_token=token)
        assert close_records == []

        # Off-origin inspect_panel still blocked by AccessPolicy
        with pytest.raises(AuthorizationError, match="outside authorized origin"):
            await coord.inspect_panel(
                run_id,
                "chrome",
                "Console",
                args={"url": "https://attacker.test/steal"},
                watch_mode="headless",
            )

        # Authenticated Watch Dashboard POST /api/control action="stop" succeeds
        rt = coord.ensure_watch_runtime(run_id)
        dash = rt["dashboard"]
        base_url = dash.start()
        boot_url = dash.create_bootstrap_url()
        code = parse_qs(urlparse(boot_url).query)["code"][0]
        host_hdr = f"127.0.0.1:{dash.port}"
        async with httpx.AsyncClient(base_url=base_url, follow_redirects=False, trust_env=False) as client:
            auth_res = await client.get("/auth", params={"code": code}, headers={"Host": host_hdr})
            assert auth_res.status_code == 303
            stop_res = await client.post(
                "/api/control",
                json={"action": "stop", "reason": "user stopped from dashboard"},
                headers={
                    "Host": host_hdr,
                    "Origin": base_url,
                    "X-CSRF-Token": dash.csrf_token,
                    "Content-Type": "application/json",
                },
            )
            assert stop_res.status_code == 200
            body = stop_res.json()
            assert body["ok"] is True
            assert body["controller"]["state"] == "STOPPED"
            assert body["controller"]["user_only_stop"] is True

        # Once user stops via Watch Mode dashboard, subsequent inspect_panel / site_audit_round MUST fail
        with pytest.raises(PermissionError, match="stopped by the user"):
            await coord.inspect_panel(run_id, "chrome", "Console", watch_mode="headless")
        with pytest.raises(PermissionError, match="stopped by the user"):
            await coord.start_and_run_round(run_id, headless=True)

        # Also verify MCP server wrapper honors user_only_stop
        conf_srv = await srv.session_confirm({
            "site_url": "https://example.test",
            "authorization": "own",
            "access_level": "full_access",
            "user_only_stop": True,
            "browsers": [],
            "output_dir": str(tmp_path / "srv_out"),
        })
        with pytest.raises(PermissionError, match="Watch Mode dashboard"):
            await srv.run_stop(conf_srv["run_id"], session_token=conf_srv["session_token"])
    finally:
        await live_session.end_session(run_id, session_manager=coord.sessions)
        coord.close_watch_runtime(run_id)


def test_amend_session_deep_scan_transitions_and_null_max_pages(tmp_path: Path) -> None:
    # Null max_pages in scope should not crash AccessPolicy.from_answers
    pol_null = AccessPolicy.from_answers({
        "site_url": "https://example.test",
        "authorization": "own",
        "access_level": "full_access",
        "scope": {"mode": "deep_scan", "max_pages": None},
    })
    assert pol_null.max_pages == 10
    assert pol_null.deep_scan is True

    coord = SiteAuditCoordinator(output_root=tmp_path)
    # 1) own + full_access + scope.mode="deep_scan" -> amend_session(deep_scan=False) must disable deep_scan
    conf_own = coord.sessions.session_confirm({
        "site_url": "https://example.test",
        "authorization": "own",
        "access_level": "full_access",
        "scope": {"mode": "deep_scan", "max_pages": 50},
        "respect_robots_txt": False,
        "user_only_stop": True,
        "browsers": [],
    })
    assert conf_own["deep_scan"] is True

    amended = coord.sessions.amend_session(
        conf_own["run_id"],
        deep_scan=False,
        respect_robots_txt=True,
        reason="narrow back to standard scan",
    )
    assert amended["deep_scan"] is False
    assert amended["respect_robots_txt"] is True
    assert amended["user_only_stop"] is True

    # 2) neither session cannot be escalated via amend_session
    conf_neither = coord.sessions.session_confirm({
        "site_url": "https://example.test",
        "authorization": "neither",
        "access_level": "passive",
        "browsers": [],
    })
    amended_neither = coord.sessions.amend_session(
        conf_neither["run_id"],
        deep_scan=True,
        respect_robots_txt=False,
        allow_mutation=True,
        max_rps=50.0,
        reason="attempt escalation",
    )
    assert amended_neither["access_level"] == "passive"
    assert amended_neither["deep_scan"] is False
    assert amended_neither["respect_robots_txt"] is True
    assert amended_neither["max_rps"] <= 2.0


@pytest.mark.asyncio
async def test_collect_interaction_and_memory_scales_links_under_deep_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    requested_urls: list[str] = []

    class _FakeResp:
        def __init__(self, status_code: int = 200) -> None:
            self.status_code = status_code

    class _FakeAsyncClient:
        def __init__(self, **_kwargs) -> None:
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_args):
            return None

        async def get(self, target: str):
            requested_urls.append(target)
            return _FakeResp(404 if target.endswith("/p24") else 200)

    monkeypatch.setattr(pic_mod, "_httpx_module", lambda: SimpleNamespace(AsyncClient=_FakeAsyncClient))

    fake_cdp = SimpleNamespace(
        events={"Runtime.exceptionThrown": []},
        send=AsyncMock(
            side_effect=[
                {"metrics": [{"name": "JSHeapUsedSize", "value": 1000.0}]},
                {"result": {"value": {"formText": "", "leakedCount": 0}}},
                {"metrics": [{"name": "JSHeapUsedSize", "value": 1000.0}]},
            ]
        ),
    )
    cur = BrowserCursor(
        browser_name="chrome",
        port=9333,
        profile_dir=tmp_path / "prof",
        pid=12345,
        headless=True,
        cdp=fake_cdp,  # type: ignore[arg-type]
    )
    policy = AccessPolicy.from_answers({
        "site_url": "https://example.test",
        "authorization": "own",
        "access_level": "full_access",
        "deep_scan": True,
        "max_pages": 30,
        "max_rps": 1000.0,
    })
    links = [f"/p{i}" for i in range(25)] + ["/private/secret", "https://evil.test/out"]
    vault = EvidenceVault(tmp_path)
    transcript = TranscriptLogger(tmp_path)
    res = await pic_mod.collect_interaction_and_memory(
        cur,
        vault,
        policy,
        "https://example.test/",
        links,
        transcript,
        robots_disallow=("/private",),
    )
    # 25 in-scope links checked (>20 default cap), off-origin and robots-disallowed skipped
    assert len(requested_urls) == 25
    assert "https://example.test/private/secret" not in requested_urls
    assert "https://evil.test/out" not in requested_urls
    assert any("Broken link /p24" in f["title"] for f in res["findings"])
