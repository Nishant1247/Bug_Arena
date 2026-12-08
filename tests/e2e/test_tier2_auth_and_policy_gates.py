"""Tier 2: Session token, tool ACL, passive mode, origin/robots, panel & mode gates."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import make_dummy_chrome, serve_fixture_site

from bugarena import rpc_worker as srv
from bugarena.browser.cursor import AccessPolicy, AuthorizationError
from bugarena.browser.discovery import BrowserInstall


def _gated_tool_invocations(
    tmp_path: Path,
) -> list[tuple[str, Callable[[str, str], Awaitable[Any]]]]:
    proj = tmp_path / "proj"
    proj.mkdir(exist_ok=True)
    return [
        ("site_audit_start", lambda rid, tok: srv.site_audit_start("http://127.0.0.1:9000", rid, tok)),
        ("site_audit_round", lambda rid, tok: srv.site_audit_round(rid, session_token=tok)),
        ("site_audit_status", lambda rid, tok: srv.site_audit_status(rid, session_token=tok)),
        ("browser_cursor_list", lambda rid, tok: srv.browser_cursor_list(rid, session_token=tok)),
        ("inspect_panel", lambda rid, tok: srv.inspect_panel(rid, "chrome", "Elements", session_token=tok)),
        (
            "project_audit_start",
            lambda rid, tok: srv.project_audit_start(str(proj), site_run_id=rid, session_token=tok),
        ),
        ("report_build", lambda rid, tok: srv.report_build(rid, session_token=tok)),
        ("verify_pack_build", lambda rid, tok: srv.verify_pack_build(rid, session_token=tok)),
        (
            "claim_retract",
            lambda rid, tok: srv.claim_retract(rid, "F-0001", "not reproducible", session_token=tok),
        ),
        ("agent_scoreboard", lambda rid, tok: srv.agent_scoreboard(run_id=rid, session_token=tok)),
        ("watch_open", lambda rid, tok: srv.watch_open(rid, open_browser=False, session_token=tok)),
        ("run_pause", lambda rid, tok: srv.run_pause(rid, session_token=tok)),
        ("run_resume", lambda rid, tok: srv.run_resume(rid, session_token=tok)),
        ("run_step", lambda rid, tok: srv.run_step(rid, session_token=tok)),
        ("run_stop", lambda rid, tok: srv.run_stop(rid, session_token=tok)),
        ("run_speed", lambda rid, tok: srv.run_speed(rid, factor=2.0, session_token=tok)),
        ("plan_get", lambda rid, tok: srv.plan_get(rid, session_token=tok)),
        (
            "plan_edit",
            lambda rid, tok: srv.plan_edit(
                rid, {"action": "skip", "step_id": "nonexistent"}, session_token=tok
            ),
        ),
        ("run_mode", lambda rid, tok: srv.run_mode(rid, mode="view_only", session_token=tok)),
        ("run_note", lambda rid, tok: srv.run_note(rid, text="obs", session_token=tok)),
        ("window_layout", lambda rid, tok: srv.window_layout(rid, layout="cascade", session_token=tok)),
        ("run_events", lambda rid, tok: srv.run_events(rid, since=0, session_token=tok)),
    ]


@pytest.mark.asyncio
async def test_all_22_session_tools_reject_unknown_run_id_and_bad_tokens(tmp_path: Path) -> None:
    conf = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "own",
        "access_level": "passive",
        "output_dir": str(tmp_path / "reports"),
    })
    rid = conf["run_id"]
    calls = _gated_tool_invocations(tmp_path)
    assert len(calls) == 22

    for tool_name, invoker in calls:
        with pytest.raises(KeyError):
            await invoker("unknown_run_id", "any-token")
        for bad_tok in ("", "wrong-token"):
            with pytest.raises(PermissionError, match="session_token"):
                await invoker(rid, bad_tok)


@pytest.mark.asyncio
async def test_all_22_session_tools_enforce_fail_closed_acl(tmp_path: Path) -> None:
    # Empty tools_allowed=[] must fail-closed on every gated tool even with a valid session_token
    conf_empty_acl = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "own",
        "tool_filters": {"tools_allowed": []},
        "output_dir": str(tmp_path / "acl_empty"),
    })
    rid = conf_empty_acl["run_id"]
    tok = conf_empty_acl["session_token"]
    assert conf_empty_acl["active_tools"] == []

    for tool_name, invoker in _gated_tool_invocations(tmp_path):
        with pytest.raises(PermissionError, match="not permitted"):
            await invoker(rid, tok)

    # Selective tools_denied blocks only the denied tool while keeping others usable
    conf_denied = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "own",
        "tool_filters": {"tools_denied": ["verify_pack_build"]},
        "output_dir": str(tmp_path / "acl_denied"),
    })
    with pytest.raises(PermissionError, match="not permitted"):
        await srv.verify_pack_build(conf_denied["run_id"], session_token=conf_denied["session_token"])
    sb = await srv.agent_scoreboard(conf_denied["run_id"], session_token=conf_denied["session_token"])
    assert sb["run_id"] == conf_denied["run_id"]


@pytest.mark.asyncio
async def test_session_confirm_forces_passive_mode_when_unauthorized(tmp_path: Path) -> None:
    conf = await srv.session_confirm({
        "site_url": "http://127.0.0.1:9000",
        "authorization": "neither",
        "access_level": "full_access",
        "max_rps": 10.0,
        "respect_robots_txt": False,
        "output_dir": str(tmp_path / "passive_out"),
    })
    sess = srv._SITE_COORDINATOR.sessions.get_session(conf["run_id"])
    policy = sess["policy"]
    assert conf["access_level"] == "passive"
    assert policy.access_level == "passive"
    assert policy.max_rps <= 2.0
    assert policy.respect_robots_txt is True
    assert Path(conf["scope_file"]).is_file()


@pytest.mark.parametrize(
    "active_action",
    ["form_submit", "click_interaction", "type_input", "fuzz", "auth_probe"],
)
def test_access_policy_blocks_active_actions_in_passive_mode(active_action: str) -> None:
    policy = AccessPolicy.from_answers({
        "site_url": "https://example.com:8443/app",
        "authorization": "neither",
        "access_level": "full_access",
    })
    with pytest.raises(AuthorizationError, match="passive mode"):
        policy.assert_action_allowed(active_action, target_url="https://example.com:8443/app")


def test_access_policy_blocks_origin_subdomain_scheme_port_userinfo_robots_and_unknown_actions() -> None:
    policy = AccessPolicy.from_answers({
        "site_url": "https://example.com:8443/app",
        "authorization": "own",
        "access_level": "full_access",
        "allow_subdomains": False,
        "respect_robots_txt": True,
    })

    bad_urls = [
        "https://evil.com:8443/app",
        "https://sub.example.com:8443/app",
        "http://example.com:8443/app",
        "https://example.com:9000/app",
        "https://user:pass@example.com:8443/app",
    ]
    for bad in bad_urls:
        with pytest.raises(AuthorizationError):
            policy.assert_action_allowed("navigate", target_url=bad)

    with pytest.raises(AuthorizationError, match="Watch Dashboard"):
        policy.assert_action_allowed(
            "navigate",
            target_url="https://example.com:8443/app",
            blocked_ports=(8443,),
        )

    disallow = AccessPolicy.parse_robots_disallow("User-agent: *\nDisallow: /private\n")
    with pytest.raises(AuthorizationError, match="robots.txt"):
        policy.assert_action_allowed(
            "navigate",
            target_url="https://example.com:8443/private/secret",
            robots_disallow=disallow,
        )

    with pytest.raises(AuthorizationError, match="Unknown browser action"):
        policy.assert_action_allowed("execute_shell", target_url="https://example.com:8443/app")

    sub_policy = AccessPolicy.from_answers({
        "site_url": "https://example.com/app",
        "authorization": "own",
        "allow_subdomains": True,
    })
    sub_policy.assert_action_allowed("navigate", target_url="https://api.example.com/v1")


@pytest.mark.asyncio
async def test_site_audit_inspect_panel_project_audit_and_run_mode_gates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dummy_chrome = make_dummy_chrome(tmp_path)
    with serve_fixture_site() as base_url:
        conf_no_browser = await srv.session_confirm({
            "site_url": base_url,
            "authorization": "own",
            "access_level": "full_access",
            "output_dir": str(tmp_path / "no_browser"),
        })
        rid0, tok0 = conf_no_browser["run_id"], conf_no_browser["session_token"]

        with pytest.raises(AuthorizationError):
            await srv.site_audit_start("http://evil.invalid/", rid0, tok0)
        with pytest.raises(AuthorizationError, match="No browser access granted"):
            await srv.site_audit_start(base_url, rid0, tok0)
        with pytest.raises(PermissionError, match="Chrome"):
            await srv.site_audit_start(base_url, rid0, tok0, precision_profile="strict")

        conf_chrome = await srv.session_confirm({
            "site_url": base_url,
            "authorization": "own",
            "access_level": "full_access",
            "browsers": ["chrome"],
            "chrome_path": str(dummy_chrome),
            "output_dir": str(tmp_path / "with_chrome"),
        })
        rid, tok = conf_chrome["run_id"], conf_chrome["session_token"]

        for bad_cap in (0, 61):
            with pytest.raises(ValueError, match="max_iterations"):
                await srv.site_audit_start(
                    base_url,
                    rid,
                    tok,
                    precision_profile="strict",
                    max_iterations=bad_cap,
                )

        with pytest.raises(ValueError, match="precision_profile"):
            await srv.site_audit_start(base_url, rid, tok, max_iterations=1)

        with pytest.raises(ValueError, match="Unknown panel"):
            await srv.inspect_panel(rid, "chrome", "BitcoinMiner", session_token=tok)
        with pytest.raises(AuthorizationError, match="not permitted"):
            await srv.inspect_panel(rid, "brave", "Elements", session_token=tok)

        missing_bin_conf = await srv.session_confirm({
            "site_url": base_url,
            "authorization": "own",
            "browsers": ["chrome"],
            "chrome_path": str(tmp_path / "does_not_exist_chrome.exe"),
            "output_dir": str(tmp_path / "missing_bin"),
        })
        monkeypatch.setattr(
            "bugarena.inspect.site_audit.discover_browsers",
            lambda overrides=None: [
                BrowserInstall(name="chrome", executable="missing.exe", found=False)
            ],
        )
        with pytest.raises(FileNotFoundError):
            await srv.inspect_panel(
                missing_bin_conf["run_id"],
                "chrome",
                "Elements",
                session_token=missing_bin_conf["session_token"],
            )

        with pytest.raises(PermissionError, match="read_only"):
            await srv.project_audit_start(str(tmp_path), mode="fix")

        with pytest.raises(ValueError):
            await srv.run_mode(rid, mode="autopilot", session_token=tok)
