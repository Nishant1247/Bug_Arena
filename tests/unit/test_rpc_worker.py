"""Unit and stdio integration tests for the BugArena NDJSON JSON-RPC 2.0 worker."""

from __future__ import annotations

import io
import json
import subprocess
import sys
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from bugarena import rpc_worker


async def test_health_lists_all_38_mcp_tools() -> None:
    registered = await rpc_worker.list_tools()
    expected_names = [t.name for t in registered]

    res = await rpc_worker.dispatch_rpc_request("health", {})
    assert res["status"] == "ok"
    assert res["engine"] == "python"
    assert len(res["tools"]) == 38
    assert res["tools"] == expected_names


async def test_direct_and_tool_call_dispatch_sync_tool(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def fake_bug_detect(
        repo_path: str,
        error_log: str,
        hint: str = "",
        max_candidates: int = 3,
    ) -> dict[str, Any]:
        calls.append(
            {
                "repo_path": repo_path,
                "error_log": error_log,
                "hint": hint,
                "max_candidates": max_candidates,
            }
        )
        return {"suspects": [{"file": "app.py"}], "count": 1}

    monkeypatch.setattr(rpc_worker, "bug_detect", fake_bug_detect)

    direct = await rpc_worker.dispatch_rpc_request(
        "bug_detect",
        {"repo_path": ".", "error_log": "ZeroDivisionError"},
    )
    via_tool_call = await rpc_worker.dispatch_rpc_request(
        "tool_call",
        {
            "name": "bug_detect",
            "arguments": {"repo_path": ".", "error_log": "ZeroDivisionError", "max_candidates": 2},
        },
    )

    assert direct == {"suspects": [{"file": "app.py"}], "count": 1}
    assert via_tool_call == {"suspects": [{"file": "app.py"}], "count": 1}
    assert calls == [
        {"repo_path": ".", "error_log": "ZeroDivisionError", "hint": "", "max_candidates": 3},
        {"repo_path": ".", "error_log": "ZeroDivisionError", "hint": "", "max_candidates": 2},
    ]


async def test_session_prepare_round_trip() -> None:
    res = await rpc_worker.dispatch_rpc_request("tool_call", {"name": "session_prepare", "arguments": {}})
    assert "questions" in res
    assert "detected_browsers" in res


async def test_session_confirm_passes_ctx_none_and_honors_overrides(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    async def fake_session_confirm(answers: dict[str, Any], ctx: Any = "sentinel") -> dict[str, Any]:
        captured["answers"] = answers
        captured["ctx"] = ctx
        return {"run_id": "run-1", "authorized": True}

    monkeypatch.setattr(rpc_worker, "session_confirm", fake_session_confirm)

    res = await rpc_worker.dispatch_rpc_request(
        "session_confirm",
        {
            "answers": {"site_url": "https://example.com"},
            "overrides": {"chrome": "/opt/chrome/chrome"},
            "ctx": {"fake": "ignored"},
        },
    )

    assert res == {"run_id": "run-1", "authorized": True}
    assert captured["ctx"] is None
    assert captured["answers"]["chrome_path"] == "/opt/chrome/chrome"


async def test_site_audit_start_passes_ctx_none_and_applies_overrides_after_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[str] = []
    fake_sessions = MagicMock()

    def fake_auth(run_id: str, tool_name: str, session_token: str) -> dict[str, Any]:
        order.append(f"auth:{run_id}:{tool_name}:{session_token}")
        return {"run_id": run_id}

    def fake_grant(run_id: str, browsers: list[str], *, overrides: dict[str, str] | None = None) -> dict[str, Any]:
        order.append(f"grant:{browsers}:{overrides}")
        return {}

    async def fake_site_audit_start(
        url: str,
        run_id: str,
        session_token: str,
        headless: bool | None = None,
        panels: str | list[str] = "all",
        watch_mode: str | None = None,
        ctx: Any = "sentinel",
        precision_profile: Any = None,
        max_iterations: int | None = None,
    ) -> dict[str, Any]:
        order.append(f"start:ctx={ctx}")
        return {"run_id": run_id, "status": "started"}

    fake_sessions.grant_browsers = fake_grant
    monkeypatch.setattr(rpc_worker, "_authorize_v2_tool", fake_auth)
    monkeypatch.setattr(rpc_worker._SITE_COORDINATOR, "sessions", fake_sessions)
    monkeypatch.setattr(rpc_worker, "site_audit_start", fake_site_audit_start)

    res = await rpc_worker.dispatch_rpc_request(
        "site_audit_start",
        {
            "url": "https://example.com",
            "run_id": "run-42",
            "session_token": "tok-abc",
            "overrides": {"Chrome": "C:/Chrome/chrome.exe"},
        },
    )

    assert res == {"run_id": "run-42", "status": "started"}
    assert order == [
        "auth:run-42:site_audit_start:tok-abc",
        "grant:['chrome']:{'chrome': 'C:/Chrome/chrome.exe'}",
        "start:ctx=None",
    ]


@pytest.mark.parametrize(
    ("raw_line", "expected_code"),
    [
        ("{not valid json", rpc_worker.PARSE_ERROR),
        ("[]", rpc_worker.INVALID_REQUEST),
        (json.dumps({"jsonrpc": "1.0", "id": 1, "method": "health"}), rpc_worker.INVALID_REQUEST),
        (json.dumps({"jsonrpc": "2.0", "id": 2}), rpc_worker.INVALID_REQUEST),
        (json.dumps({"jsonrpc": "2.0", "id": 3, "method": "unknown_tool", "params": {}}), rpc_worker.METHOD_NOT_FOUND),
        (
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tool_call", "params": {"name": "nope"}}),
            rpc_worker.METHOD_NOT_FOUND,
        ),
        (
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tool_call", "params": {}}),
            rpc_worker.INVALID_PARAMS,
        ),
        (
            json.dumps({"jsonrpc": "2.0", "id": 6, "method": "bug_detect", "params": []}),
            rpc_worker.INVALID_PARAMS,
        ),
        (
            json.dumps({"jsonrpc": "2.0", "id": 7, "method": "bug_detect", "params": {"repo_path": "."}}),
            rpc_worker.INVALID_PARAMS,
        ),
        (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 8,
                    "method": "session_confirm",
                    "params": {"answers": {}, "overrides": "bad"},
                }
            ),
            rpc_worker.INVALID_PARAMS,
        ),
    ],
)
async def test_jsonrpc_standard_errors(raw_line: str, expected_code: int) -> None:
    out = await rpc_worker.handle_jsonrpc_line(raw_line)
    assert out is not None
    payload = json.loads(out)
    assert payload["jsonrpc"] == "2.0"
    assert payload["error"]["code"] == expected_code


async def test_internal_error_redacts_sensitive_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_session = "sess_secret_token_987654"
    secret_api_key = "sk-proj-supersecretkey1234567890"

    monkeypatch.setattr(
        rpc_worker,
        "audit_status",
        AsyncMock(side_effect=RuntimeError(f"Auth failed for {secret_session} using {secret_api_key}")),
    )

    req = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "audit_status",
            "params": {"run_id": "run-1", "session_token": secret_session},
        }
    )
    out = await rpc_worker.handle_jsonrpc_line(req)
    assert out is not None
    payload = json.loads(out)
    assert payload["id"] == 99
    assert payload["error"]["code"] == rpc_worker.INTERNAL_ERROR
    msg = payload["error"]["message"]
    assert secret_session not in msg
    assert secret_api_key not in msg
    assert "[REDACTED" in msg


async def test_main_ndjson_stdio_loop_handles_notifications_and_blank_lines() -> None:
    lines = "\n".join(
        [
            "",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "health", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "method": "health", "params": {}}),
            "{bad-json",
            json.dumps({"jsonrpc": "2.0", "id": "two", "method": "no_such_method", "params": {}}),
        ]
    ) + "\n"
    stdin = io.StringIO(lines)
    stdout = io.StringIO()

    await rpc_worker.main(stdin=stdin, stdout=stdout)

    output_lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(output_lines) == 3

    resp1 = json.loads(output_lines[0])
    assert resp1["id"] == 1
    assert resp1["result"]["status"] == "ok"
    assert len(resp1["result"]["tools"]) == 38

    resp2 = json.loads(output_lines[1])
    assert resp2["id"] is None
    assert resp2["error"]["code"] == rpc_worker.PARSE_ERROR

    resp3 = json.loads(output_lines[2])
    assert resp3["id"] == "two"
    assert resp3["error"]["code"] == rpc_worker.METHOD_NOT_FOUND


def test_subprocess_stdio_round_trip() -> None:
    requests = "\n".join(
        [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "health", "params": {}}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tool_call", "params": {"name": "session_prepare", "arguments": {}}}),
        ]
    ) + "\n"

    proc = subprocess.run(
        [sys.executable, "-m", "bugarena.rpc_worker"],
        input=requests,
        text=True,
        capture_output=True,
        timeout=20,
        check=True,
    )

    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == 2
    health_resp = json.loads(lines[0])
    prep_resp = json.loads(lines[1])
    assert health_resp["result"]["status"] == "ok"
    assert len(health_resp["result"]["tools"]) == 38
    assert "questions" in prep_resp["result"]
