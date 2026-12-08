"""Tier 1: CLI (`bugarena`) & `python -m bugarena.server` stdio JSON-RPC handshake & tool calls."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import StdioMCPClient, cli_launch_variants, load_mcp_baseline


@pytest.mark.parametrize(("variant_name", "cmd"), cli_launch_variants())
def test_stdio_mcp_initialize_tools_list_and_clean_exit(
    tmp_path: Path,
    variant_name: str,
    cmd: list[str] | None,
) -> None:
    if cmd is None:
        pytest.skip(f"{variant_name} executable not installed in PATH or venv")

    baseline = load_mcp_baseline()
    expected_by_name = {t["name"]: t for t in baseline["tools"]}

    with StdioMCPClient(cmd, cwd=tmp_path) as client:
        init_res = client.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "e2e-stdio-probe", "version": "1.0.0"},
            },
            req_id=1,
        )
        assert "result" in init_res, init_res
        assert init_res["result"]["protocolVersion"] == "2024-11-05"
        assert init_res["result"]["serverInfo"]["name"] == "bugarena"

        client.notify("notifications/initialized")

        tools_res = client.request("tools/list", {}, req_id=2)
        tools = tools_res["result"]["tools"]
        assert len(tools) == 38
        assert [t["name"] for t in tools] == [t["name"] for t in baseline["tools"]]
        for tool_obj in tools:
            exp = expected_by_name[tool_obj["name"]]
            assert tool_obj["description"] == exp["description"]
            assert tool_obj["inputSchema"].get("type") == "object"
            exp_props = set(exp["input_schema"].get("properties", {}).keys()) - {"ctx"}
            live_props = set(tool_obj["inputSchema"].get("properties", {}).keys())
            assert exp_props.issubset(live_props), (
                f"Missing properties on TS tool {tool_obj['name']}: {exp_props - live_props}"
            )

        rc, stderr_text = client.close_cleanly()

    assert rc == 0
    assert stderr_text == ""


@pytest.mark.parametrize(("variant_name", "cmd"), cli_launch_variants())
def test_stdio_mcp_tools_call_session_prepare_and_agent_scoreboard(
    tmp_path: Path,
    variant_name: str,
    cmd: list[str] | None,
) -> None:
    if cmd is None:
        pytest.skip(f"{variant_name} executable not installed in PATH or venv")

    with StdioMCPClient(cmd, cwd=tmp_path) as client:
        client.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "e2e-stdio-probe", "version": "1.0.0"},
            },
            req_id=1,
        )
        client.notify("notifications/initialized")

        prep_res = client.request(
            "tools/call",
            {"name": "session_prepare", "arguments": {"user_hint": "http://127.0.0.1:9000"}},
            req_id=2,
        )
        assert prep_res["result"].get("isError") is not True
        prep_payload = json.loads(prep_res["result"]["content"][0]["text"])
        assert prep_payload["status"] == "AWAITING_CONFIRMATION"
        assert len(prep_payload["questions"]) == 13
        assert len(prep_payload["watch_questions"]) == 7

        sb_res = client.request(
            "tools/call",
            {"name": "agent_scoreboard", "arguments": {}},
            req_id=3,
        )
        assert sb_res["result"].get("isError") is not True
        sb_payload = json.loads(sb_res["result"]["content"][0]["text"])
        assert sb_payload == {"agents": {}}

        rc, stderr_text = client.close_cleanly()

    assert rc == 0
    assert stderr_text == ""


@pytest.mark.parametrize(("variant_name", "cmd"), cli_launch_variants())
def test_stdio_mcp_unknown_tool_returns_is_error_without_crash(
    tmp_path: Path,
    variant_name: str,
    cmd: list[str] | None,
) -> None:
    if cmd is None:
        pytest.skip(f"{variant_name} executable not installed in PATH or venv")

    with StdioMCPClient(cmd, cwd=tmp_path) as client:
        client.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "e2e-stdio-probe", "version": "1.0.0"},
            },
            req_id=1,
        )
        client.notify("notifications/initialized")

        err_res = client.request(
            "tools/call",
            {"name": "nonexistent_tool", "arguments": {}},
            req_id=2,
        )
        assert err_res["result"].get("isError") is True
        assert "Unknown tool" in err_res["result"]["content"][0]["text"]

        rc, _stderr_text = client.close_cleanly()

    assert rc == 0
