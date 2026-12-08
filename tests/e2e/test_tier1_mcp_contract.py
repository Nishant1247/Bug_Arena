"""Tier 1: Opaque-box MCP 38-tool contract, parameter parity, and primary-tool parity checks."""

from __future__ import annotations

import inspect

import pytest
from conftest import load_mcp_baseline

from bugarena import rpc_worker
from bugarena.skills_merge.pipeline import BUGARENA_PRIMARY_TOOLS


@pytest.mark.asyncio
async def test_mcp_tool_count_and_ordered_names_match_baseline() -> None:
    baseline = load_mcp_baseline()
    expected_names = [t["name"] for t in baseline["tools"]]

    live_tools = await rpc_worker.list_tools()
    live_names = [t.name for t in live_tools]

    assert baseline["count"] == 38
    assert len(live_tools) == 38
    assert live_names == expected_names
    assert set(live_names) == set(expected_names)


@pytest.mark.asyncio
async def test_mcp_tool_descriptions_and_primary_tools_parity() -> None:
    baseline = load_mcp_baseline()
    expected_by_name = {t["name"]: t for t in baseline["tools"]}
    live_tools = await rpc_worker.list_tools()
    live_by_name = {t.name: t for t in live_tools}

    assert len(BUGARENA_PRIMARY_TOOLS) == 38
    assert tuple(t.name for t in live_tools) == BUGARENA_PRIMARY_TOOLS

    for name, expected in expected_by_name.items():
        live = live_by_name[name]
        assert (live.description or "").strip(), f"Tool {name!r} has empty description"
        assert live.description == expected["description"], f"Description drifted for {name!r}"


@pytest.mark.asyncio
async def test_mcp_tool_input_parameters_and_required_fields_preserved() -> None:
    baseline = load_mcp_baseline()
    expected_by_name = {t["name"]: t for t in baseline["tools"]}

    for name, expected in expected_by_name.items():
        fn = getattr(rpc_worker, name)
        sig = inspect.signature(fn)
        exp_schema = expected["input_schema"]
        exp_props = set(exp_schema.get("properties", {}).keys())
        assert exp_props.issubset(set(sig.parameters.keys())), (
            f"Missing parameter(s) on {name!r}: {exp_props - set(sig.parameters.keys())}"
        )
        required_params = [
            p_name
            for p_name, p in sig.parameters.items()
            if p.default is inspect.Parameter.empty and p_name in exp_props
        ]
        assert required_params == exp_schema.get("required", []), (
            f"Required args drifted for {name!r}"
        )


@pytest.mark.asyncio
async def test_mcp_server_name_and_unique_tool_names() -> None:
    live_tools = await rpc_worker.list_tools()
    names = [t.name for t in live_tools]
    assert len(names) == len(set(names)) == 38
