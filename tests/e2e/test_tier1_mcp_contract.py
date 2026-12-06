"""Tier 1: Opaque-box MCP 38-tool contract, schema, $defs, and primary-tool parity checks."""

from __future__ import annotations

import pytest
from conftest import load_mcp_baseline

from bugarena.server import mcp
from bugarena.skills_merge.pipeline import BUGARENA_PRIMARY_TOOLS


@pytest.mark.asyncio
async def test_mcp_tool_count_and_ordered_names_match_baseline() -> None:
    baseline = load_mcp_baseline()
    expected_names = [t["name"] for t in baseline["tools"]]

    live_tools = await mcp.list_tools()
    live_names = [t.name for t in live_tools]

    assert baseline["count"] == 38
    assert len(live_tools) == 38
    assert live_names == expected_names
    assert set(live_names) == set(expected_names)


@pytest.mark.asyncio
async def test_mcp_tool_descriptions_and_primary_tools_parity() -> None:
    baseline = load_mcp_baseline()
    expected_by_name = {t["name"]: t for t in baseline["tools"]}
    live_tools = await mcp.list_tools()
    live_by_name = {t.name: t for t in live_tools}

    assert len(BUGARENA_PRIMARY_TOOLS) == 38
    assert tuple(t.name for t in live_tools) == BUGARENA_PRIMARY_TOOLS

    for name, expected in expected_by_name.items():
        live = live_by_name[name]
        assert (live.description or "").strip(), f"Tool {name!r} has empty description"
        assert live.description == expected["description"], f"Description drifted for {name!r}"


@pytest.mark.asyncio
async def test_mcp_tool_input_and_output_schemas_exact_parity() -> None:
    baseline = load_mcp_baseline()
    expected_by_name = {t["name"]: t for t in baseline["tools"]}
    live_tools = await mcp.list_tools()

    for live in live_tools:
        expected = expected_by_name[live.name]
        assert live.input_schema == expected["input_schema"], (
            f"inputSchema mismatch for tool {live.name!r}"
        )
        assert live.output_schema == expected["output_schema"], (
            f"outputSchema mismatch for tool {live.name!r}"
        )


@pytest.mark.asyncio
async def test_mcp_precision_profile_defs_and_required_fields_preserved() -> None:
    baseline = load_mcp_baseline()
    expected_by_name = {t["name"]: t for t in baseline["tools"]}
    live_by_name = {t.name: t for t in await mcp.list_tools()}

    for precision_tool in ("site_audit_start", "site_audit_round"):
        schema = live_by_name[precision_tool].input_schema
        assert schema["$defs"]["PrecisionProfile"] == {
            "enum": ["strict", "standard", "minimal"],
            "title": "PrecisionProfile",
            "type": "string",
        }
        assert schema["properties"]["precision_profile"] == {
            "anyOf": [{"$ref": "#/$defs/PrecisionProfile"}, {"type": "null"}],
            "default": None,
        }

    for name, expected in expected_by_name.items():
        live_schema = live_by_name[name].input_schema
        exp_schema = expected["input_schema"]
        assert live_schema.get("required", []) == exp_schema.get("required", []), (
            f"Required args drifted for {name!r}"
        )
        for prop_name, prop_def in exp_schema.get("properties", {}).items():
            assert prop_name in live_schema.get("properties", {}), (
                f"Missing property {prop_name!r} on {name!r}"
            )
            if "default" in prop_def:
                assert live_schema["properties"][prop_name].get("default") == prop_def["default"], (
                    f"Default value drifted for {name}.{prop_name}"
                )


@pytest.mark.asyncio
async def test_mcp_server_name_and_unique_tool_names() -> None:
    live_tools = await mcp.list_tools()
    names = [t.name for t in live_tools]
    assert mcp.name == "bugarena"
    assert len(names) == len(set(names)) == 38
