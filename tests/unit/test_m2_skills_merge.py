"""Unit tests for Milestone M2: skills_merge multi-file inventory, approval gate & tool parity."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from bugarena import rpc_worker as mcp
from bugarena.skills_merge import BUGARENA_PRIMARY_TOOLS, merge_both_skills
from bugarena.skills_merge.pipeline import (
    _inventory_skill_without_exec,
    get_live_primary_tools,
    verify_primary_tools_parity,
)


def test_multifile_skill_with_tools_does_not_leak_helper_functions(tmp_path: Path) -> None:
    skill = tmp_path / "multi_skill"
    skill.mkdir()
    (skill / "pyproject.toml").write_text(
        '[project]\nname = "multi_skill"\nversion = "0.1.0"\ndependencies = ["pydantic>=2.0.0"]\n',
        encoding="utf-8",
    )
    # Alphabetically before skill.py: must NOT leak helper_a into TOOLS
    (skill / "a_helpers.py").write_text(
        "def helper_a(x: str) -> str:\n    return x.strip()\n",
        encoding="utf-8",
    )
    (skill / "skill.py").write_text(
        "from a_helpers import helper_a\n\n"
        "def real_tool(target: str = '') -> dict:\n"
        "    return {'target': helper_a(target)}\n\n"
        "TOOLS = {'real_tool': real_tool}\n",
        encoding="utf-8",
    )
    # Alphabetically after skill.py: must also NOT leak helper_z
    (skill / "z_helpers.py").write_text(
        "def helper_z() -> int:\n    return 1\n",
        encoding="utf-8",
    )

    inv = _inventory_skill_without_exec(skill)
    assert inv["tools"] == ["real_tool"]

    res = merge_both_skills(skill, dry_run=False, approved=True, output_root=tmp_path / "out")
    assert res["status"] == "MERGED"
    manifest = json.loads(Path(res["manifest_path"]).read_text(encoding="utf-8"))
    assert "real_tool" in manifest["tools"]
    assert "helper_a" not in manifest["tools"]
    assert "helper_z" not in manifest["tools"]


def test_multifile_skill_without_tools_falls_back_to_public_functions(tmp_path: Path) -> None:
    skill = tmp_path / "fallback_skill"
    skill.mkdir()
    (skill / "a_mod.py").write_text(
        "def pub_one() -> int:\n    return 1\n\ndef _priv() -> int:\n    return 2\n",
        encoding="utf-8",
    )
    (skill / "b_mod.py").write_text("def pub_two() -> int:\n    return 3\n", encoding="utf-8")

    inv = _inventory_skill_without_exec(skill)
    assert inv["tools"] == ["pub_one", "pub_two"]


def test_clean_skill_unapproved_non_dry_run_requires_approval_without_exec(tmp_path: Path) -> None:
    skill = tmp_path / "clean_skill"
    skill.mkdir()
    (skill / "pyproject.toml").write_text(
        '[project]\nname = "clean_skill"\nversion = "0.1.0"\ndependencies = ["pydantic>=2.0.0"]\n',
        encoding="utf-8",
    )
    (skill / "skill.py").write_text(
        "def clean_tool() -> dict:\n    return {'ok': True}\nTOOLS = {'clean_tool': clean_tool}\n",
        encoding="utf-8",
    )

    out_root = tmp_path / "out"
    with patch("bugarena.skills_merge.pipeline._sandbox_smoke_test") as smoke_spy:
        res = merge_both_skills(skill, dry_run=False, approved=False, output_root=out_root)

    assert res["status"] == "APPROVAL_REQUIRED"
    assert not smoke_spy.called
    assert not list(out_root.rglob("adapter.py"))


@pytest.mark.asyncio
async def test_primary_tools_parity_with_live_mcp_server() -> None:
    tools = await mcp.list_tools()
    live_names = tuple(t.name for t in tools)
    assert len(BUGARENA_PRIMARY_TOOLS) == 38
    assert live_names == BUGARENA_PRIMARY_TOOLS
    assert get_live_primary_tools() == BUGARENA_PRIMARY_TOOLS
    assert verify_primary_tools_parity() is True


def test_primary_tools_parity_detects_worker_drift(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp, "TOOL_NAMES", ("different_tool",))
    assert get_live_primary_tools() == ("different_tool",)
    assert not verify_primary_tools_parity(load_server=True)
