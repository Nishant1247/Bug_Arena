"""Regression test for ECC-040: README.md and SKILL.md stay synced with MCP tools and scoring."""

import json
import re
from pathlib import Path

from bugarena.rpc_worker import TOOL_NAMES

REPO_ROOT = Path(__file__).resolve().parents[2]


def _server_tool_names() -> list[str]:
    return list(TOOL_NAMES)


def test_ecc_040_all_server_tools_documented():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    skill = (REPO_ROOT / ".agents" / "skills" / "bugarena-repair" / "SKILL.md").read_text(
        encoding="utf-8"
    )

    tools = _server_tool_names()
    assert len(tools) >= 13
    for tool_name in tools:
        assert tool_name in readme, f"{tool_name} missing from README.md"
        assert tool_name in skill, f"{tool_name} missing from SKILL.md"


def test_documented_mcp_client_uses_gateway_entrypoint():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    config = json.loads(readme.split("```json\n", 1)[1].split("```", 1)[0])
    package = json.loads((REPO_ROOT / "packages/mcp-ts/package.json").read_text(encoding="utf-8"))
    assert config["mcpServers"]["bugarena"] == {
        "command": "node",
        "args": [f"<absolute-repo-path>/packages/mcp-ts/{package['bin']['bugarena-mcp']}"],
    }


def test_public_files_do_not_embed_the_local_checkout_or_home_directory():
    # Check the current developer's paths without committing their username to the test.
    roots = {p.as_posix().casefold() for p in (REPO_ROOT, Path.home()) if p != p.parent}
    files = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "scripts/check_api_keys.py",
        *(REPO_ROOT / ".agents/skills").rglob("*.md"),
        *(REPO_ROOT / "docs/internal").rglob("*.md"),
        *(REPO_ROOT / "src/bugarena/audit").rglob("*.py"),
        *(REPO_ROOT / "tests").rglob("*.py"),
    ]
    for path in files:
        text = re.sub(r"[/\\]+", "/", path.read_text(encoding="utf-8")).casefold()
        assert not any(root in text for root in roots), f"Local path in {path.relative_to(REPO_ROOT)}"
