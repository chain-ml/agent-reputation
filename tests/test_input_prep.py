"""Tests for input_prep — staging dir creation, tools.json generation."""

from __future__ import annotations

import json

import pytest

from agent_rep.scanners.input_prep import (
    _extract_mcp_tools_from_python,
    _extract_tools_from_skill_md,
    _prepare_cisco_mcp,
    _prepare_mcphound,
    _resolve_skills_sh_skill_dir,
    prepare_for_scanner,
)


class TestPassthroughScanners:
    @pytest.mark.asyncio
    async def test_aguara_passthrough(self, tmp_path):
        result = await prepare_for_scanner("aguara", tmp_path, "test-skill")
        assert result == tmp_path

    @pytest.mark.asyncio
    async def test_cisco_skill_with_skill_md(self, tmp_path):
        (tmp_path / "SKILL.md").write_text("---\nname: test\n---\n# Test")
        result = await prepare_for_scanner("cisco-skill", tmp_path, "test-skill")
        assert result == tmp_path

    @pytest.mark.asyncio
    async def test_cisco_skill_without_skill_md(self, tmp_path):
        result = await prepare_for_scanner("cisco-skill", tmp_path, "test-skill")
        assert result is None

    @pytest.mark.asyncio
    async def test_cisco_skill_resolves_skills_sh_subdir(self, tmp_path):
        skill_subdir = tmp_path / "skills" / "seo"
        skill_subdir.mkdir(parents=True)
        (skill_subdir / "SKILL.md").write_text("---\nname: seo\n---\n# SEO")

        result = await prepare_for_scanner(
            "cisco-skill",
            tmp_path,
            "skills_sh:addyosmani/web-quality-skills/seo",
        )
        assert result == skill_subdir

    @pytest.mark.asyncio
    async def test_snyk_passthrough(self, tmp_path):
        result = await prepare_for_scanner("snyk", tmp_path, "test-skill")
        assert result == tmp_path


class TestCiscoMcpPrep:
    def test_existing_tools_json(self, tmp_path):
        tools_data = {"tools": [{"name": "test_tool"}]}
        (tmp_path / "tools.json").write_text(json.dumps(tools_data))

        staging = _prepare_cisco_mcp(tmp_path, "test-skill")
        assert staging != tmp_path
        assert (staging / "tools.json").exists()

        loaded = json.loads((staging / "tools.json").read_text())
        assert loaded == tools_data

    def test_extract_from_python(self, tmp_path):
        py_code = '''
import mcp

server = mcp.Server()

@server.tool()
async def get_weather(city: str, units: str = "celsius"):
    """Get the current weather for a city."""
    return {"temp": 20}
'''
        (tmp_path / "tool.py").write_text(py_code)

        staging = _prepare_cisco_mcp(tmp_path, "test-skill")
        assert staging != tmp_path
        tools = json.loads((staging / "tools.json").read_text())
        assert len(tools["tools"]) == 1
        assert tools["tools"][0]["name"] == "get_weather"

    def test_no_tools_returns_none(self, tmp_path):
        # Empty dir, no tools.json, no Python files
        result = _prepare_cisco_mcp(tmp_path, "test-skill")
        assert result is None

    def test_cisco_mcp_resolves_skills_sh_subdir(self, tmp_path):
        skill_subdir = tmp_path / "skills" / "skill-a"
        skill_subdir.mkdir(parents=True)
        (skill_subdir / "SKILL.md").write_text("---\nname: skill-a\n---\n## Tool: demo")

        staging = _prepare_cisco_mcp(
            _resolve_skills_sh_skill_dir(
                tmp_path,
                "skills_sh:org/repo/skill-a",
            ),
            "skills_sh:org/repo/skill-a",
        )
        assert staging is not None
        assert (staging / "tools.json").exists()


class TestMcpHoundPrep:
    def test_generates_config(self, tmp_path):
        staging = _prepare_mcphound(
            tmp_path, "test-skill", mcp_servers=["@example/server-a", "@example/server-b"]
        )
        assert staging != tmp_path
        config = json.loads((staging / "mcp-config.json").read_text())
        assert "mcpServers" in config
        assert "@example/server-a" in config["mcpServers"]
        assert config["mcpServers"]["@example/server-a"]["command"] == "npx"
        assert config["mcpServers"]["@example/server-a"]["args"] == ["-y", "@example/server-a"]

    def test_no_servers_returns_none(self, tmp_path):
        result = _prepare_mcphound(tmp_path, "test-skill", mcp_servers=[])
        assert result is None

    def test_none_servers_returns_none(self, tmp_path):
        result = _prepare_mcphound(tmp_path, "test-skill", mcp_servers=None)
        assert result is None

    def test_no_servers_but_existing_config(self, tmp_path):
        """If mcp-config.json already exists in skill_dir, use it."""
        config = {"mcpServers": {"test-server": {"command": "npx", "args": ["-y", "test-server"]}}}
        (tmp_path / "mcp-config.json").write_text(json.dumps(config))
        result = _prepare_mcphound(tmp_path, "test-skill", mcp_servers=[])
        assert result == tmp_path


class TestExtractMcpToolsFromPython:
    def test_extracts_decorated_tools(self, tmp_path):
        code = '''
@server.tool()
def search(query: str):
    """Search for items."""
    pass

@server.tool()
async def fetch_data(url: str, timeout: int = 30):
    """Fetch data from URL."""
    pass
'''
        (tmp_path / "server.py").write_text(code)
        tools = _extract_mcp_tools_from_python(tmp_path)
        assert tools is not None
        assert len(tools) == 2
        names = [t["name"] for t in tools]
        assert "search" in names
        assert "fetch_data" in names

    def test_no_python_files(self, tmp_path):
        result = _extract_mcp_tools_from_python(tmp_path)
        assert result is None

    def test_no_tool_decorators(self, tmp_path):
        (tmp_path / "app.py").write_text("def hello(): pass")
        result = _extract_mcp_tools_from_python(tmp_path)
        assert result is None


class TestExtractToolsFromSkillMd:
    def test_extracts_tool_headers(self, tmp_path):
        md = """---
name: test
---

# My Skill

## Tool: get_weather
Gets weather data.

## Tool: search_docs
Searches documentation.

## Installation
How to install.
"""
        (tmp_path / "SKILL.md").write_text(md)
        tools = _extract_tools_from_skill_md(tmp_path)
        assert tools is not None
        names = [t["name"] for t in tools]
        assert "get_weather" in names
        assert "search_docs" in names
        assert "Installation" not in names  # filtered out

    def test_no_skill_md(self, tmp_path):
        result = _extract_tools_from_skill_md(tmp_path)
        assert result is None
