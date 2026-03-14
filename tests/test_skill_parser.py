"""Tests for skill_parser — frontmatter parsing using existing fixture."""

from __future__ import annotations

from pathlib import Path

from agent_rep.scanners.skill_parser import (
    _parse_frontmatter,
    extract_mcp_servers,
    parse_skill_md,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestParseFrontmatter:
    def test_valid_frontmatter(self):
        text = "---\nname: test\nversion: '1.0'\n---\n\n# Body"
        result = _parse_frontmatter(text)
        assert result == {"name": "test", "version": "1.0"}

    def test_no_frontmatter(self):
        result = _parse_frontmatter("# Just a heading\nSome text")
        assert result is None

    def test_no_closing_delimiter(self):
        result = _parse_frontmatter("---\nname: test\n# No closing")
        assert result is None

    def test_empty_frontmatter(self):
        result = _parse_frontmatter("---\n---\nBody")
        assert result == {}

    def test_with_mcp_servers(self):
        text = "---\nname: test\nmcp_servers:\n  - server-a\n  - server-b\n---\n"
        result = _parse_frontmatter(text)
        assert result["mcp_servers"] == ["server-a", "server-b"]


class TestParseSkillMd:
    def test_existing_fixture(self):
        """Parse the test-skill-vulnerable fixture."""
        meta = parse_skill_md(FIXTURES_DIR / "test-skill-vulnerable")
        assert meta is not None
        assert meta.name == "vulnerable-weather-tool"
        assert meta.version == "1.0.0"
        assert meta.description == (
            "A weather lookup tool with intentional vulnerabilities for testing"
        )
        assert meta.author == "test-author"
        assert meta.mcp_servers == []

    def test_no_skill_md(self, tmp_path):
        result = parse_skill_md(tmp_path)
        assert result is None

    def test_skill_md_no_frontmatter(self, tmp_path):
        (tmp_path / "SKILL.md").write_text("# Just a title\nNo frontmatter here.")
        result = parse_skill_md(tmp_path)
        assert result is not None
        assert result.name is None
        assert result.mcp_servers == []

    def test_mcp_servers_list(self, tmp_path):
        # YAML requires quoting values starting with @
        content = (
            '---\nname: mcp-test\nmcp_servers:\n'
            '  - "@modelcontextprotocol/server-github"\n'
            '  - "@example/mcp-tools"\n---\n'
        )
        (tmp_path / "SKILL.md").write_text(content)
        meta = parse_skill_md(tmp_path)
        assert meta is not None
        assert meta.mcp_servers == [
            "@modelcontextprotocol/server-github",
            "@example/mcp-tools",
        ]

    def test_mcp_servers_single_string(self, tmp_path):
        content = "---\nname: single\nmcp_servers: my-server\n---\n"
        (tmp_path / "SKILL.md").write_text(content)
        meta = parse_skill_md(tmp_path)
        assert meta.mcp_servers == ["my-server"]


class TestExtractMcpServers:
    def test_returns_empty_when_no_file(self, tmp_path):
        assert extract_mcp_servers(tmp_path) == []

    def test_returns_servers(self, tmp_path):
        content = "---\nmcp_servers:\n  - server-a\n---\n"
        (tmp_path / "SKILL.md").write_text(content)
        assert extract_mcp_servers(tmp_path) == ["server-a"]
