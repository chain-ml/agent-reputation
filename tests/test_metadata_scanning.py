"""Tests for metadata-only scanning path (no source clone needed)."""

from __future__ import annotations

from dataclasses import dataclass, field

from agent_rep.cli import _METADATA_ONLY_SCANNERS, _infer_mcp_servers, _is_git_url


@dataclass
class FakeEntry:
    skill_id: str
    source_url: str
    mcp_servers: list[str] | None = field(default=None)


class TestInferMcpServers:
    """Test _infer_mcp_servers for deriving server names from skill metadata."""

    def test_returns_existing_servers(self):
        entry = FakeEntry(
            skill_id="clawhub:foo@1.0",
            source_url="https://clawhub.ai/skills/foo",
            mcp_servers=["@bar/server"],
        )
        assert _infer_mcp_servers(entry) == ["@bar/server"]

    def test_infers_from_clawhub_skill_id(self):
        entry = FakeEntry(
            skill_id="clawhub:ai-agent-helper@1.0.0",
            source_url="https://clawhub.ai/skills/ai-agent-helper",
        )
        result = _infer_mcp_servers(entry)
        assert result == ["ai-agent-helper"]

    def test_infers_clawhub_no_version(self):
        entry = FakeEntry(
            skill_id="clawhub:some-tool",
            source_url="https://clawhub.ai/skills/some-tool",
        )
        result = _infer_mcp_servers(entry)
        assert result == ["some-tool"]

    def test_returns_none_for_non_clawhub(self):
        entry = FakeEntry(
            skill_id="smithery:some-tool@1.0",
            source_url="https://github.com/org/repo",
        )
        assert _infer_mcp_servers(entry) is None

    def test_returns_none_for_empty_name(self):
        entry = FakeEntry(
            skill_id="clawhub:@1.0",
            source_url="https://clawhub.ai/skills/",
        )
        assert _infer_mcp_servers(entry) is None

    def test_respects_empty_list_as_no_servers(self):
        """Empty [] means 'checked, no servers found' — do not infer."""
        entry = FakeEntry(
            skill_id="clawhub:ai-agent-helper@1.0.0",
            source_url="https://clawhub.ai/skills/ai-agent-helper",
            mcp_servers=[],
        )
        assert _infer_mcp_servers(entry) is None

    def test_none_means_never_checked(self):
        """None means 'never checked' — inference is allowed."""
        entry = FakeEntry(
            skill_id="clawhub:ai-agent-helper@1.0.0",
            source_url="https://clawhub.ai/skills/ai-agent-helper",
            mcp_servers=None,
        )
        assert _infer_mcp_servers(entry) == ["ai-agent-helper"]


class TestMetadataOnlyScanners:
    """Verify metadata-only scanner set is correct."""

    def test_mcphound_is_metadata_only(self):
        assert "mcphound" in _METADATA_ONLY_SCANNERS

    def test_source_scanners_not_metadata_only(self):
        for name in ("aguara", "cisco-skill", "snyk", "cisco-mcp"):
            assert name not in _METADATA_ONLY_SCANNERS


class TestNonGitUrlsMetadataPath:
    """Verify that non-git ClawHub URLs are handled by metadata scanners."""

    def test_clawhub_url_is_not_git(self):
        assert not _is_git_url("https://clawhub.ai/skills/ai-agent-helper")

    def test_github_url_is_git(self):
        assert _is_git_url("https://github.com/org/repo")

    def test_clawhub_skill_gets_inferred_servers(self):
        """End-to-end: ClawHub skill with non-git URL gets MCP servers inferred."""
        entry = FakeEntry(
            skill_id="clawhub:proactive-agent@3.1.0",
            source_url="https://clawhub.ai/skills/proactive-agent",
        )
        # Not a git URL, so source fetch would skip it
        assert not _is_git_url(entry.source_url)
        # But we can infer MCP servers for metadata-only scanning
        servers = _infer_mcp_servers(entry)
        assert servers == ["proactive-agent"]
