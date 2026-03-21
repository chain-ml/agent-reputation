"""Tests for npm-based source URL resolution."""

from __future__ import annotations

from dataclasses import dataclass, field
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from agent_rep.scanners.url_resolver import (
    _extract_git_url,
    resolve_npm_repo,
    resolve_source_urls,
)


class TestExtractGitUrl:
    """Test _extract_git_url for various npm repository formats."""

    def test_none(self):
        assert _extract_git_url(None) is None

    def test_dict_with_git_plus_https(self):
        repo = {"type": "git", "url": "git+https://github.com/org/repo.git"}
        assert _extract_git_url(repo) == "https://github.com/org/repo"

    def test_dict_with_plain_https(self):
        repo = {"type": "git", "url": "https://github.com/org/repo"}
        assert _extract_git_url(repo) == "https://github.com/org/repo"

    def test_string_github_shorthand(self):
        assert _extract_git_url("github:org/repo") == "https://github.com/org/repo"

    def test_string_https_url(self):
        assert _extract_git_url("https://github.com/org/repo") == "https://github.com/org/repo"

    def test_ssh_url(self):
        assert _extract_git_url("git@github.com:org/repo") == "https://github.com/org/repo"

    def test_ssh_protocol_url(self):
        result = _extract_git_url("ssh://git@github.com/org/repo")
        assert result == "https://github.com/org/repo"

    def test_gitlab_url(self):
        repo = {"type": "git", "url": "https://gitlab.com/org/repo.git"}
        assert _extract_git_url(repo) == "https://gitlab.com/org/repo"

    def test_non_github_url_returns_none(self):
        assert _extract_git_url("https://example.com/repo") is None

    def test_empty_string(self):
        assert _extract_git_url("") is None

    def test_dict_empty_url(self):
        assert _extract_git_url({"type": "git", "url": ""}) is None


class TestResolveNpmRepo:
    """Test resolve_npm_repo with mocked HTTP responses."""

    @pytest.mark.asyncio
    async def test_success(self):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "repository": {
                "type": "git",
                "url": "git+https://github.com/modelcontextprotocol/server-github.git",
            }
        }

        mock_client = AsyncMock()
        mock_client.get.return_value = mock_response

        result = await resolve_npm_repo(
            "@modelcontextprotocol/server-github", client=mock_client
        )
        assert result == "https://github.com/modelcontextprotocol/server-github"

    @pytest.mark.asyncio
    async def test_not_found(self):
        mock_response = MagicMock()
        mock_response.status_code = 404

        mock_client = AsyncMock()
        mock_client.get.return_value = mock_response

        result = await resolve_npm_repo("nonexistent-package", client=mock_client)
        assert result is None

    @pytest.mark.asyncio
    async def test_no_repository_field(self):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"name": "some-package"}

        mock_client = AsyncMock()
        mock_client.get.return_value = mock_response

        result = await resolve_npm_repo("some-package", client=mock_client)
        assert result is None


@dataclass
class FakeEntry:
    skill_id: str
    source_url: str
    mcp_servers: list[str] | None = field(default=None)
    developer_github: str | None = None


class TestResolveSourceUrls:
    """Test batch URL resolution."""

    @pytest.mark.asyncio
    async def test_resolves_clawhub_entries(self):
        entries = [
            FakeEntry(
                skill_id="clawhub:ai-agent-helper@1.0.0",
                source_url="https://clawhub.ai/skills/ai-agent-helper",
            ),
            FakeEntry(
                skill_id="clawhub:proactive-agent@3.1.0",
                source_url="https://clawhub.ai/skills/proactive-agent",
            ),
        ]

        async def mock_get(url):
            resp = MagicMock()
            resp.status_code = 200
            if "ai-agent-helper" in url:
                resp.json.return_value = {
                    "repository": {"url": "git+https://github.com/org/ai-agent-helper.git"}
                }
            else:
                # proactive-agent not found on npm
                resp.status_code = 404
            return resp

        with patch("agent_rep.scanners.url_resolver.httpx.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.get.side_effect = mock_get
            mock_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_cls.return_value.__aexit__ = AsyncMock(return_value=False)

            resolved = await resolve_source_urls(entries)

        assert "clawhub:ai-agent-helper@1.0.0" in resolved
        assert resolved["clawhub:ai-agent-helper@1.0.0"] == "https://github.com/org/ai-agent-helper"
        assert "clawhub:proactive-agent@3.1.0" not in resolved

    @pytest.mark.asyncio
    async def test_ignores_non_clawhub(self):
        entries = [
            FakeEntry(
                skill_id="smithery:some-tool@1.0",
                source_url="https://smithery.ai/tools/some-tool",
            ),
        ]

        with patch("agent_rep.scanners.url_resolver.httpx.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_cls.return_value.__aexit__ = AsyncMock(return_value=False)

            resolved = await resolve_source_urls(entries)

        assert resolved == {}
        mock_client.get.assert_not_called()

    @pytest.mark.asyncio
    async def test_falls_back_to_github_owner_repo_for_clawhub(self):
        entries = [
            FakeEntry(
                skill_id="clawhub:agent-autonomy-kit@1.0.0",
                source_url="https://clawhub.ai/skills/agent-autonomy-kit",
                developer_github="octocat",
            ),
        ]

        async def mock_get(url, **kwargs):
            resp = MagicMock()
            if "registry.npmjs.org" in url:
                resp.status_code = 404
                return resp
            if url == "https://api.github.com/repos/octocat/agent-autonomy-kit":
                resp.status_code = 200
                resp.json.return_value = {"full_name": "octocat/agent-autonomy-kit"}
                return resp
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("agent_rep.scanners.url_resolver.httpx.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.get.side_effect = mock_get
            mock_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_cls.return_value.__aexit__ = AsyncMock(return_value=False)

            resolved = await resolve_source_urls(entries)

        assert resolved == {
            "clawhub:agent-autonomy-kit@1.0.0": "https://github.com/octocat/agent-autonomy-kit"
        }

    @pytest.mark.asyncio
    async def test_falls_back_to_github_owner_search_for_clawhub(self):
        entries = [
            FakeEntry(
                skill_id="clawhub:session-logs@1.0.0",
                source_url="https://clawhub.ai/skills/session-logs",
                developer_github="octocat",
            ),
        ]

        async def mock_get(url, **kwargs):
            resp = MagicMock()
            if "registry.npmjs.org" in url:
                resp.status_code = 404
                return resp
            if url == "https://api.github.com/repos/octocat/session-logs":
                resp.status_code = 404
                return resp
            if url == "https://api.github.com/search/repositories":
                resp.status_code = 200
                resp.json.return_value = {
                    "items": [
                        {"full_name": "octocat/session-logs-app"},
                        {"full_name": "octocat/completely-different"},
                    ]
                }
                return resp
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("agent_rep.scanners.url_resolver.httpx.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.get.side_effect = mock_get
            mock_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_cls.return_value.__aexit__ = AsyncMock(return_value=False)

            resolved = await resolve_source_urls(entries)

        assert resolved == {
            "clawhub:session-logs@1.0.0": "https://github.com/octocat/session-logs-app"
        }

    @pytest.mark.asyncio
    async def test_rejects_low_confidence_github_owner_search_matches(self):
        entries = [
            FakeEntry(
                skill_id="clawhub:memory-hygiene@1.0.0",
                source_url="https://clawhub.ai/skills/memory-hygiene",
                developer_github="octocat",
            ),
        ]

        async def mock_get(url, **kwargs):
            resp = MagicMock()
            if "registry.npmjs.org" in url:
                resp.status_code = 404
                return resp
            if url == "https://api.github.com/repos/octocat/memory-hygiene":
                resp.status_code = 404
                return resp
            if url == "https://api.github.com/search/repositories":
                resp.status_code = 200
                resp.json.return_value = {
                    "items": [
                        {"full_name": "octocat/openclaw-skills-security"},
                    ]
                }
                return resp
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("agent_rep.scanners.url_resolver.httpx.AsyncClient") as mock_cls:
            mock_client = AsyncMock()
            mock_client.get.side_effect = mock_get
            mock_cls.return_value.__aenter__ = AsyncMock(return_value=mock_client)
            mock_cls.return_value.__aexit__ = AsyncMock(return_value=False)

            resolved = await resolve_source_urls(entries)

        assert resolved == {}

    @pytest.mark.asyncio
    async def test_empty_entries(self):
        resolved = await resolve_source_urls([])
        assert resolved == {}
