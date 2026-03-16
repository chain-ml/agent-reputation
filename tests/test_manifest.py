"""Tests for manifest builder — mock DB queries."""

from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

import pytest

from agent_rep.scanners.manifest import build_manifest


@pytest.fixture
def mock_pool():
    """Mock asyncpg pool with acquire context manager."""
    mock_conn = AsyncMock()

    @asynccontextmanager
    async def acquire():
        yield mock_conn

    mock_pool_obj = AsyncMock()
    mock_pool_obj.acquire = acquire
    return mock_pool_obj, mock_conn


class TestBuildManifest:
    @pytest.mark.asyncio
    async def test_returns_entries(self, mock_pool):
        pool, conn = mock_pool
        rows = [
            {
                "id": "clawhub:weather@1.0",
                "source_url": "https://github.com/org/weather",
                "mcp_server_refs": None,
            },
            {
                "id": "skills_sh:tools@2.0",
                "source_url": "https://github.com/org/tools",
                "mcp_server_refs": ["server-a"],
            },
        ]

        with patch("agent_rep.scanners.manifest.query_scannable_skills", return_value=rows):
            entries = await build_manifest(pool, "aguara", max_age_days=7)

        assert len(entries) == 2
        assert entries[0].skill_id == "clawhub:weather@1.0"
        assert entries[0].source_url == "https://github.com/org/weather"
        assert entries[0].mcp_servers is None
        assert entries[1].mcp_servers == ["server-a"]

    @pytest.mark.asyncio
    async def test_empty_manifest(self, mock_pool):
        pool, conn = mock_pool

        with patch("agent_rep.scanners.manifest.query_scannable_skills", return_value=[]):
            entries = await build_manifest(pool, "aguara")

        assert entries == []

    @pytest.mark.asyncio
    async def test_passes_options(self, mock_pool):
        pool, conn = mock_pool

        with patch(
            "agent_rep.scanners.manifest.query_scannable_skills", return_value=[]
        ) as mock_query:
            await build_manifest(
                pool, "snyk", max_age_days=14, limit=10, registry="clawhub"
            )

        mock_query.assert_called_once()
        call_kwargs = mock_query.call_args
        assert call_kwargs.kwargs["max_age_days"] == 14
        assert call_kwargs.kwargs["limit"] == 10
        assert call_kwargs.kwargs["registry"] == "clawhub"

    @pytest.mark.asyncio
    async def test_empty_mcp_refs_preserved_as_empty_list(self, mock_pool):
        """Empty [] from DB should stay [] (not collapse to None)."""
        pool, conn = mock_pool
        rows = [
            {
                "id": "clawhub:no-servers@1.0",
                "source_url": "https://clawhub.ai/skills/no-servers",
                "mcp_server_refs": [],
            },
        ]

        with patch("agent_rep.scanners.manifest.query_scannable_skills", return_value=rows):
            entries = await build_manifest(pool, "mcphound")

        assert entries[0].mcp_servers == []
