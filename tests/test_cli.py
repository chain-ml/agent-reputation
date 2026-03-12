"""Tests for CLI commands.

These tests mock the database to avoid requiring a running Postgres instance.
"""

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch, MagicMock
from datetime import datetime

import pytest
from click.testing import CliRunner

from agent_rep.cli import main


@pytest.fixture
def runner():
    return CliRunner()


@pytest.fixture
def mock_pool():
    """Mock asyncpg pool and connection."""
    mock_conn = AsyncMock()

    @asynccontextmanager
    async def acquire():
        yield mock_conn

    mock_pool_obj = AsyncMock()
    mock_pool_obj.acquire = acquire
    mock_pool_obj.close = AsyncMock()

    # get_pool is async, so wrap in a coroutine
    async def get_pool_coro():
        return mock_pool_obj

    return get_pool_coro, mock_conn


class TestCheckCommand:
    def test_check_no_results(self, runner, mock_pool):
        get_pool_coro, conn = mock_pool
        conn.fetch.return_value = []
        conn.fetchrow.return_value = None

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro):
            result = runner.invoke(main, ["check", "test-skill"])

        assert result.exit_code == 0
        assert "No scan results" in result.output

    def test_check_with_results(self, runner, mock_pool):
        get_pool_coro, conn = mock_pool
        conn.fetch.return_value = [
            {
                "scanner_name": "aguara",
                "risk_layer": "L3_orchestration",
                "risk_level": "HIGH",
                "findings_count": 2,
                "scan_timestamp": datetime(2026, 3, 1, 12, 0),
                "findings": "[]",
            }
        ]

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), \
             patch("agent_rep.report.evidence_chains.build_evidence_chain", return_value=None):
            result = runner.invoke(main, ["check", "test-skill"])

        assert result.exit_code == 0
        assert "aguara" in result.output


class TestSourcesCommand:
    def test_sources_empty(self, runner, mock_pool):
        get_pool_coro, conn = mock_pool
        conn.fetch.return_value = []

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro):
            result = runner.invoke(main, ["sources"])

        assert result.exit_code == 0
        assert "No data sources" in result.output

    def test_sources_with_data(self, runner, mock_pool):
        get_pool_coro, conn = mock_pool
        conn.fetch.return_value = [
            {
                "id": "skills_sh_snyk",
                "source_type": "public_api",
                "status": "available",
                "skills_covered": 150,
                "last_checked": datetime(2026, 3, 1, 12, 0),
                "notes": "Rate limited to 100/day",
            }
        ]

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro):
            result = runner.invoke(main, ["sources"])

        assert result.exit_code == 0
        assert "skills_sh" in result.output


class TestExportCommand:
    def test_export_csv(self, runner, mock_pool, tmp_path):
        get_pool_coro, conn = mock_pool
        output = tmp_path / "export.csv"

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), \
             patch("agent_rep.report.dataset_export.export_dataset", return_value=42):
            result = runner.invoke(main, ["export", str(output)])

        assert result.exit_code == 0
        assert "42 rows" in result.output


class TestStatsCommand:
    def test_stats(self, runner, mock_pool):
        get_pool_coro, conn = mock_pool

        from agent_rep.report.blog_stats import DatasetStats

        mock_stats = DatasetStats(
            total_skills=100,
            skills_by_registry={"clawhub": 60, "skills_sh": 40},
            skills_with_ground_truth=25,
            ground_truth_breakdown={"MALICIOUS": 10, "SAFE": 15},
            total_scans=500,
            scanners_used=["aguara", "cisco-skill-scanner"],
            scanner_coverage={"aguara": 80, "cisco-skill-scanner": 70},
        )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), \
             patch("agent_rep.report.blog_stats.compute_stats", return_value=mock_stats):
            result = runner.invoke(main, ["stats"])

        assert result.exit_code == 0
        assert "100" in result.output
