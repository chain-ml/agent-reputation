"""Tests for CLI commands.

These tests mock the database to avoid requiring a running Postgres instance.
"""

from contextlib import asynccontextmanager
from datetime import datetime
from unittest.mock import AsyncMock, patch

import pytest
from click.testing import CliRunner

from agent_rep.analysis.experiment import Week2ExperimentReport
from agent_rep.analysis.metrics import BinaryMetrics
from agent_rep.cli import main
from agent_rep.ingest.base import DataSourceCheck, DataSourceStatus, DataSourceType
from agent_rep.ingest.service import PublicIngestResult, SourceProbeResult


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


class TestIngestPublicCommand:
    def test_ingest_public(self, runner, mock_pool):
        get_pool_coro, conn = mock_pool
        ingest_result = PublicIngestResult(
            sources_loaded=2,
            source_ids=["koi_security_clawdex", "github_profiles"],
            skills_upserted=10,
            scans_inserted=4,
            github_profiles_applied=3,
            failed_source_ids=[],
        )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.service.ingest_public_sources",
            return_value=ingest_result,
        ):
            result = runner.invoke(
                main,
                ["ingest-public", "--koi", "koi.json", "--github-profiles", "github.json"],
            )

        assert result.exit_code == 0
        assert "Loaded 2 source(s)" in result.output


class TestProbeSourcesCommand:
    def test_probe_sources(self, runner, mock_pool):
        get_pool_coro, conn = mock_pool
        probe_result = SourceProbeResult(
            checks=[
                DataSourceCheck(
                    source_id="koi_security_clawdex",
                    source_type=DataSourceType.PUBLIC_API,
                    status=DataSourceStatus.AVAILABLE,
                    skills_covered=824,
                    notes="ok",
                )
            ]
        )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.service.probe_sources",
            return_value=probe_result,
        ):
            result = runner.invoke(main, ["probe-sources", "--koi-url", "https://example.test"])

        assert result.exit_code == 0
        assert "Day 0 Source Probe" in result.output
        assert "koi_security_clawdex" in result.output


class TestIngestPublicApiCommand:
    def test_ingest_public_api(self, runner, mock_pool):
        get_pool_coro, conn = mock_pool
        ingest_result = PublicIngestResult(
            sources_loaded=1,
            source_ids=["koi_security_clawdex"],
            skills_upserted=10,
            scans_inserted=0,
            github_profiles_applied=0,
            failed_source_ids=[],
        )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.service.ingest_public_api_sources",
            return_value=ingest_result,
        ):
            result = runner.invoke(main, ["ingest-public-api", "--koi-url", "https://example.test"])

        assert result.exit_code == 0
        assert "Fetched 1 API source(s)" in result.output


class TestWeek2ReportCommand:
    def test_week2_report(self, runner, mock_pool, tmp_path):
        get_pool_coro, conn = mock_pool
        report = Week2ExperimentReport(
            skill_count=2,
            malicious_count=1,
            safe_count=1,
            aggregated_metrics=BinaryMetrics(
                recall=1.0,
                precision=1.0,
                false_positive_rate=0.0,
                accuracy=1.0,
                f1_score=1.0,
                true_positives=1,
                false_positives=0,
                true_negatives=1,
                false_negatives=0,
            ),
            aggregated_recall_ci=(0.2, 1.0),
            aggregated_fpr_ci=(0.0, 0.8),
            scanner_metrics={},
            best_single_scanner=None,
            best_single_scanner_metrics=None,
            aggregation_f1_lift=None,
            layer_f1_scores={},
            assessment_by_skill={},
        )
        output = tmp_path / "week2.txt"

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.analysis.experiment.run_week2_experiment_from_db",
            return_value=report,
        ), patch(
            "agent_rep.analysis.experiment.render_week2_report",
            return_value="skills=2 malicious=1 safe=1",
        ):
            result = runner.invoke(
                main,
                ["week2-report", "--holdout-only", "--output", str(output)],
            )

        assert result.exit_code == 0
        assert output.read_text().strip() == "skills=2 malicious=1 safe=1"
        assert "Wrote Week 2 report" in result.output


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
