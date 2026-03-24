"""Tests for CLI commands.

These tests mock the database to avoid requiring a running Postgres instance.
"""

import json
from contextlib import asynccontextmanager
from datetime import datetime
from unittest.mock import AsyncMock, patch

import pytest
from click.testing import CliRunner

from agent_rep.analysis.experiment import Week2ExperimentReport
from agent_rep.analysis.metrics import BinaryMetrics
from agent_rep.cli import _is_fetchable_source_url, _normalize_git_source_url, main
from agent_rep.ingest.base import DataSourceCheck, DataSourceStatus, DataSourceType
from agent_rep.ingest.repository import (
    HoldoutCandidate,
    HoldoutReviewPackage,
    HoldoutStatus,
    ReviewedSkillAnalysisEntry,
    SkillsShSignalReport,
    SkillsShSignalReportRow,
    SuspiciousClawHubCandidate,
    SuspiciousSkillsShCandidate,
)
from agent_rep.ingest.service import (
    ClawHubOwnerEnhancementResult,
    GitHubRepoIngestResult,
    HostedScanIngestResult,
    PublicIngestResult,
    SourceProbeResult,
)
from agent_rep.models import RiskLayer, ScanResult, Severity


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


def test_normalize_git_source_url_handles_repo_subpaths() -> None:
    assert (
        _normalize_git_source_url("https://github.com/octocat/hello-world/tree/main/skills/foo")
        == "https://github.com/octocat/hello-world"
    )
    assert (
        _normalize_git_source_url("https://skills.sh/vercel-labs/agent-browser/agent-browser")
        == "https://github.com/vercel-labs/agent-browser"
    )


def test_is_fetchable_source_url_accepts_clawhub_skill_pages() -> None:
    assert _is_fetchable_source_url("https://clawhub.ai/skills/openclaw-skill-vetter")
    assert not _is_fetchable_source_url("https://github.com/openclaw/clawhub")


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

    def test_ingest_github_profiles(self, runner, mock_pool):
        get_pool_coro, _ = mock_pool
        ingest_result = PublicIngestResult(
            sources_loaded=1,
            source_ids=["github_profiles"],
            skills_upserted=0,
            scans_inserted=0,
            github_profiles_applied=8,
            failed_source_ids=[],
        )

        with patch.dict("os.environ", {"GITHUB_TOKEN": "secret"}, clear=False), patch(
            "agent_rep.cli.get_pool",
            side_effect=get_pool_coro,
        ), patch(
            "agent_rep.ingest.service.ingest_github_profiles_for_skills",
            return_value=ingest_result,
        ):
            result = runner.invoke(main, ["ingest-github-profiles", "--registry", "clawhub"])

        assert result.exit_code == 0
        assert "Fetched 1 GitHub source" in result.output
        assert "8 GitHub profile updates" in result.output

    def test_ingest_github_repos(self, runner, mock_pool):
        get_pool_coro, _ = mock_pool
        ingest_result = GitHubRepoIngestResult(
            repos_requested=12,
            repos_updated=10,
        )

        with patch.dict("os.environ", {"GITHUB_TOKEN": "secret"}, clear=False), patch(
            "agent_rep.cli.get_pool",
            side_effect=get_pool_coro,
        ), patch(
            "agent_rep.ingest.service.ingest_github_repositories_for_skills",
            return_value=ingest_result,
        ):
            result = runner.invoke(main, ["ingest-github-repos", "--registry", "skills_sh"])

        assert result.exit_code == 0
        assert "10/12 repositories updated" in result.output

    def test_ingest_skills_sh_pages(self, runner, mock_pool):
        get_pool_coro, _ = mock_pool
        ingest_result = HostedScanIngestResult(
            source_id="skills_sh_snyk_pages",
            targets_selected=10,
            scans_inserted=8,
            skipped=1,
            failed=1,
        )

        with patch(
            "agent_rep.cli.get_pool",
            side_effect=get_pool_coro,
        ), patch(
            "agent_rep.ingest.service.ingest_skills_sh_partner_pages",
            return_value=ingest_result,
        ):
            result = runner.invoke(main, ["ingest-skills-sh-pages", "--provider", "snyk"])

        assert result.exit_code == 0
        assert "8 scan(s) inserted" in result.output

    def test_ingest_aguara_watch(self, runner, mock_pool):
        get_pool_coro, _ = mock_pool
        ingest_result = HostedScanIngestResult(
            source_id="aguara_watch_pages",
            targets_selected=10,
            scans_inserted=9,
            skipped=1,
            failed=0,
        )

        with patch(
            "agent_rep.cli.get_pool",
            side_effect=get_pool_coro,
        ), patch(
            "agent_rep.ingest.service.ingest_aguara_watch_pages",
            return_value=ingest_result,
        ):
            result = runner.invoke(main, ["ingest-aguara-watch", "--registry", "skills_sh"])

        assert result.exit_code == 0
        assert "9 scan(s) inserted" in result.output

    def test_ingest_clawsecure_registry(self, runner, mock_pool):
        get_pool_coro, _ = mock_pool
        ingest_result = HostedScanIngestResult(
            source_id="clawsecure_registry",
            targets_selected=10,
            scans_inserted=7,
            skipped=3,
            failed=0,
        )

        with patch(
            "agent_rep.cli.get_pool",
            side_effect=get_pool_coro,
        ), patch(
            "agent_rep.ingest.service.ingest_clawsecure_registry_matches",
            return_value=ingest_result,
        ):
            result = runner.invoke(main, ["ingest-clawsecure-registry", "--limit", "10"])

        assert result.exit_code == 0
        assert "7 scan(s) inserted" in result.output

    def test_enhance_clawhub_owners(self, runner, mock_pool):
        get_pool_coro, _ = mock_pool
        result_obj = ClawHubOwnerEnhancementResult(
            candidates_selected=25,
            owners_cached=18,
            owners_applied=18,
        )

        with patch.dict(
            "os.environ",
            {"CLAWHUB_URL": "https://clawhub.ai/api/v1/skills"},
            clear=False,
        ), patch(
            "agent_rep.cli.get_pool",
            side_effect=get_pool_coro,
        ), patch(
            "agent_rep.ingest.service.enhance_clawhub_owners",
            return_value=result_obj,
        ):
            result = runner.invoke(main, ["enhance-clawhub-owners", "--top-n", "25"])

        assert result.exit_code == 0
        assert "18/25 cached" in result.output

    def test_scan_emerging_dry_run_resolves_skills_sh_sources(
        self,
        runner,
        mock_pool,
        tmp_path,
    ):
        get_pool_coro, conn = mock_pool
        conn.fetchval.return_value = None
        output = tmp_path / "emerging-manifest.json"
        candidates = [
            SuspiciousSkillsShCandidate(
                skill_id="skills_sh:vercel-labs/agent-browser/agent-browser",
                source_url="https://skills.sh/vercel-labs/agent-browser/agent-browser",
                developer_github="vercel-labs",
                github_owner_type="Organization",
                dev_github_account_age_days=1000,
                dev_github_public_repos=100,
                dev_github_contributions_last_year=None,
                dev_github_org_members=10,
                repo_stars=123,
                repo_forks=4,
                repo_archived=False,
                scan_count=3,
                scanner_count=3,
                scanners=["skills_sh_gen", "skills_sh_socket", "skills_sh_snyk"],
                scanner_scores={
                    "skills_sh_gen": 0.98,
                    "skills_sh_socket": 0.97,
                    "skills_sh_snyk": 0.96,
                },
                scanner_risk_levels={
                    "skills_sh_gen": "CRITICAL",
                    "skills_sh_socket": "CRITICAL",
                    "skills_sh_snyk": "CRITICAL",
                },
                max_risk_level="CRITICAL",
                max_risk_score=0.98,
            )
        ]

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.load_suspicious_skills_sh_candidates",
            return_value=candidates,
        ):
            result = runner.invoke(
                main,
                [
                    "scan-emerging",
                    "--source",
                    "skills_sh",
                    "--dry-run",
                    "--limit",
                    "10",
                    "--output",
                    str(output),
                ],
            )

        payload = json.loads(output.read_text())
        assert result.exit_code == 0
        assert payload[0]["resolved_source_url"] == "https://github.com/vercel-labs/agent-browser"
        assert "Dry Run" in result.output

    def test_scan_emerging_filters_recent_scans(self, runner, mock_pool):
        get_pool_coro, conn = mock_pool
        output_manifests = {}
        candidates = [
            SuspiciousSkillsShCandidate(
                skill_id="skills_sh:org/repo/skill-a",
                source_url="https://github.com/org/repo",
                developer_github="org",
                github_owner_type="Organization",
                dev_github_account_age_days=10,
                dev_github_public_repos=2,
                dev_github_contributions_last_year=1,
                dev_github_org_members=5,
                repo_stars=100,
                repo_forks=4,
                repo_archived=False,
                scan_count=3,
                scanner_count=3,
                scanners=["skills_sh_gen", "skills_sh_socket", "skills_sh_snyk"],
                scanner_scores={
                    "skills_sh_gen": 0.9,
                    "skills_sh_socket": 0.85,
                    "skills_sh_snyk": 0.8,
                },
                scanner_risk_levels={
                    "skills_sh_gen": "CRITICAL",
                    "skills_sh_socket": "HIGH",
                    "skills_sh_snyk": "HIGH",
                },
                max_risk_level="CRITICAL",
                max_risk_score=0.9,
            )
        ]

        async def capture_run_scan_for_entries(**kwargs):
            output_manifests.update(kwargs["scanner_manifests"])

        def needs_scan_side_effect(*args, **kwargs):
            skill_id = args[1]
            scanner_name = args[2]
            return not (
                skill_id == "skills_sh:org/repo/skill-a" and scanner_name == "aguara"
            )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.load_suspicious_skills_sh_candidates",
            return_value=candidates,
        ), patch(
            "agent_rep.db.needs_scan",
            side_effect=needs_scan_side_effect,
        ), patch(
            "agent_rep.cli._run_scan_for_entries",
            side_effect=capture_run_scan_for_entries,
        ):
            result = runner.invoke(
                main,
                [
                    "scan-emerging",
                    "--source",
                    "skills_sh",
                    "--limit",
                    "10",
                ],
            )

        assert result.exit_code == 0
        assert output_manifests["aguara"] == []
        assert len(output_manifests["snyk"]) == 1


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
            layer_coverage={},
            scanner_coverage={},
            scanner_calibration={},
            scanner_score_ranges={},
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


class TestHoldoutCommands:
    def test_holdout_export(self, runner, mock_pool, tmp_path):
        get_pool_coro, _ = mock_pool
        output = tmp_path / "holdout.json"
        candidates = {
            "malicious": [
                HoldoutCandidate(
                    skill_id="clawhub:bad@1.0.0",
                    queue="malicious",
                    source_url="https://example.test/bad",
                    developer_github="octocat",
                    dev_github_account_age_days=5,
                    dev_github_public_repos=1,
                    current_ground_truth_label="MALICIOUS",
                    current_ground_truth_source="koi_security",
                    current_ground_truth_detail="prompt injection",
                    current_ground_truth_derived_from=["clawsecure"],
                    scan_count=2,
                    scanners=["clawsecure"],
                )
            ],
            "safe": [],
        }

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.load_holdout_candidates",
            return_value=candidates,
        ):
            result = runner.invoke(main, ["holdout-export", "--output", str(output)])

        payload = json.loads(output.read_text())
        assert result.exit_code == 0
        assert payload["malicious_candidates"][0]["skill_id"] == "clawhub:bad@1.0.0"
        assert payload["malicious_candidates"][0]["ground_truth_derived_from"] == []
        assert "rubric" in payload

    def test_holdout_apply(self, runner, mock_pool, tmp_path):
        get_pool_coro, _ = mock_pool
        review_file = tmp_path / "review.json"
        review_file.write_text(
            json.dumps(
                {
                    "decisions": [
                        {
                            "skill_id": "clawhub:bad@1.0.0",
                            "reviewed_label": "MALICIOUS",
                            "review_detail": "confirmed exfiltration",
                            "ground_truth_derived_from": [],
                            "current_ground_truth_derived_from": ["clawsecure"],
                            "include_in_holdout": True,
                        }
                    ]
                }
            )
        )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.apply_holdout_decisions",
            return_value=1,
        ) as apply_mock:
            result = runner.invoke(main, ["holdout-apply", str(review_file)])

        assert result.exit_code == 0
        assert "Applied 1 holdout review decision" in result.output
        assert "skipped 0 unlabeled item" in result.output
        decisions = apply_mock.call_args.args[1]
        assert decisions[0].skill_id == "clawhub:bad@1.0.0"
        assert decisions[0].derived_from == []

    def test_holdout_apply_rejects_invalid_label(self, runner, mock_pool, tmp_path):
        get_pool_coro, _ = mock_pool
        review_file = tmp_path / "review-invalid.json"
        review_file.write_text(
            json.dumps(
                {
                    "decisions": [
                        {
                            "skill_id": "clawhub:bad@1.0.0",
                            "reviewed_label": "VERY_BAD",
                        }
                    ]
                }
            )
        )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro):
            result = runner.invoke(main, ["holdout-apply", str(review_file)])

        assert result.exit_code != 0
        assert "Invalid reviewed_label" in result.output

    def test_holdout_review(self, runner, mock_pool, tmp_path):
        get_pool_coro, _ = mock_pool
        output = tmp_path / "review-context.json"
        review = HoldoutReviewPackage(
            skill_id="clawhub:bad@1.0.0",
            registry="clawhub",
            name="bad",
            version="1.0.0",
            source_url="https://example.test/bad",
            description="bad skill",
            developer_github="octocat",
            dev_github_account_age_days=5,
            dev_github_public_repos=1,
            dev_github_contributions_last_year=3,
            current_ground_truth_label="MALICIOUS",
            current_ground_truth_source="koi_security",
            current_ground_truth_detail="prompt injection",
            current_ground_truth_derived_from=["clawsecure"],
            scans=[
                {
                    "scanner_name": "clawsecure",
                    "risk_layer": "L3_orchestration",
                    "risk_level": "HIGH",
                    "risk_score": 0.9,
                    "findings_count": 2,
                    "scan_timestamp": "2026-03-12T00:00:00+00:00",
                    "findings": [],
                }
            ],
        )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.load_holdout_review_package",
            return_value=review,
        ):
            result = runner.invoke(
                main,
                ["holdout-review", "clawhub:bad@1.0.0", "--output", str(output)],
            )

        payload = json.loads(output.read_text())
        assert result.exit_code == 0
        assert payload["skill_id"] == "clawhub:bad@1.0.0"
        assert "Existing Scan Results" in result.output

    def test_holdout_status(self, runner, mock_pool):
        get_pool_coro, _ = mock_pool
        status = HoldoutStatus(
            holdout_malicious=4,
            holdout_safe=6,
            holdout_total=10,
            reviewed_suspicious=2,
            pending_malicious_candidates=11,
            pending_safe_candidates=23,
        )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.load_holdout_status",
            return_value=status,
        ):
            result = runner.invoke(main, ["holdout-status"])

        assert result.exit_code == 0
        assert "Holdout Status" in result.output
        assert "Included: 10/30" in result.output
        assert "Reviewed but excluded as suspicious: 2" in result.output

    def test_sus_clawhub(self, runner, mock_pool, tmp_path):
        get_pool_coro, _ = mock_pool
        output = tmp_path / "sus-clawhub.json"
        candidates = [
            SuspiciousClawHubCandidate(
                skill_id="clawhub:bad@1.0.0",
                source_url="https://clawhub.ai/skills/bad",
                developer_github="newdev",
                dev_github_account_age_days=3,
                dev_github_public_repos=1,
                dev_github_contributions_last_year=2,
                installs_current=120,
                installs_all_time=140,
                downloads=5000,
                popularity_stars=55,
                scan_count=2,
                scanners=["skills_sh_snyk"],
                max_risk_level="HIGH",
                max_risk_score=0.9,
            )
        ]

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.load_suspicious_clawhub_candidates",
            return_value=candidates,
        ):
            result = runner.invoke(
                main,
                [
                    "sus-clawhub",
                    "--max-account-age-days",
                    "30",
                    "--known-github-only",
                    "--output",
                    str(output),
                ],
            )

        payload = json.loads(output.read_text())
        assert result.exit_code == 0
        assert payload[0]["skill_id"] == "clawhub:bad@1.0.0"
        assert "Suspicious ClawHub Candidates" in result.output

    def test_sus_clawhub_displays_zero_repos(self, runner, mock_pool):
        get_pool_coro, _ = mock_pool
        candidates = [
            SuspiciousClawHubCandidate(
                skill_id="clawhub:zero@1.0.0",
                source_url="https://clawhub.ai/skills/zero",
                developer_github="zerodev",
                dev_github_account_age_days=44,
                dev_github_public_repos=0,
                dev_github_contributions_last_year=1,
                installs_current=12,
                installs_all_time=15,
                downloads=123,
                popularity_stars=2,
                scan_count=0,
                scanners=[],
                max_risk_level=None,
                max_risk_score=None,
            )
        ]

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.load_suspicious_clawhub_candidates",
            return_value=candidates,
        ):
            result = runner.invoke(main, ["sus-clawhub", "--known-github-only"])

        assert result.exit_code == 0
        assert " 0 " in result.output or "│     0 │" in result.output

    def test_sus_skills_sh(self, runner, mock_pool, tmp_path):
        get_pool_coro, _ = mock_pool
        output = tmp_path / "sus-skills-sh.json"
        candidates = [
            SuspiciousSkillsShCandidate(
                skill_id="skills_sh:vercel-labs/skills/find-skills",
                source_url="https://github.com/vercel-labs/skills",
                developer_github="newdev",
                github_owner_type="User",
                dev_github_account_age_days=7,
                dev_github_public_repos=2,
                dev_github_contributions_last_year=3,
                dev_github_org_members=None,
                repo_stars=123,
                repo_forks=4,
                repo_archived=False,
                scan_count=3,
                scanner_count=3,
                scanners=["skills_sh_gen", "skills_sh_socket", "skills_sh_snyk"],
                scanner_scores={
                    "skills_sh_gen": 0.98,
                    "skills_sh_socket": 0.97,
                    "skills_sh_snyk": 0.96,
                },
                scanner_risk_levels={
                    "skills_sh_gen": "CRITICAL",
                    "skills_sh_socket": "CRITICAL",
                    "skills_sh_snyk": "CRITICAL",
                },
                max_risk_level="CRITICAL",
                max_risk_score=0.98,
            )
        ]

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.load_suspicious_skills_sh_candidates",
            return_value=candidates,
        ):
            result = runner.invoke(
                main,
                [
                    "sus-skills-sh",
                    "--max-account-age-days",
                    "30",
                    "--output",
                    str(output),
                ],
            )

        payload = json.loads(output.read_text())
        assert result.exit_code == 0
        assert payload[0]["skill_id"] == "skills_sh:vercel-labs/skills/find-skills"
        assert payload[0]["scanner_count"] == 3
        assert "Suspicious skills.sh Candidates" in result.output

    def test_skills_sh_signal_report(self, runner, mock_pool, tmp_path):
        get_pool_coro, _ = mock_pool
        output = tmp_path / "skills-sh-signal-report.json"
        report = SkillsShSignalReport(
            top_n=25,
            total_candidates=120,
            combined_only_count=16,
            combined_only_share=0.64,
            aggregated_unique_count=11,
            aggregated_unique_share=0.44,
            disagreement_count=7,
            disagreement_share=0.28,
            single_source_top_counts={
                "skills_sh_gen": 25,
                "skills_sh_socket": 25,
                "skills_sh_snyk": 25,
                "aguara": 10,
                "cisco-skill": 5,
                "cisco-mcp": 3,
                "mcphound": 2,
                "snyk-agent-scan": 4,
            },
            single_source_overlap_counts={
                "skills_sh_gen": 8,
                "skills_sh_socket": 6,
                "skills_sh_snyk": 5,
                "aguara": 4,
                "cisco-skill": 2,
                "cisco-mcp": 1,
                "mcphound": 1,
                "snyk-agent-scan": 2,
            },
            rows=[
                SkillsShSignalReportRow(
                    skill_id="skills_sh:org/repo/skill-a",
                    developer_github="org",
                    github_owner_type="Organization",
                    dev_github_account_age_days=30,
                    dev_github_public_repos=4,
                    dev_github_org_members=2,
                    repo_stars=12,
                    scanner_count=3,
                    scan_count=3,
                    scanners=["skills_sh_gen", "skills_sh_socket", "skills_sh_snyk"],
                    max_risk_level="CRITICAL",
                    max_risk_score=0.99,
                    combined_rank=1,
                    scanner_only_rank=40,
                    provenance_only_rank=35,
                    requires_combined_signals=True,
                    single_source_hits=["skills_sh_gen"],
                    could_single_source_find=True,
                    scanner_disagreement=True,
                )
            ],
        )

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.build_skills_sh_signal_report",
            return_value=report,
        ):
            result = runner.invoke(
                main,
                [
                    "skills-sh-signal-report",
                    "--top-n",
                    "25",
                    "--output",
                    str(output),
                ],
            )

        payload = json.loads(output.read_text())
        assert result.exit_code == 0
        assert payload["combined_only_count"] == 16
        assert payload["aggregated_unique_count"] == 11
        assert payload["disagreement_count"] == 7
        assert payload["rows"][0]["requires_combined_signals"] is True
        assert payload["rows"][0]["single_source_hits"] == ["skills_sh_gen"]
        assert "64%" in result.output
        assert "44%" in result.output
        assert "28%" in result.output


class TestFpAnalysisReportCommand:
    def test_fp_analysis_report(self, runner, mock_pool, tmp_path):
        get_pool_coro, _ = mock_pool
        review_file = tmp_path / "reviews.json"
        output = tmp_path / "fp-analysis.json"
        review_file.write_text(
            json.dumps(
                {
                    "reviews": [
                        {
                            "skill_id": "skills_sh:org/repo/skill-a",
                            "impression": "high_concern",
                        },
                        {
                            "skill_id": "skills_sh:org/repo/skill-b",
                            "impression": "noise",
                        },
                    ]
                }
            )
        )

        dataset = {
            "skills_sh:org/repo/skill-a": ReviewedSkillAnalysisEntry(
                skill_id="skills_sh:org/repo/skill-a",
                registry="skills_sh",
                source_url="https://github.com/org/repo",
                developer_github="org",
                github_owner_type="Organization",
                dev_github_account_age_days=20,
                dev_github_public_repos=1,
                dev_github_contributions_last_year=0,
                dev_github_org_members=1,
                scans=[
                    ScanResult(
                        skill_id="skills_sh:org/repo/skill-a",
                        scanner_name="aguara",
                        risk_layer=RiskLayer.L3_ORCHESTRATION,
                        risk_level=Severity.HIGH,
                        findings_count=2,
                    )
                ],
            ),
            "skills_sh:org/repo/skill-b": ReviewedSkillAnalysisEntry(
                skill_id="skills_sh:org/repo/skill-b",
                registry="skills_sh",
                source_url="https://github.com/org/repo",
                developer_github="org",
                github_owner_type="User",
                dev_github_account_age_days=500,
                dev_github_public_repos=10,
                dev_github_contributions_last_year=4,
                dev_github_org_members=None,
                scans=[
                    ScanResult(
                        skill_id="skills_sh:org/repo/skill-b",
                        scanner_name="aguara",
                        risk_layer=RiskLayer.L3_ORCHESTRATION,
                        risk_level=Severity.HIGH,
                        findings_count=1,
                    )
                ],
            ),
        }

        with patch("agent_rep.cli.get_pool", side_effect=get_pool_coro), patch(
            "agent_rep.ingest.repository.load_reviewed_skill_analysis_dataset",
            return_value=dataset,
        ):
            result = runner.invoke(
                main,
                ["fp-analysis-report", str(review_file), "--output", str(output)],
            )

        payload = json.loads(output.read_text())
        assert result.exit_code == 0
        assert "False Positive Amplification Report" in result.output
        assert payload["reviewer_count"] == 2
        assert payload["best_strategy"]["strategy_name"] == "union"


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
