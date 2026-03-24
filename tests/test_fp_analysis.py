from __future__ import annotations

from agent_rep.analysis.fp_analysis import (
    build_false_positive_analysis_report,
    parse_reviewer_impressions,
)
from agent_rep.ingest.repository import ReviewedSkillAnalysisEntry
from agent_rep.models import RiskLayer, ScanResult, Severity


def _scan(skill_id: str, scanner_name: str, *, flagged: bool) -> ScanResult:
    return ScanResult(
        skill_id=skill_id,
        scanner_name=scanner_name,
        risk_layer=RiskLayer.L3_ORCHESTRATION,
        risk_level=Severity.HIGH if flagged else Severity.CLEAN,
        findings_count=1 if flagged else 0,
    )


def test_parse_reviewer_impressions_accepts_wrapped_payload() -> None:
    impressions = parse_reviewer_impressions(
        {
            "reviews": [
                {"skill_id": "skills_sh:org/repo/a", "impression": "high concern"},
                {"skill_id": "skills_sh:org/repo/b", "impression": "false_positive"},
            ]
        }
    )

    assert [item.impression for item in impressions] == ["high_concern", "noise"]


def test_build_false_positive_analysis_report_computes_core_metrics() -> None:
    reviewed_entries = {
        "skills_sh:org/repo/a": ReviewedSkillAnalysisEntry(
            skill_id="skills_sh:org/repo/a",
            registry="skills_sh",
            source_url="https://github.com/org/repo",
            developer_github="org",
            github_owner_type="Organization",
            dev_github_account_age_days=30,
            dev_github_public_repos=1,
            dev_github_contributions_last_year=0,
            dev_github_org_members=1,
            scans=[
                _scan("skills_sh:org/repo/a", "scanner_a", flagged=True),
                _scan("skills_sh:org/repo/a", "scanner_b", flagged=True),
            ],
        ),
        "skills_sh:org/repo/b": ReviewedSkillAnalysisEntry(
            skill_id="skills_sh:org/repo/b",
            registry="skills_sh",
            source_url="https://github.com/org/repo",
            developer_github="org",
            github_owner_type="User",
            dev_github_account_age_days=400,
            dev_github_public_repos=10,
            dev_github_contributions_last_year=10,
            dev_github_org_members=None,
            scans=[_scan("skills_sh:org/repo/b", "scanner_a", flagged=True)],
        ),
        "skills_sh:org/repo/c": ReviewedSkillAnalysisEntry(
            skill_id="skills_sh:org/repo/c",
            registry="skills_sh",
            source_url="https://github.com/org/repo",
            developer_github="org",
            github_owner_type="User",
            dev_github_account_age_days=120,
            dev_github_public_repos=1,
            dev_github_contributions_last_year=0,
            dev_github_org_members=None,
            scans=[_scan("skills_sh:org/repo/c", "scanner_c", flagged=True)],
        ),
    }
    impressions = parse_reviewer_impressions(
        [
            {"skill_id": "skills_sh:org/repo/a", "impression": "high_concern"},
            {"skill_id": "skills_sh:org/repo/b", "impression": "noise"},
            {"skill_id": "skills_sh:org/repo/c", "impression": "ambiguous"},
        ]
    )

    report = build_false_positive_analysis_report(reviewed_entries, impressions)

    assert report.decisive_reviews == 2
    per_scanner = {item.scanner_name: item for item in report.per_scanner_precision}
    assert per_scanner["scanner_a"].precision == 0.5
    assert per_scanner["scanner_b"].precision == 1.0
    assert per_scanner["scanner_c"].precision is None

    thresholds = {item.min_flags: item for item in report.flag_thresholds}
    assert thresholds[1].skills_flagged == 3
    assert thresholds[1].concern_rate == 0.5
    assert thresholds[2].skills_flagged == 1
    assert thresholds[2].concern_rate == 1.0

    strategies = {item.strategy_name: item for item in report.aggregation_strategies}
    assert strategies["union"].concern_rate == 0.5
    assert strategies["intersection_2plus"].concern_rate == 1.0
    assert strategies["weighted_voting"].concern_rate == 1.0
    assert report.best_strategy is not None
    assert report.best_strategy.strategy_name in {"intersection_2plus", "weighted_voting"}

    correlation = {
        (item.scanner_a, item.scanner_b): item
        for item in report.correlation_matrix
    }
    assert correlation[("scanner_a", "scanner_b")].overlap_count == 1
