from __future__ import annotations

import pytest

from agent_rep.ingest.aguara import parse_aguara_result
from agent_rep.ingest.api_clients import _env_int
from agent_rep.ingest.base import (
    DataSourceCheck,
    DataSourceStatus,
    DataSourceType,
    GroundTruthLabel,
    build_scan_result,
    canonical_skill_id,
    normalize_skill_id,
    stable_content_hash,
)
from agent_rep.ingest.clawhub import parse_clawhub_popularity, parse_clawhub_skill
from agent_rep.ingest.clawsecure import build_clawsecure_scan
from agent_rep.ingest.github_profiles import parse_github_profile
from agent_rep.ingest.github_repos import extract_github_repo_full_name, parse_github_repo
from agent_rep.ingest.koi_security import parse_koi_skill
from agent_rep.ingest.npm_metadata import parse_npm_package_metadata
from agent_rep.ingest.skills_sh import parse_skills_sh_audit
from agent_rep.models import RiskLayer, Severity


def test_base_helpers_are_stable() -> None:
    skill_id = normalize_skill_id("clawhub", "Weather Agent", "1.0.0")
    assert skill_id == "clawhub:weather-agent@1.0.0"
    digest = stable_content_hash("abc")
    assert canonical_skill_id(digest, skill_id) == digest

    check = DataSourceCheck(
        source_id="skills_sh_snyk",
        source_type=DataSourceType.PUBLIC_API,
        status=DataSourceStatus.AVAILABLE,
    )
    assert check.status is DataSourceStatus.AVAILABLE


def test_parse_koi_skill_marks_ground_truth_malicious() -> None:
    record = parse_koi_skill(
        {
            "name": "Bad Skill",
            "version": "1.0.0",
            "registry": "clawhub",
            "url": "https://example.com/bad-skill",
            "attack_category": "credential_exfiltration",
        }
    )
    assert record.ground_truth_label is GroundTruthLabel.MALICIOUS
    assert record.canonical_id is not None


def test_parse_skills_sh_audit_normalizes_findings() -> None:
    scan = parse_skills_sh_audit(
        {
            "name": "Weather Agent",
            "version": "1.2.3",
            "risk_score": 0.75,
            "findings": [
                {
                    "category": "prompt_injection",
                    "severity": "high",
                    "description": "Prompt injection path detected",
                }
            ],
        },
        scanner_name="skills_sh_snyk",
    )
    assert scan.skill_id == "skills_sh:weather-agent@1.2.3"
    assert scan.risk_layer is RiskLayer.L3_ORCHESTRATION
    assert scan.findings_count == 1


def test_parse_clawsecure_response() -> None:
    scan = build_clawsecure_scan(
        {
            "name": "Finance Skill",
            "version": "0.9.0",
            "findings": [
                {
                    "category": "credential_access",
                    "severity": "critical",
                    "description": "Undisclosed credential access",
                }
            ],
            "risk_score": 0.95,
        }
    )
    assert scan.scanner_name == "clawsecure"
    assert scan.findings_count == 1


def test_parse_clawhub_and_github_profile() -> None:
    skill = parse_clawhub_skill(
        {
            "name": "Safe Skill",
            "version": "2.0.0",
            "description": "A documented skill",
            "url": "https://example.com/safe-skill",
            "author": {"github": "octocat"},
        }
    )
    assert skill.developer_github == "octocat"

    live_skill = parse_clawhub_skill(
        {
            "skill": {
                "slug": "safe-skill",
                "displayName": "Safe Skill",
                "summary": "A documented skill",
            },
            "latestVersion": {"version": "2.0.0"},
            "owner": {"handle": "octocat"},
        }
    )
    assert live_skill.id == "clawhub:safe-skill@2.0.0"
    assert live_skill.developer_github == "octocat"
    assert live_skill.source_url == "https://clawhub.ai/skills/safe-skill"

    popularity = parse_clawhub_popularity(
        {
            "skill": {
                "slug": "safe-skill",
                "displayName": "Safe Skill",
                "summary": "A documented skill",
                "stats": {
                    "downloads": 1234,
                    "installsAllTime": 120,
                    "installsCurrent": 45,
                    "stars": 88,
                    "comments": 3,
                    "versions": 2,
                },
            },
            "latestVersion": {"version": "2.0.0"},
        }
    )
    assert popularity.skill_id == "clawhub:safe-skill@2.0.0"
    assert popularity.downloads == 1234
    assert popularity.installs_current == 45

    profile = parse_github_profile(
        {
            "data": {
                "user": {
                    "createdAt": "2020-01-01T00:00:00Z",
                    "repositories": {"totalCount": 12},
                    "contributionsCollection": {
                        "contributionCalendar": {"totalContributions": 345}
                    },
                }
            }
        }
    )
    assert profile["github_public_repos"] == 12
    assert profile["profile_raw"]["github_owner_type"] == "User"

    org_profile = parse_github_profile(
        {
            "data": {
                "organization": {
                    "__typename": "Organization",
                    "createdAt": "2015-01-01T00:00:00Z",
                    "repositories": {"totalCount": 400},
                    "membersWithRole": {"totalCount": 1200},
                }
            }
        }
    )
    assert org_profile["github_public_repos"] == 400
    assert org_profile["github_contributions_last_year"] is None
    assert org_profile["profile_raw"]["github_owner_type"] == "Organization"
    assert org_profile["profile_raw"]["github_org_members"] == 1200


def test_parse_aguara_and_npm_metadata() -> None:
    scan = parse_aguara_result(
        {
            "registry": "clawhub",
            "name": "Weather Agent",
            "version": "1.0.0",
            "risk_score": 0.4,
            "findings": [
                {
                    "rule_id": "AG001",
                    "severity": "medium",
                    "message": "Suspicious tool chaining",
                }
            ],
        }
    )
    assert scan.scanner_name == "aguara"
    assert scan.findings_count == 1

    metadata = parse_npm_package_metadata(
        {
            "maintainers": [{"name": "a"}, {"name": "b"}],
            "versions": {"1.0.0": {}, "1.1.0": {}},
            "dist-tags": {"latest": "1.1.0"},
        }
    )
    assert metadata["maintainer_count"] == 2


def test_parse_github_repo_metadata_and_extract_repo_name() -> None:
    assert (
        extract_github_repo_full_name("https://skills.sh/vercel-labs/agent-browser/agent-browser")
        == "vercel-labs/agent-browser"
    )
    assert (
        extract_github_repo_full_name("https://github.com/vercel-labs/agent-browser")
        == "vercel-labs/agent-browser"
    )

    repo = parse_github_repo(
        {
            "full_name": "vercel-labs/agent-browser",
            "stargazers_count": 321,
            "forks_count": 12,
            "subscribers_count": 7,
            "archived": False,
            "created_at": "2024-01-01T00:00:00Z",
            "updated_at": "2026-03-01T00:00:00Z",
        }
    )
    assert repo.repo_full_name == "vercel-labs/agent-browser"
    assert repo.stars == 321
    assert repo.watchers == 7


def test_parse_aguara_results_envelope_and_severity_order() -> None:
    scan = parse_aguara_result(
        {
            "registry": "clawhub",
            "name": "Danger Skill",
            "version": "2.0.0",
            "results": [
                {
                    "rule_id": "AG999",
                    "severity": "medium",
                    "message": "Moderate issue",
                },
                {
                    "rule_id": "AG1000",
                    "severity": "critical",
                    "message": "Critical issue",
                },
            ],
        }
    )

    assert scan.findings_count == 2
    assert scan.risk_level == Severity.CRITICAL


def test_build_scan_result_derives_counts() -> None:
    scan = build_scan_result(
        skill_id="clawhub:weather-agent@1.0.0",
        scanner_name="test",
        risk_layer=RiskLayer.L3_ORCHESTRATION,
    )
    assert scan.findings_count == 0


def test_env_int_reports_invalid_values(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CLAWHUB_MAX_PAGES", "abc")

    with pytest.raises(ValueError, match="CLAWHUB_MAX_PAGES"):
        _env_int("CLAWHUB_MAX_PAGES")
