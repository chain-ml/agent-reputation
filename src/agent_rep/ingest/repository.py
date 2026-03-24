"""Persistence and load helpers for normalized public-source data."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import asyncpg

from agent_rep.db import upsert_data_source
from agent_rep.ingest.base import (
    ClawHubOwnerRecord,
    DataSourceCheck,
    GroundTruthLabel,
    SkillPopularityRecord,
    SkillRecord,
)
from agent_rep.ingest.github_repos import GitHubRepoMetadata, extract_github_repo_full_name
from agent_rep.ingest.hosted_pages import HostedScanTarget
from agent_rep.ingest.pipeline import PublicSourceBatch
from agent_rep.models import Finding, RiskLayer, ScanResult, Severity

SINGLE_SOURCE_SCANNERS = (
    "skills_sh_gen",
    "skills_sh_socket",
    "skills_sh_snyk",
    "aguara",
    "cisco-skill",
    "cisco-mcp",
    "mcphound",
    "snyk-agent-scan",
)


@dataclass(frozen=True)
class PersistedBatchCounts:
    """Summary of rows written from a public-source batch."""

    skills_upserted: int
    scans_inserted: int
    github_profiles_applied: int


@dataclass(frozen=True)
class HoldoutCandidate:
    """Candidate skill metadata for manual holdout review."""

    skill_id: str
    queue: str
    source_url: str | None
    developer_github: str | None
    dev_github_account_age_days: int | None
    dev_github_public_repos: int | None
    current_ground_truth_label: str | None
    current_ground_truth_source: str | None
    current_ground_truth_detail: str | None
    current_ground_truth_derived_from: list[str]
    scan_count: int
    scanners: list[str]
    max_risk_level: str | None = None
    max_risk_score: float | None = None


@dataclass(frozen=True)
class HoldoutDecision:
    """One manually reviewed holdout decision to apply to a skill."""

    skill_id: str
    label: GroundTruthLabel
    detail: str | None = None
    derived_from: list[str] | None = None
    in_holdout_set: bool = True


@dataclass(frozen=True)
class HoldoutStatus:
    """Current progress toward the Week 2 holdout target."""

    holdout_malicious: int
    holdout_safe: int
    holdout_total: int
    reviewed_suspicious: int
    pending_malicious_candidates: int
    pending_safe_candidates: int


@dataclass(frozen=True)
class HoldoutReviewPackage:
    """Structured review context for one holdout candidate."""

    skill_id: str
    registry: str
    name: str
    version: str | None
    source_url: str | None
    description: str | None
    developer_github: str | None
    dev_github_account_age_days: int | None
    dev_github_public_repos: int | None
    dev_github_contributions_last_year: int | None
    current_ground_truth_label: str | None
    current_ground_truth_source: str | None
    current_ground_truth_detail: str | None
    current_ground_truth_derived_from: list[str]
    scans: list[dict[str, Any]]


@dataclass(frozen=True)
class SuspiciousClawHubCandidate:
    """Potentially suspicious ClawHub skill from the current trending ingest cohort."""

    skill_id: str
    source_url: str | None
    developer_github: str | None
    dev_github_account_age_days: int | None
    dev_github_public_repos: int | None
    dev_github_contributions_last_year: int | None
    installs_current: int | None
    installs_all_time: int | None
    downloads: int | None
    popularity_stars: int | None
    scan_count: int
    scanners: list[str]
    max_risk_level: str | None
    max_risk_score: float | None


@dataclass(frozen=True)
class SuspiciousSkillsShCandidate:
    """Potentially suspicious skills.sh skill ranked by scanner and maintainer signals."""

    skill_id: str
    source_url: str | None
    developer_github: str | None
    github_owner_type: str | None
    dev_github_account_age_days: int | None
    dev_github_public_repos: int | None
    dev_github_contributions_last_year: int | None
    dev_github_org_members: int | None
    repo_stars: int | None
    repo_forks: int | None
    repo_archived: bool | None
    scan_count: int
    scanner_count: int
    scanners: list[str]
    scanner_scores: dict[str, float]
    scanner_risk_levels: dict[str, str | None]
    max_risk_level: str | None
    max_risk_score: float | None


@dataclass(frozen=True)
class SkillsShSignalReportRow:
    """One ranked skills.sh item annotated with single-signal comparison ranks."""

    skill_id: str
    developer_github: str | None
    github_owner_type: str | None
    dev_github_account_age_days: int | None
    dev_github_public_repos: int | None
    dev_github_org_members: int | None
    repo_stars: int | None
    scanner_count: int
    scan_count: int
    scanners: list[str]
    max_risk_level: str | None
    max_risk_score: float | None
    combined_rank: int
    scanner_only_rank: int
    provenance_only_rank: int
    requires_combined_signals: bool
    single_source_hits: list[str]
    could_single_source_find: bool
    scanner_disagreement: bool


@dataclass(frozen=True)
class SkillsShSignalReport:
    """Summary of how much the top-N list depends on combining signal families."""

    top_n: int
    total_candidates: int
    combined_only_count: int
    combined_only_share: float
    aggregated_unique_count: int
    aggregated_unique_share: float
    disagreement_count: int
    disagreement_share: float
    single_source_top_counts: dict[str, int]
    single_source_overlap_counts: dict[str, int]
    rows: list[SkillsShSignalReportRow]


@dataclass(frozen=True)
class ReviewedSkillAnalysisEntry:
    """Latest scan/context payload for one reviewed skill."""

    skill_id: str
    registry: str
    source_url: str | None
    developer_github: str | None
    github_owner_type: str | None
    dev_github_account_age_days: int | None
    dev_github_public_repos: int | None
    dev_github_contributions_last_year: int | None
    dev_github_org_members: int | None
    scans: list[ScanResult]


@dataclass(frozen=True)
class ClawHubOwnerEnhancementCandidate:
    """Popular ClawHub skill queued for owner/detail enrichment."""

    skill_id: str
    skill_slug: str
    installs_current: int | None
    installs_all_time: int | None
    downloads: int | None
    popularity_stars: int | None
    developer_github: str | None
    github_owner_type: str | None
    dev_github_account_age_days: int | None
    dev_github_public_repos: int | None


def _row_to_hosted_scan_target(
    row: asyncpg.Record | dict[str, Any],
) -> HostedScanTarget:
    return HostedScanTarget(
        skill_id=row["id"],
        registry=row["registry"],
        name=row["name"],
        version=row.get("version"),
        source_url=row.get("source_url"),
        content_hash=row.get("content_hash"),
    )


def _jsonb(value: Any) -> str:
    return json.dumps(value)


async def upsert_skill_record(conn: asyncpg.Connection, skill: SkillRecord) -> None:
    """Insert or update a skill record while preserving stronger prior labels."""
    await conn.execute(
        """
        INSERT INTO skills (
            id,
            content_hash,
            canonical_id,
            registry,
            name,
            version,
            source_url,
            description,
            developer_github,
            ground_truth_label,
            ground_truth_source,
            ground_truth_detail,
            ground_truth_derived_from,
            in_holdout_set,
            dev_github_account_age_days,
            dev_github_public_repos,
            dev_github_contributions_last_year,
            dev_skills_published,
            dev_profile_raw
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9,
            $10, $11, $12, $13::jsonb, $14, $15, $16, $17, $18, $19::jsonb
        )
        ON CONFLICT (id) DO UPDATE SET
            content_hash = COALESCE(EXCLUDED.content_hash, skills.content_hash),
            canonical_id = COALESCE(EXCLUDED.canonical_id, skills.canonical_id),
            source_url = COALESCE(EXCLUDED.source_url, skills.source_url),
            description = COALESCE(EXCLUDED.description, skills.description),
            developer_github = COALESCE(EXCLUDED.developer_github, skills.developer_github),
            ground_truth_label = CASE
                WHEN EXCLUDED.ground_truth_label IS NOT NULL
                AND EXCLUDED.ground_truth_label != $20 THEN EXCLUDED.ground_truth_label
                ELSE skills.ground_truth_label
            END,
            ground_truth_source = COALESCE(
                EXCLUDED.ground_truth_source,
                skills.ground_truth_source
            ),
            ground_truth_detail = COALESCE(
                EXCLUDED.ground_truth_detail,
                skills.ground_truth_detail
            ),
            ground_truth_derived_from = CASE
                WHEN EXCLUDED.ground_truth_derived_from = '[]'::jsonb
                THEN skills.ground_truth_derived_from
                ELSE EXCLUDED.ground_truth_derived_from
            END,
            in_holdout_set = skills.in_holdout_set OR EXCLUDED.in_holdout_set,
            dev_github_account_age_days = COALESCE(
                EXCLUDED.dev_github_account_age_days,
                skills.dev_github_account_age_days
            ),
            dev_github_public_repos = COALESCE(
                EXCLUDED.dev_github_public_repos,
                skills.dev_github_public_repos
            ),
            dev_github_contributions_last_year = COALESCE(
                EXCLUDED.dev_github_contributions_last_year,
                skills.dev_github_contributions_last_year
            ),
            dev_skills_published = COALESCE(
                EXCLUDED.dev_skills_published,
                skills.dev_skills_published
            ),
            dev_profile_raw = COALESCE(EXCLUDED.dev_profile_raw, skills.dev_profile_raw),
            updated_at = NOW()
        """,
        skill.id,
        skill.content_hash,
        skill.canonical_id,
        skill.registry,
        skill.name,
        skill.version,
        skill.source_url,
        skill.description,
        skill.developer_github,
        skill.ground_truth_label.value,
        skill.ground_truth_source,
        skill.ground_truth_detail,
        _jsonb(skill.ground_truth_derived_from),
        skill.in_holdout_set,
        skill.dev_github_account_age_days,
        skill.dev_github_public_repos,
        skill.dev_github_contributions_last_year,
        skill.dev_skills_published,
        _jsonb(skill.dev_profile_raw) if skill.dev_profile_raw is not None else None,
        GroundTruthLabel.UNKNOWN.value,
    )


async def insert_scan_result(conn: asyncpg.Connection, scan: ScanResult) -> None:
    """Persist one scan result row."""
    await conn.execute(
        """
        INSERT INTO scan_results (
            skill_id,
            content_hash,
            scanner_name,
            scanner_version,
            risk_layer,
            scan_timestamp,
            risk_score,
            risk_level,
            findings_count,
            findings,
            raw_output
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb
        )
        """,
        scan.skill_id,
        scan.content_hash,
        scan.scanner_name,
        scan.scanner_version,
        scan.risk_layer.value,
        scan.scan_timestamp,
        scan.risk_score,
        scan.risk_level.value if scan.risk_level else None,
        scan.findings_count,
        _jsonb([finding.model_dump(mode="json") for finding in scan.findings]),
        _jsonb(scan.raw_output or {}),
    )


async def apply_github_profile(
    conn: asyncpg.Connection,
    github_login: str,
    profile: dict[str, Any],
) -> None:
    """Fan out one GitHub profile across all skills by the same developer."""
    await conn.execute(
        """
        UPDATE skills
        SET
            dev_github_account_age_days = $2,
            dev_github_public_repos = $3,
            dev_github_contributions_last_year = $4,
            dev_profile_raw = $5::jsonb,
            updated_at = NOW()
        WHERE developer_github = $1
        """,
        github_login,
        profile.get("github_account_age_days"),
        profile.get("github_public_repos"),
        profile.get("github_contributions_last_year"),
        _jsonb(profile.get("profile_raw")),
    )


async def upsert_github_repo(
    conn: asyncpg.Connection,
    repo: GitHubRepoMetadata,
) -> None:
    """Persist repo-level GitHub metadata for later credibility scoring."""
    await conn.execute(
        """
        INSERT INTO github_repos (
            repo_full_name,
            owner_login,
            repo_name,
            stars,
            forks,
            watchers,
            archived,
            repo_created_at,
            repo_updated_at,
            raw,
            last_enriched_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, NOW()
        )
        ON CONFLICT (repo_full_name) DO UPDATE SET
            stars = EXCLUDED.stars,
            forks = EXCLUDED.forks,
            watchers = EXCLUDED.watchers,
            archived = EXCLUDED.archived,
            repo_created_at = EXCLUDED.repo_created_at,
            repo_updated_at = EXCLUDED.repo_updated_at,
            raw = EXCLUDED.raw,
            last_enriched_at = NOW()
        """,
        repo.repo_full_name,
        repo.owner_login,
        repo.repo_name,
        repo.stars,
        repo.forks,
        repo.watchers,
        repo.archived,
        repo.repo_created_at,
        repo.repo_updated_at,
        _jsonb(repo.raw),
    )


async def upsert_skill_popularity(
    conn: asyncpg.Connection,
    metric: SkillPopularityRecord,
) -> None:
    """Persist source-specific popularity metrics for a skill."""
    await conn.execute(
        """
        INSERT INTO skill_popularity_metrics (
            skill_id,
            source_id,
            downloads,
            installs_all_time,
            installs_current,
            stars,
            comments,
            versions,
            raw,
            last_observed_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, NOW()
        )
        ON CONFLICT (skill_id, source_id) DO UPDATE SET
            downloads = EXCLUDED.downloads,
            installs_all_time = EXCLUDED.installs_all_time,
            installs_current = EXCLUDED.installs_current,
            stars = EXCLUDED.stars,
            comments = EXCLUDED.comments,
            versions = EXCLUDED.versions,
            raw = EXCLUDED.raw,
            last_observed_at = NOW()
        """,
        metric.skill_id,
        metric.source_id,
        metric.downloads,
        metric.installs_all_time,
        metric.installs_current,
        metric.stars,
        metric.comments,
        metric.versions,
        _jsonb(metric.raw or {}),
    )


async def upsert_clawhub_owner(
    conn: asyncpg.Connection,
    owner: ClawHubOwnerRecord,
) -> None:
    """Persist a ClawHub owner lookup for reuse across future ingests."""
    await conn.execute(
        """
        INSERT INTO clawhub_skill_owners (
            skill_slug,
            developer_github,
            owner_display_name,
            owner_image_url,
            raw,
            first_observed_at,
            last_observed_at
        ) VALUES (
            $1, $2, $3, $4, $5::jsonb, NOW(), NOW()
        )
        ON CONFLICT (skill_slug) DO UPDATE SET
            developer_github = COALESCE(
                EXCLUDED.developer_github,
                clawhub_skill_owners.developer_github
            ),
            owner_display_name = COALESCE(
                EXCLUDED.owner_display_name,
                clawhub_skill_owners.owner_display_name
            ),
            owner_image_url = COALESCE(
                EXCLUDED.owner_image_url,
                clawhub_skill_owners.owner_image_url
            ),
            raw = COALESCE(EXCLUDED.raw, clawhub_skill_owners.raw),
            last_observed_at = NOW()
        """,
        owner.skill_slug,
        owner.developer_github,
        owner.owner_display_name,
        owner.owner_image_url,
        _jsonb(owner.raw or {}),
    )


async def apply_clawhub_owner(
    conn: asyncpg.Connection,
    owner: ClawHubOwnerRecord,
) -> None:
    """Fan out cached ClawHub owner handles onto matching skills rows."""
    await conn.execute(
        """
        UPDATE skills
        SET
            developer_github = COALESCE(skills.developer_github, $2),
            updated_at = NOW()
        WHERE registry = 'clawhub'
          AND name = $1
        """,
        owner.skill_slug,
        owner.developer_github,
    )


async def persist_public_batch(
    conn: asyncpg.Connection,
    batch: PublicSourceBatch,
) -> PersistedBatchCounts:
    """Write a normalized public-source batch into PostgreSQL."""
    await record_data_source_check(conn, batch.source_check)

    skills_by_id = {skill.id: skill for skill in batch.skills}
    for skill in skills_by_id.values():
        await upsert_skill_record(conn, skill)

    for github_login, profile in batch.github_profiles.items():
        await apply_github_profile(conn, github_login, profile)

    for metric in batch.skill_popularity:
        await upsert_skill_popularity(conn, metric)

    for scan in batch.scans:
        await insert_scan_result(conn, scan)

    return PersistedBatchCounts(
        skills_upserted=len(skills_by_id),
        scans_inserted=len(batch.scans),
        github_profiles_applied=len(batch.github_profiles),
    )


async def record_data_source_check(conn: asyncpg.Connection, check: DataSourceCheck) -> None:
    """Persist source availability metadata."""
    await upsert_data_source(
        conn,
        source_id=check.source_id,
        source_type=check.source_type.value,
        status=check.status.value,
        skills_covered=check.skills_covered,
        notes=check.notes,
    )


def row_to_scan_result(row: asyncpg.Record | dict[str, Any]) -> ScanResult:
    """Rehydrate a normalized scan result from a DB row."""
    findings = [Finding.model_validate(finding) for finding in row.get("findings") or []]
    risk_level = row.get("risk_level")
    return ScanResult(
        skill_id=row["skill_id"],
        content_hash=row.get("content_hash"),
        scanner_name=row["scanner_name"],
        scanner_version=row.get("scanner_version"),
        risk_layer=RiskLayer(row["risk_layer"]),
        scan_timestamp=row["scan_timestamp"],
        findings=findings,
        risk_score=row.get("risk_score"),
        risk_level=Severity(risk_level) if risk_level else None,
        findings_count=row.get("findings_count") or len(findings),
        raw_output=row.get("raw_output") or {},
    )


async def load_labeled_skill_dataset(
    conn: asyncpg.Connection,
    *,
    holdout_only: bool = False,
    exclude_ground_truth_derived: bool = False,
) -> tuple[dict[str, list[ScanResult]], dict[str, bool]]:
    """Load scan rows plus MALICIOUS/SAFE labels for evaluation."""
    where_clauses = ["skills.ground_truth_label IN ('MALICIOUS', 'SAFE')"]
    if holdout_only:
        where_clauses.append("skills.in_holdout_set = TRUE")

    rows = await conn.fetch(
        f"""
        SELECT
            skills.id AS skill_id,
            scan_results.content_hash,
            scan_results.scanner_name,
            scan_results.scanner_version,
            scan_results.risk_layer,
            scan_results.scan_timestamp,
            scan_results.risk_score,
            scan_results.risk_level,
            scan_results.findings_count,
            scan_results.findings,
            scan_results.raw_output,
            skills.ground_truth_label,
            skills.ground_truth_derived_from
        FROM skills
        LEFT JOIN scan_results ON skills.id = scan_results.skill_id
        WHERE {' AND '.join(where_clauses)}
        ORDER BY skills.id, scan_results.scan_timestamp
        """
    )

    dataset: dict[str, list[ScanResult]] = {}
    truth: dict[str, bool] = {}
    for row in rows:
        skill_id = row["skill_id"]
        truth[skill_id] = row["ground_truth_label"] == GroundTruthLabel.MALICIOUS.value

        scanner_name = row.get("scanner_name")
        if not scanner_name:
            continue

        derived_from = set(row.get("ground_truth_derived_from") or [])
        if exclude_ground_truth_derived and scanner_name in derived_from:
            continue

        dataset.setdefault(skill_id, []).append(row_to_scan_result(row))
    return dataset, truth


async def load_reviewed_skill_analysis_dataset(
    conn: asyncpg.Connection,
    skill_ids: list[str],
) -> dict[str, ReviewedSkillAnalysisEntry]:
    """Load latest scans and credibility context for a reviewed skill set."""
    if not skill_ids:
        return {}

    rows = await conn.fetch(
        """
        WITH latest_scans AS (
            SELECT DISTINCT ON (sr.skill_id, sr.scanner_name)
                sr.skill_id,
                sr.content_hash,
                sr.scanner_name,
                sr.scanner_version,
                sr.risk_layer,
                sr.scan_timestamp,
                sr.risk_score,
                sr.risk_level,
                sr.findings_count,
                sr.findings,
                sr.raw_output
            FROM scan_results AS sr
            WHERE sr.skill_id = ANY($1::text[])
            ORDER BY sr.skill_id, sr.scanner_name, sr.scan_timestamp DESC
        )
        SELECT
            skills.id AS skill_id,
            skills.registry,
            skills.source_url,
            skills.developer_github,
            skills.dev_profile_raw ->> 'github_owner_type' AS github_owner_type,
            skills.dev_github_account_age_days,
            skills.dev_github_public_repos,
            skills.dev_github_contributions_last_year,
            skills.dev_github_org_members,
            latest_scans.content_hash,
            latest_scans.scanner_name,
            latest_scans.scanner_version,
            latest_scans.risk_layer,
            latest_scans.scan_timestamp,
            latest_scans.risk_score,
            latest_scans.risk_level,
            latest_scans.findings_count,
            latest_scans.findings,
            latest_scans.raw_output
        FROM skills
        LEFT JOIN latest_scans ON latest_scans.skill_id = skills.id
        WHERE skills.id = ANY($1::text[])
        ORDER BY skills.id, latest_scans.scanner_name
        """,
        skill_ids,
    )

    dataset: dict[str, ReviewedSkillAnalysisEntry] = {}
    scans_by_skill: dict[str, list[ScanResult]] = {}
    for row in rows:
        skill_id = row["skill_id"]
        if skill_id not in dataset:
            dataset[skill_id] = ReviewedSkillAnalysisEntry(
                skill_id=skill_id,
                registry=row["registry"],
                source_url=row.get("source_url"),
                developer_github=row.get("developer_github"),
                github_owner_type=row.get("github_owner_type"),
                dev_github_account_age_days=row.get("dev_github_account_age_days"),
                dev_github_public_repos=row.get("dev_github_public_repos"),
                dev_github_contributions_last_year=row.get("dev_github_contributions_last_year"),
                dev_github_org_members=row.get("dev_github_org_members"),
                scans=[],
            )
            scans_by_skill[skill_id] = []

        if row.get("scanner_name"):
            scans_by_skill[skill_id].append(row_to_scan_result(row))

    return {
        skill_id: ReviewedSkillAnalysisEntry(
            skill_id=entry.skill_id,
            registry=entry.registry,
            source_url=entry.source_url,
            developer_github=entry.developer_github,
            github_owner_type=entry.github_owner_type,
            dev_github_account_age_days=entry.dev_github_account_age_days,
            dev_github_public_repos=entry.dev_github_public_repos,
            dev_github_contributions_last_year=entry.dev_github_contributions_last_year,
            dev_github_org_members=entry.dev_github_org_members,
            scans=scans_by_skill[skill_id],
        )
        for skill_id, entry in dataset.items()
    }


RISK_RANK_SQL = """
    CASE scan_results.risk_level
        WHEN 'CRITICAL' THEN 4
        WHEN 'HIGH' THEN 3
        WHEN 'MEDIUM' THEN 2
        WHEN 'LOW' THEN 1
        ELSE 0
    END
"""

RISK_LEVEL_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}


def _risk_rank(level: str | None) -> int:
    return RISK_LEVEL_ORDER.get(level or "", 0)


def _provenance_bucket(candidate: SuspiciousSkillsShCandidate) -> int:
    owner_type = candidate.github_owner_type
    age_days = candidate.dev_github_account_age_days
    public_repos = candidate.dev_github_public_repos
    org_members = candidate.dev_github_org_members
    stars = candidate.repo_stars

    if candidate.repo_archived is True:
        return 0
    if (
        (age_days is None or age_days <= 90)
        and (public_repos is None or public_repos <= 5)
        and (stars is None or stars <= 50)
    ):
        return 0
    if (
        (age_days is None or age_days <= 365)
        and (public_repos is None or public_repos <= 20)
        and (stars is None or stars <= 250)
    ):
        return 1
    if (
        owner_type == "Organization"
        and age_days is not None
        and age_days >= 365
        and (public_repos or 0) >= 100
        and (org_members or 0) >= 10
        and (stars or 0) >= 100
    ):
        return 4
    if (stars or 0) >= 1000:
        return 3
    return 2


def _provenance_sort_key(candidate: SuspiciousSkillsShCandidate) -> tuple[Any, ...]:
    return (
        _provenance_bucket(candidate),
        -(candidate.repo_archived is True),
        candidate.dev_github_account_age_days
        if candidate.dev_github_account_age_days is not None
        else 999999,
        candidate.dev_github_public_repos
        if candidate.dev_github_public_repos is not None
        else 999999,
        candidate.dev_github_org_members
        if candidate.dev_github_org_members is not None
        else 999999,
        candidate.repo_stars if candidate.repo_stars is not None else 999999,
        candidate.dev_github_contributions_last_year
        if candidate.dev_github_contributions_last_year is not None
        else 999999,
        candidate.skill_id,
    )


def _scanner_sort_key(candidate: SuspiciousSkillsShCandidate) -> tuple[Any, ...]:
    return (
        -candidate.scanner_count,
        -_risk_rank(candidate.max_risk_level),
        -(candidate.max_risk_score or -1.0),
        -candidate.scan_count,
        candidate.skill_id,
    )


def _single_source_sort_key(
    candidate: SuspiciousSkillsShCandidate,
    scanner_name: str,
) -> tuple[Any, ...]:
    scanner_score = candidate.scanner_scores.get(scanner_name)
    scanner_risk_level = candidate.scanner_risk_levels.get(scanner_name)
    return (
        0 if scanner_name in candidate.scanners else 1,
        -_risk_rank(scanner_risk_level),
        -(scanner_score if scanner_score is not None else -1.0),
        candidate.skill_id,
    )


def _combined_sort_key(candidate: SuspiciousSkillsShCandidate) -> tuple[Any, ...]:
    return (
        _provenance_bucket(candidate),
        -candidate.scanner_count,
        -_risk_rank(candidate.max_risk_level),
        -(candidate.max_risk_score or -1.0),
        candidate.repo_stars if candidate.repo_stars is not None else -1,
        candidate.dev_github_account_age_days
        if candidate.dev_github_account_age_days is not None
        else 999999,
        candidate.dev_github_public_repos
        if candidate.dev_github_public_repos is not None
        else 999999,
        candidate.dev_github_org_members
        if candidate.dev_github_org_members is not None
        else 999999,
        candidate.dev_github_contributions_last_year
        if candidate.dev_github_contributions_last_year is not None
        else 999999,
        -candidate.scan_count,
        candidate.skill_id,
    )


def _row_to_holdout_candidate(
    row: asyncpg.Record | dict[str, Any],
    *,
    queue: str,
) -> HoldoutCandidate:
    return HoldoutCandidate(
        skill_id=row["id"],
        queue=queue,
        source_url=row.get("source_url"),
        developer_github=row.get("developer_github"),
        dev_github_account_age_days=row.get("dev_github_account_age_days"),
        dev_github_public_repos=row.get("dev_github_public_repos"),
        current_ground_truth_label=row.get("ground_truth_label"),
        current_ground_truth_source=row.get("ground_truth_source"),
        current_ground_truth_detail=row.get("ground_truth_detail"),
        current_ground_truth_derived_from=row.get("ground_truth_derived_from") or [],
        scan_count=row.get("scan_count") or 0,
        scanners=list(row.get("scanners") or []),
        max_risk_level=row.get("max_risk_level"),
        max_risk_score=row.get("max_risk_score"),
    )


async def load_github_logins_for_skills(
    conn: asyncpg.Connection,
    *,
    registry: str | None = None,
    only_missing: bool = True,
    limit: int = 100,
) -> list[str]:
    """Load distinct developer GitHub logins from skills for profile enrichment."""
    where_clauses = ["developer_github IS NOT NULL", "developer_github != ''"]
    if registry:
        where_clauses.append("registry = $1")
    if only_missing:
        where_clauses.append(
            "("
            "dev_profile_raw IS NULL "
            "OR dev_profile_raw = 'null'::jsonb "
            "OR dev_profile_raw ->> 'github_owner_type' IS NULL "
            "OR ("
            "  dev_profile_raw ->> 'github_owner_type' = 'Organization' "
            "  AND dev_profile_raw ->> 'github_org_members' IS NULL"
            ")"
            ")"
        )

    sql = f"""
        SELECT developer_github, COUNT(*) AS skill_count
        FROM skills
        WHERE {' AND '.join(where_clauses)}
        GROUP BY developer_github
        ORDER BY skill_count DESC, developer_github
        LIMIT ${2 if registry else 1}
    """
    args: tuple[object, ...]
    if registry:
        args = (registry, limit)
    else:
        args = (limit,)

    rows = await conn.fetch(sql, *args)
    return [row["developer_github"] for row in rows]


async def load_recent_clawhub_detail_cache(
    conn: asyncpg.Connection,
    *,
    freshness_hours: int,
) -> dict[str, str | None]:
    """Load recently enriched ClawHub detail data keyed by slug/name."""
    rows = await conn.fetch(
        """
        SELECT DISTINCT ON (name)
            name,
            developer_github
        FROM skills
        WHERE registry = 'clawhub'
          AND updated_at >= NOW() - ($1 * INTERVAL '1 hour')
        ORDER BY name, updated_at DESC
        """,
        freshness_hours,
    )
    return {row["name"]: row.get("developer_github") for row in rows if row.get("name")}


async def load_skills_sh_partner_targets(
    conn: asyncpg.Connection,
    *,
    scanner_name: str,
    limit: int,
    only_missing: bool = True,
) -> list[HostedScanTarget]:
    """Load skills.sh skills with source URLs that can be enriched from provider pages."""
    not_exists_clause = ""
    args: list[object] = []
    if only_missing:
        args.append(scanner_name)
        not_exists_clause = (
            "AND NOT EXISTS ("
            "  SELECT 1 FROM scan_results sr "
            "  WHERE sr.skill_id = skills.id AND sr.scanner_name = $1"
            ")"
        )
    args.append(limit)
    limit_placeholder = f"${len(args)}"

    rows = await conn.fetch(
        f"""
        SELECT
            skills.id,
            skills.registry,
            skills.name,
            skills.version,
            skills.source_url,
            skills.content_hash
        FROM skills
        WHERE skills.registry = 'skills_sh'
          AND skills.source_url LIKE 'https://skills.sh/%'
          {not_exists_clause}
        ORDER BY skills.id
        LIMIT {limit_placeholder}
        """,
        *args,
    )
    return [_row_to_hosted_scan_target(row) for row in rows]


async def load_aguara_watch_targets(
    conn: asyncpg.Connection,
    *,
    registry: str,
    limit: int,
    only_missing: bool = True,
) -> list[HostedScanTarget]:
    """Load DB-backed skills that have a deterministic public Aguara Watch report URL."""
    args: list[object] = [registry]
    not_exists_clause = ""
    if only_missing:
        args.append("aguara_watch")
        not_exists_clause = (
            f"AND NOT EXISTS ("
            f"  SELECT 1 FROM scan_results sr "
            f"  WHERE sr.skill_id = skills.id AND sr.scanner_name = ${len(args)}"
            f")"
        )
    args.append(limit)
    limit_placeholder = f"${len(args)}"

    rows = await conn.fetch(
        f"""
        SELECT
            skills.id,
            skills.registry,
            skills.name,
            skills.version,
            skills.source_url,
            skills.content_hash
        FROM skills
        WHERE skills.registry = $1
          AND skills.source_url IS NOT NULL
          AND skills.source_url != ''
          {not_exists_clause}
        ORDER BY skills.id
        LIMIT {limit_placeholder}
        """,
        *args,
    )
    return [_row_to_hosted_scan_target(row) for row in rows]


async def load_clawsecure_match_targets(
    conn: asyncpg.Connection,
    *,
    only_missing: bool = True,
) -> list[HostedScanTarget]:
    """Load existing skills that can be matched against the ClawSecure registry feed."""
    args: list[object] = []
    not_exists_clause = ""
    if only_missing:
        args.append("clawsecure")
        not_exists_clause = (
            "AND NOT EXISTS ("
            "  SELECT 1 FROM scan_results sr "
            "  WHERE sr.skill_id = skills.id AND sr.scanner_name = $1"
            ")"
        )

    rows = await conn.fetch(
        f"""
        SELECT
            skills.id,
            skills.registry,
            skills.name,
            skills.version,
            skills.source_url,
            skills.content_hash
        FROM skills
        WHERE (
              (skills.registry = 'skills_sh' AND skills.source_url LIKE 'https://skills.sh/%')
           OR skills.registry = 'clawhub'
        )
          {not_exists_clause}
        ORDER BY skills.registry, skills.id
        """,
        *args,
    )
    return [_row_to_hosted_scan_target(row) for row in rows]


async def load_clawhub_owner_cache(conn: asyncpg.Connection) -> dict[str, str | None]:
    """Load all cached ClawHub owner mappings keyed by skill slug."""
    rows = await conn.fetch(
        """
        SELECT skill_slug, developer_github
        FROM clawhub_skill_owners
        ORDER BY skill_slug
        """
    )
    return {
        row["skill_slug"]: row.get("developer_github")
        for row in rows
        if row.get("skill_slug")
    }


async def load_clawhub_owner_enrichment_candidates(
    conn: asyncpg.Connection,
    *,
    limit: int = 100,
) -> list[ClawHubOwnerEnhancementCandidate]:
    """Load popular ClawHub skills whose provenance is missing or still weak."""
    rows = await conn.fetch(
        """
        SELECT
            skills.id,
            skills.name AS skill_slug,
            skills.developer_github,
            skills.dev_profile_raw ->> 'github_owner_type' AS github_owner_type,
            skills.dev_github_account_age_days,
            skills.dev_github_public_repos,
            popularity.installs_current,
            popularity.installs_all_time,
            popularity.downloads,
            popularity.stars AS popularity_stars
        FROM skills
        JOIN skill_popularity_metrics AS popularity
          ON popularity.skill_id = skills.id
         AND popularity.source_id = 'clawhub_metadata'
        LEFT JOIN clawhub_skill_owners AS owners
          ON owners.skill_slug = skills.name
        WHERE skills.registry = 'clawhub'
          AND (
              skills.developer_github IS NULL
              OR skills.dev_profile_raw IS NULL
              OR skills.dev_profile_raw = 'null'::jsonb
              OR skills.dev_profile_raw ->> 'github_owner_type' IS NULL
              OR skills.dev_github_account_age_days IS NULL
              OR skills.dev_github_public_repos IS NULL
          )
          AND owners.skill_slug IS NULL
        ORDER BY
            COALESCE(popularity.installs_current, 0) DESC,
            COALESCE(popularity.downloads, 0) DESC,
            COALESCE(popularity.stars, 0) DESC,
            skills.id
        LIMIT $1
        """,
        limit,
    )
    return [
        ClawHubOwnerEnhancementCandidate(
            skill_id=row["id"],
            skill_slug=row["skill_slug"],
            installs_current=row.get("installs_current"),
            installs_all_time=row.get("installs_all_time"),
            downloads=row.get("downloads"),
            popularity_stars=row.get("popularity_stars"),
            developer_github=row.get("developer_github"),
            github_owner_type=row.get("github_owner_type"),
            dev_github_account_age_days=row.get("dev_github_account_age_days"),
            dev_github_public_repos=row.get("dev_github_public_repos"),
        )
        for row in rows
    ]


async def load_github_repositories_for_skills(
    conn: asyncpg.Connection,
    *,
    registry: str | None = None,
    only_missing: bool = True,
    limit: int = 100,
) -> list[str]:
    """Load distinct owner/repo names derived from skill source URLs."""
    where_clauses = ["source_url IS NOT NULL", "source_url != ''"]
    args: tuple[object, ...] = ()
    if registry:
        where_clauses.append("registry = $1")
        args = (registry,)

    rows = await conn.fetch(
        f"""
        SELECT source_url
        FROM skills
        WHERE {' AND '.join(where_clauses)}
        """,
        *args,
    )
    repo_names: list[str] = []
    seen: set[str] = set()
    for row in rows:
        repo_full_name = extract_github_repo_full_name(row.get("source_url"))
        if repo_full_name and repo_full_name not in seen:
            seen.add(repo_full_name)
            repo_names.append(repo_full_name)

    if only_missing and repo_names:
        existing_rows = await conn.fetch(
            "SELECT repo_full_name FROM github_repos WHERE repo_full_name = ANY($1::text[])",
            repo_names,
        )
        existing = {row["repo_full_name"] for row in existing_rows}
        repo_names = [
            repo_full_name
            for repo_full_name in repo_names
            if repo_full_name not in existing
        ]

    return repo_names[:limit]


async def load_holdout_candidates(
    conn: asyncpg.Connection,
    *,
    malicious_limit: int = 15,
    safe_limit: int = 15,
) -> dict[str, list[HoldoutCandidate]]:
    """Load candidate skills for manual holdout review."""
    base_select = """
        SELECT
            skills.id,
            skills.source_url,
            skills.developer_github,
            skills.dev_github_account_age_days,
            skills.dev_github_public_repos,
            skills.ground_truth_label,
            skills.ground_truth_source,
            skills.ground_truth_detail,
            skills.ground_truth_derived_from,
            COUNT(scan_results.id) AS scan_count,
            MAX(scan_results.risk_score) AS max_risk_score,
            CASE MAX(
                CASE scan_results.risk_level
                    WHEN 'CRITICAL' THEN 4
                    WHEN 'HIGH' THEN 3
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 1
                    ELSE 0
                END
            )
                WHEN 4 THEN 'CRITICAL'
                WHEN 3 THEN 'HIGH'
                WHEN 2 THEN 'MEDIUM'
                WHEN 1 THEN 'LOW'
                ELSE NULL
            END AS max_risk_level,
            ARRAY_AGG(DISTINCT scan_results.scanner_name)
                FILTER (WHERE scan_results.scanner_name IS NOT NULL) AS scanners
        FROM skills
        LEFT JOIN scan_results ON skills.id = scan_results.skill_id
        WHERE skills.in_holdout_set = FALSE
    """
    group_by = """
        GROUP BY
            skills.id,
            skills.source_url,
            skills.developer_github,
            skills.dev_github_account_age_days,
            skills.dev_github_public_repos,
            skills.ground_truth_label,
            skills.ground_truth_source,
            skills.ground_truth_detail,
            skills.ground_truth_derived_from
    """
    malicious_rows = await conn.fetch(
        f"""
        {base_select}
          AND COALESCE(skills.ground_truth_label, 'UNKNOWN') != 'SAFE'
        {group_by}
        HAVING skills.ground_truth_label = 'MALICIOUS' OR COUNT(scan_results.id) > 0
        ORDER BY
            CASE
                WHEN skills.ground_truth_label = 'MALICIOUS' THEN 0
                WHEN COALESCE(skills.dev_github_account_age_days, 999999) <= 30 THEN 1
                ELSE 2
            END,
            CASE MAX(
                CASE scan_results.risk_level
                    WHEN 'CRITICAL' THEN 4
                    WHEN 'HIGH' THEN 3
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 1
                    ELSE 0
                END
            )
                WHEN 4 THEN 4
                WHEN 3 THEN 3
                WHEN 2 THEN 2
                WHEN 1 THEN 1
                ELSE 0
            END DESC,
            MAX(scan_results.risk_score) DESC NULLS LAST,
            skills.dev_github_account_age_days ASC NULLS LAST,
            scan_count DESC,
            skills.id
        LIMIT $1
        """,
        malicious_limit,
    )
    safe_rows = await conn.fetch(
        f"""
        {base_select}
          AND COALESCE(skills.ground_truth_label, 'UNKNOWN') IN ('SAFE', 'UNKNOWN')
        {group_by}
        ORDER BY
            skills.dev_github_public_repos DESC NULLS LAST,
            skills.dev_github_account_age_days DESC NULLS LAST,
            MAX(scan_results.risk_score) ASC NULLS FIRST,
            scan_count DESC,
            skills.id
        LIMIT $1
        """,
        safe_limit,
    )
    return {
        "malicious": [
            _row_to_holdout_candidate(row, queue="malicious")
            for row in malicious_rows
        ],
        "safe": [
            _row_to_holdout_candidate(row, queue="safe")
            for row in safe_rows
        ],
    }


def _row_to_suspicious_clawhub_candidate(
    row: asyncpg.Record | dict[str, Any],
) -> SuspiciousClawHubCandidate:
    return SuspiciousClawHubCandidate(
        skill_id=row["id"],
        source_url=row.get("source_url"),
        developer_github=row.get("developer_github"),
        dev_github_account_age_days=row.get("dev_github_account_age_days"),
        dev_github_public_repos=row.get("dev_github_public_repos"),
        dev_github_contributions_last_year=row.get("dev_github_contributions_last_year"),
        installs_current=row.get("installs_current"),
        installs_all_time=row.get("installs_all_time"),
        downloads=row.get("downloads"),
        popularity_stars=row.get("popularity_stars"),
        scan_count=row.get("scan_count") or 0,
        scanners=list(row.get("scanners") or []),
        max_risk_level=row.get("max_risk_level"),
        max_risk_score=row.get("max_risk_score"),
    )


def _jsonb_to_dict(value: Any) -> dict:
    """Convert a JSONB value from asyncpg (returned as str) to a dict."""
    if value is None:
        return {}
    if isinstance(value, str):
        return json.loads(value)
    if isinstance(value, dict):
        return value
    return {}


def _row_to_suspicious_skills_sh_candidate(
    row: asyncpg.Record | dict[str, Any],
) -> SuspiciousSkillsShCandidate:
    return SuspiciousSkillsShCandidate(
        skill_id=row["id"],
        source_url=row.get("source_url"),
        developer_github=row.get("developer_github"),
        github_owner_type=row.get("github_owner_type"),
        dev_github_account_age_days=row.get("dev_github_account_age_days"),
        dev_github_public_repos=row.get("dev_github_public_repos"),
        dev_github_contributions_last_year=row.get("dev_github_contributions_last_year"),
        dev_github_org_members=row.get("dev_github_org_members"),
        repo_stars=row.get("repo_stars"),
        repo_forks=row.get("repo_forks"),
        repo_archived=row.get("repo_archived"),
        scan_count=row.get("scan_count") or 0,
        scanner_count=row.get("scanner_count") or 0,
        scanners=list(row.get("scanners") or []),
        scanner_scores=_jsonb_to_dict(row.get("scanner_scores")),
        scanner_risk_levels=_jsonb_to_dict(row.get("scanner_risk_levels")),
        max_risk_level=row.get("max_risk_level"),
        max_risk_score=row.get("max_risk_score"),
    )


async def load_suspicious_clawhub_candidates(
    conn: asyncpg.Connection,
    *,
    max_account_age_days: int = 30,
    limit: int = 25,
    require_scans: bool = False,
    known_github_only: bool = False,
) -> list[SuspiciousClawHubCandidate]:
    """Load suspicious candidates from the current ClawHub ingest cohort."""
    having_clause = "HAVING COUNT(latest_scans.id) > 0" if require_scans else ""
    known_github_clause = ""
    if known_github_only:
        known_github_clause = """
          AND skills.dev_profile_raw IS NOT NULL
          AND skills.dev_profile_raw != 'null'::jsonb
          AND (
              skills.dev_github_account_age_days IS NOT NULL
              OR skills.dev_github_public_repos IS NOT NULL
          )
        """
    rows = await conn.fetch(
        f"""
        WITH latest_scans AS (
            SELECT DISTINCT ON (sr.skill_id, sr.scanner_name)
                sr.skill_id,
                sr.scanner_name,
                sr.risk_score,
                sr.risk_level,
                sr.id
            FROM scan_results AS sr
            ORDER BY sr.skill_id, sr.scanner_name, sr.scan_timestamp DESC, sr.id DESC
        )
        SELECT
            skills.id,
            skills.source_url,
            skills.developer_github,
            skills.dev_profile_raw ->> 'github_owner_type' AS github_owner_type,
            skills.dev_github_account_age_days,
            skills.dev_github_public_repos,
            skills.dev_github_contributions_last_year,
            popularity.installs_current,
            popularity.installs_all_time,
            popularity.downloads,
            popularity.stars AS popularity_stars,
            NULLIF(skills.dev_profile_raw ->> 'github_org_members', '')::int
                AS dev_github_org_members,
            COUNT(latest_scans.id) AS scan_count,
            MAX(latest_scans.risk_score) AS max_risk_score,
            CASE MAX({RISK_RANK_SQL.replace("scan_results", "latest_scans")})
                WHEN 4 THEN 'CRITICAL'
                WHEN 3 THEN 'HIGH'
                WHEN 2 THEN 'MEDIUM'
                WHEN 1 THEN 'LOW'
                ELSE NULL
            END AS max_risk_level,
            ARRAY_AGG(DISTINCT latest_scans.scanner_name)
                FILTER (WHERE latest_scans.scanner_name IS NOT NULL) AS scanners
        FROM skills
        LEFT JOIN latest_scans ON skills.id = latest_scans.skill_id
        LEFT JOIN skill_popularity_metrics AS popularity
            ON popularity.skill_id = skills.id
           AND popularity.source_id = 'clawhub_metadata'
        WHERE skills.registry = 'clawhub'
          AND skills.developer_github IS NOT NULL
          {known_github_clause}
          AND (
              skills.dev_github_account_age_days IS NULL
              OR skills.dev_github_account_age_days <= $1
          )
          AND skills.in_holdout_set = FALSE
        GROUP BY
            skills.id,
            skills.source_url,
            skills.developer_github,
            skills.dev_profile_raw ->> 'github_owner_type',
            popularity.installs_current,
            popularity.installs_all_time,
            popularity.downloads,
            popularity.stars,
            NULLIF(skills.dev_profile_raw ->> 'github_org_members', '')::int,
            skills.dev_github_account_age_days,
            skills.dev_github_public_repos,
            skills.dev_github_contributions_last_year
        {having_clause}
        ORDER BY
            CASE
                WHEN skills.dev_profile_raw IS NOT NULL
                 AND skills.dev_profile_raw != 'null'::jsonb
                 AND (
                     skills.dev_github_account_age_days IS NOT NULL
                     OR skills.dev_github_public_repos IS NOT NULL
                )
                THEN 0
                ELSE 1
            END ASC,
            COALESCE(popularity.installs_current, 0) DESC,
            COALESCE(popularity.downloads, 0) DESC,
            COALESCE(popularity.stars, 0) DESC,
            COALESCE(skills.dev_github_account_age_days, 999999) ASC,
            COALESCE(skills.dev_github_public_repos, 999999) ASC,
            COALESCE(skills.dev_github_contributions_last_year, 999999) ASC,
            MAX({RISK_RANK_SQL.replace("scan_results", "latest_scans")}) DESC,
            MAX(latest_scans.risk_score) DESC NULLS LAST,
            COUNT(latest_scans.id) DESC,
            skills.id
        LIMIT $2
        """,
        max_account_age_days,
        limit,
    )
    return [_row_to_suspicious_clawhub_candidate(row) for row in rows]


async def load_suspicious_skills_sh_candidates(
    conn: asyncpg.Connection,
    *,
    limit: int | None = 25,
    max_account_age_days: int | None = None,
) -> list[SuspiciousSkillsShCandidate]:
    """Load suspicious skills.sh candidates ranked by scanner and maintainer signals."""
    age_clause = ""
    limit_clause = ""
    args: list[object] = []
    if max_account_age_days is None:
        pass
    else:
        age_clause = """
          AND (
              skills.dev_github_account_age_days IS NULL
              OR skills.dev_github_account_age_days <= $1
          )
        """
        args.append(max_account_age_days)

    if limit is not None:
        args.append(limit)
        limit_clause = f"\n        LIMIT ${len(args)}"

    rows = await conn.fetch(
        f"""
        WITH latest_scans AS (
            SELECT DISTINCT ON (sr.skill_id, sr.scanner_name)
                sr.skill_id,
                sr.scanner_name,
                sr.risk_score,
                sr.risk_level,
                sr.id
            FROM scan_results AS sr
            ORDER BY sr.skill_id, sr.scanner_name, sr.scan_timestamp DESC, sr.id DESC
        )
        SELECT
            skills.id,
            skills.source_url,
            skills.developer_github,
            skills.dev_profile_raw ->> 'github_owner_type' AS github_owner_type,
            skills.dev_github_account_age_days,
            skills.dev_github_public_repos,
            skills.dev_github_contributions_last_year,
            NULLIF(skills.dev_profile_raw ->> 'github_org_members', '')::int
                AS dev_github_org_members,
            github_repos.stars AS repo_stars,
            github_repos.forks AS repo_forks,
            github_repos.archived AS repo_archived,
            COUNT(latest_scans.id) AS scan_count,
            COUNT(DISTINCT latest_scans.scanner_name) AS scanner_count,
            jsonb_object_agg(
                latest_scans.scanner_name,
                latest_scans.risk_score
            ) FILTER (WHERE latest_scans.scanner_name IS NOT NULL) AS scanner_scores,
            jsonb_object_agg(
                latest_scans.scanner_name,
                latest_scans.risk_level
            ) FILTER (WHERE latest_scans.scanner_name IS NOT NULL) AS scanner_risk_levels,
            MAX(latest_scans.risk_score) AS max_risk_score,
            CASE MAX({RISK_RANK_SQL.replace("scan_results", "latest_scans")})
                WHEN 4 THEN 'CRITICAL'
                WHEN 3 THEN 'HIGH'
                WHEN 2 THEN 'MEDIUM'
                WHEN 1 THEN 'LOW'
                ELSE NULL
            END AS max_risk_level,
            ARRAY_AGG(DISTINCT latest_scans.scanner_name)
                FILTER (WHERE latest_scans.scanner_name IS NOT NULL) AS scanners
        FROM skills
        LEFT JOIN latest_scans ON skills.id = latest_scans.skill_id
        LEFT JOIN github_repos ON github_repos.repo_full_name = (
            CASE
                WHEN skills.source_url LIKE 'https://skills.sh/%'
                THEN split_part(
                    regexp_replace(skills.source_url, '^https://skills\\.sh/', ''),
                    '/',
                    1
                )
                  || '/' ||
                  split_part(
                      regexp_replace(skills.source_url, '^https://skills\\.sh/', ''),
                      '/',
                      2
                  )
                WHEN skills.source_url LIKE 'https://github.com/%'
                THEN split_part(
                    regexp_replace(skills.source_url, '^https://github\\.com/', ''),
                    '/',
                    1
                )
                  || '/' ||
                  split_part(
                      regexp_replace(skills.source_url, '^https://github\\.com/', ''),
                      '/',
                      2
                  )
                ELSE NULL
            END
        )
        WHERE skills.registry = 'skills_sh'
          AND skills.developer_github IS NOT NULL
          AND skills.in_holdout_set = FALSE
          AND COALESCE(skills.ground_truth_label, 'UNKNOWN') != 'SAFE'
          {age_clause}
        GROUP BY
            skills.id,
            skills.source_url,
            skills.developer_github,
            skills.dev_profile_raw ->> 'github_owner_type',
            NULLIF(skills.dev_profile_raw ->> 'github_org_members', '')::int,
            skills.dev_github_account_age_days,
            skills.dev_github_public_repos,
            skills.dev_github_contributions_last_year,
            github_repos.stars,
            github_repos.forks,
            github_repos.archived
        HAVING COUNT(latest_scans.id) > 0
        ORDER BY skills.id
        {limit_clause}
        """,
        *args,
    )
    candidates = [_row_to_suspicious_skills_sh_candidate(row) for row in rows]
    return sorted(candidates, key=_combined_sort_key)


async def build_skills_sh_signal_report(
    conn: asyncpg.Connection,
    *,
    top_n: int = 25,
    max_account_age_days: int | None = None,
) -> SkillsShSignalReport:
    """Compare the combined suspicious ranking against scanner-only and provenance-only lists."""
    candidates = await load_suspicious_skills_sh_candidates(
        conn,
        limit=None,
        max_account_age_days=max_account_age_days,
    )
    combined = sorted(candidates, key=_combined_sort_key)
    scanner_only = sorted(candidates, key=_scanner_sort_key)
    provenance_only = sorted(candidates, key=_provenance_sort_key)
    single_source_rankings = {
        scanner_name: sorted(
            candidates,
            key=lambda candidate, name=scanner_name: _single_source_sort_key(candidate, name),
        )
        for scanner_name in SINGLE_SOURCE_SCANNERS
    }

    scanner_ranks = {
        candidate.skill_id: index
        for index, candidate in enumerate(scanner_only, start=1)
    }
    provenance_ranks = {
        candidate.skill_id: index
        for index, candidate in enumerate(provenance_only, start=1)
    }
    single_source_rank_sets = {
        scanner_name: {
            candidate.skill_id
            for candidate in ranking[:top_n]
            if scanner_name in candidate.scanners
        }
        for scanner_name, ranking in single_source_rankings.items()
    }

    rows: list[SkillsShSignalReportRow] = []
    combined_only_count = 0
    aggregated_unique_count = 0
    disagreement_count = 0
    for combined_rank, candidate in enumerate(combined[:top_n], start=1):
        scanner_rank = scanner_ranks[candidate.skill_id]
        provenance_rank = provenance_ranks[candidate.skill_id]
        requires_combined = scanner_rank > top_n and provenance_rank > top_n
        single_source_hits = [
            scanner_name
            for scanner_name, top_ids in single_source_rank_sets.items()
            if candidate.skill_id in top_ids
        ]
        could_single_source_find = bool(single_source_hits)
        source_scanner_count = sum(
            1
            for scanner_name in SINGLE_SOURCE_SCANNERS
            if scanner_name in candidate.scanners
        )
        scanner_disagreement = 0 < source_scanner_count < len(SINGLE_SOURCE_SCANNERS)
        if requires_combined:
            combined_only_count += 1
        if not could_single_source_find:
            aggregated_unique_count += 1
        if scanner_disagreement:
            disagreement_count += 1
        rows.append(
            SkillsShSignalReportRow(
                skill_id=candidate.skill_id,
                developer_github=candidate.developer_github,
                github_owner_type=candidate.github_owner_type,
                dev_github_account_age_days=candidate.dev_github_account_age_days,
                dev_github_public_repos=candidate.dev_github_public_repos,
                dev_github_org_members=candidate.dev_github_org_members,
                repo_stars=candidate.repo_stars,
                scanner_count=candidate.scanner_count,
                scan_count=candidate.scan_count,
                scanners=candidate.scanners,
                max_risk_level=candidate.max_risk_level,
                max_risk_score=candidate.max_risk_score,
                combined_rank=combined_rank,
                scanner_only_rank=scanner_rank,
                provenance_only_rank=provenance_rank,
                requires_combined_signals=requires_combined,
                single_source_hits=single_source_hits,
                could_single_source_find=could_single_source_find,
                scanner_disagreement=scanner_disagreement,
            )
        )

    top_count = len(rows)
    combined_only_share = combined_only_count / top_count if top_count else 0.0
    aggregated_unique_share = aggregated_unique_count / top_count if top_count else 0.0
    disagreement_share = disagreement_count / top_count if top_count else 0.0
    return SkillsShSignalReport(
        top_n=top_n,
        total_candidates=len(candidates),
        combined_only_count=combined_only_count,
        combined_only_share=combined_only_share,
        aggregated_unique_count=aggregated_unique_count,
        aggregated_unique_share=aggregated_unique_share,
        disagreement_count=disagreement_count,
        disagreement_share=disagreement_share,
        single_source_top_counts={
            scanner_name: len(top_ids)
            for scanner_name, top_ids in single_source_rank_sets.items()
        },
        single_source_overlap_counts={
            scanner_name: sum(
                1 for row in rows if row.skill_id in single_source_rank_sets[scanner_name]
            )
            for scanner_name in SINGLE_SOURCE_SCANNERS
        },
        rows=rows,
    )


async def apply_holdout_decisions(
    conn: asyncpg.Connection,
    decisions: list[HoldoutDecision],
) -> int:
    """Persist manual holdout review decisions."""
    for decision in decisions:
        await conn.execute(
            """
            UPDATE skills
            SET
                ground_truth_label = $2,
                ground_truth_source = 'manual_audit',
                ground_truth_detail = $3,
                ground_truth_derived_from = $4::jsonb,
                in_holdout_set = $5,
                updated_at = NOW()
            WHERE id = $1
            """,
            decision.skill_id,
            decision.label.value,
            decision.detail,
            _jsonb(decision.derived_from or []),
            decision.in_holdout_set,
        )
    return len(decisions)


async def load_holdout_status(conn: asyncpg.Connection) -> HoldoutStatus:
    """Summarize current holdout progress and remaining candidate backlog."""
    row = await conn.fetchrow(
        """
        SELECT
            COUNT(*) FILTER (
                WHERE in_holdout_set = TRUE AND ground_truth_label = 'MALICIOUS'
            ) AS holdout_malicious,
            COUNT(*) FILTER (
                WHERE in_holdout_set = TRUE AND ground_truth_label = 'SAFE'
            ) AS holdout_safe,
            COUNT(*) FILTER (
                WHERE in_holdout_set = TRUE AND ground_truth_label IN ('MALICIOUS', 'SAFE')
            ) AS holdout_total,
            COUNT(*) FILTER (
                WHERE ground_truth_source = 'manual_audit'
                  AND in_holdout_set = FALSE
                  AND ground_truth_label = 'SUSPICIOUS'
            ) AS reviewed_suspicious,
            COUNT(*) FILTER (
                WHERE in_holdout_set = FALSE AND ground_truth_label = 'MALICIOUS'
            ) AS pending_malicious_candidates,
            COUNT(*) FILTER (
                WHERE in_holdout_set = FALSE
                  AND COALESCE(ground_truth_label, 'UNKNOWN') IN ('SAFE', 'UNKNOWN')
            ) AS pending_safe_candidates
        FROM skills
        """
    )
    return HoldoutStatus(
        holdout_malicious=row["holdout_malicious"] or 0,
        holdout_safe=row["holdout_safe"] or 0,
        holdout_total=row["holdout_total"] or 0,
        reviewed_suspicious=row["reviewed_suspicious"] or 0,
        pending_malicious_candidates=row["pending_malicious_candidates"] or 0,
        pending_safe_candidates=row["pending_safe_candidates"] or 0,
    )


async def load_holdout_review_package(
    conn: asyncpg.Connection,
    skill_id: str,
) -> HoldoutReviewPackage:
    """Load one skill plus scan context for manual holdout review."""
    skill = await conn.fetchrow(
        """
        SELECT
            id,
            registry,
            name,
            version,
            source_url,
            description,
            developer_github,
            dev_github_account_age_days,
            dev_github_public_repos,
            dev_github_contributions_last_year,
            ground_truth_label,
            ground_truth_source,
            ground_truth_detail,
            ground_truth_derived_from
        FROM skills
        WHERE id = $1
        """,
        skill_id,
    )
    if skill is None:
        raise ValueError(f"unknown skill_id: {skill_id}")

    scan_rows = await conn.fetch(
        """
        SELECT
            scanner_name,
            risk_layer,
            risk_level,
            risk_score,
            findings_count,
            scan_timestamp,
            findings
        FROM scan_results
        WHERE skill_id = $1
        ORDER BY scan_timestamp DESC, scanner_name
        """,
        skill_id,
    )

    scans = [
        {
            "scanner_name": row["scanner_name"],
            "risk_layer": row["risk_layer"],
            "risk_level": row["risk_level"],
            "risk_score": row["risk_score"],
            "findings_count": row["findings_count"],
            "scan_timestamp": (
                row["scan_timestamp"].isoformat() if row["scan_timestamp"] else None
            ),
            "findings": row["findings"] or [],
        }
        for row in scan_rows
    ]

    return HoldoutReviewPackage(
        skill_id=skill["id"],
        registry=skill["registry"],
        name=skill["name"],
        version=skill["version"],
        source_url=skill["source_url"],
        description=skill["description"],
        developer_github=skill["developer_github"],
        dev_github_account_age_days=skill["dev_github_account_age_days"],
        dev_github_public_repos=skill["dev_github_public_repos"],
        dev_github_contributions_last_year=skill["dev_github_contributions_last_year"],
        current_ground_truth_label=skill["ground_truth_label"],
        current_ground_truth_source=skill["ground_truth_source"],
        current_ground_truth_detail=skill["ground_truth_detail"],
        current_ground_truth_derived_from=skill["ground_truth_derived_from"] or [],
        scans=scans,
    )
