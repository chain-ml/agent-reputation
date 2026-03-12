"""Persistence and load helpers for normalized public-source data."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import asyncpg

from agent_rep.db import upsert_data_source
from agent_rep.ingest.base import DataSourceCheck, GroundTruthLabel, SkillRecord
from agent_rep.ingest.pipeline import PublicSourceBatch
from agent_rep.models import Finding, RiskLayer, ScanResult, Severity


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
        _jsonb(skill.dev_profile_raw),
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
    )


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
          AND skills.ground_truth_label = 'MALICIOUS'
        {group_by}
        ORDER BY scan_count DESC, skills.id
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
