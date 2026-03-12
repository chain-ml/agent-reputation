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
) -> tuple[dict[str, list[ScanResult]], dict[str, bool]]:
    """Load scan rows plus MALICIOUS/SAFE labels for evaluation."""
    where_clauses = ["skills.ground_truth_label IN ('MALICIOUS', 'SAFE')"]
    if holdout_only:
        where_clauses.append("skills.in_holdout_set = TRUE")

    rows = await conn.fetch(
        f"""
        SELECT
            scan_results.skill_id,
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
            skills.ground_truth_label
        FROM scan_results
        JOIN skills ON skills.id = scan_results.skill_id
        WHERE {' AND '.join(where_clauses)}
        ORDER BY scan_results.skill_id, scan_results.scan_timestamp
        """
    )

    dataset: dict[str, list[ScanResult]] = {}
    truth: dict[str, bool] = {}
    for row in rows:
        dataset.setdefault(row["skill_id"], []).append(row_to_scan_result(row))
        truth[row["skill_id"]] = row["ground_truth_label"] == GroundTruthLabel.MALICIOUS.value
    return dataset, truth
