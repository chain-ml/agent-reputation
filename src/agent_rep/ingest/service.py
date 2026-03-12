"""Orchestration helpers for public-source ingestion."""

from __future__ import annotations

from dataclasses import dataclass

import asyncpg
import httpx

from agent_rep.ingest.api_clients import (
    PublicApiConfig,
    fetch_public_api_outcomes,
    probe_public_api_sources,
)
from agent_rep.ingest.base import DataSourceCheck
from agent_rep.ingest.fetch import PublicIngestLocations, load_public_batches
from agent_rep.ingest.repository import persist_public_batch, record_data_source_check


@dataclass(frozen=True)
class PersistedBatchSummary:
    """Counts produced by persisting one or more normalized batches."""

    skills_upserted: int
    scans_inserted: int
    github_profiles_applied: int


@dataclass(frozen=True)
class PublicIngestResult:
    """Summary of one end-to-end public-source ingest run."""

    sources_loaded: int
    source_ids: list[str]
    skills_upserted: int
    scans_inserted: int
    github_profiles_applied: int
    failed_source_ids: list[str]


@dataclass(frozen=True)
class SourceProbeResult:
    """Summary of a Day 0 source probe run."""

    checks: list[DataSourceCheck]

    @property
    def available(self) -> int:
        return sum(1 for check in self.checks if check.status.value == "available")


async def _persist_batches(
    conn: asyncpg.Connection,
    batches,
) -> tuple[list[str], PersistedBatchSummary]:
    source_ids: list[str] = []
    skills_upserted = 0
    scans_inserted = 0
    github_profiles_applied = 0

    for batch in batches:
        counts = await persist_public_batch(conn, batch)
        source_ids.append(batch.source_check.source_id)
        skills_upserted += counts.skills_upserted
        scans_inserted += counts.scans_inserted
        github_profiles_applied += counts.github_profiles_applied

    return source_ids, PersistedBatchSummary(
        skills_upserted=skills_upserted,
        scans_inserted=scans_inserted,
        github_profiles_applied=github_profiles_applied,
    )


def _result_from_summary(
    source_ids: list[str],
    summary: PersistedBatchSummary,
    *,
    failed_source_ids: list[str] | None = None,
) -> PublicIngestResult:
    return PublicIngestResult(
        sources_loaded=len(source_ids),
        source_ids=source_ids,
        skills_upserted=summary.skills_upserted,
        scans_inserted=summary.scans_inserted,
        github_profiles_applied=summary.github_profiles_applied,
        failed_source_ids=failed_source_ids or [],
    )


async def ingest_public_sources(
    conn: asyncpg.Connection,
    locations: PublicIngestLocations,
    *,
    client: httpx.AsyncClient | None = None,
) -> PublicIngestResult:
    """Load configured public sources and persist them into PostgreSQL."""
    batches = await load_public_batches(locations, client=client)
    if not batches:
        raise ValueError("at least one public source location is required")
    source_ids, summary = await _persist_batches(conn, batches)
    return _result_from_summary(source_ids, summary)


async def ingest_public_api_sources(
    conn: asyncpg.Connection,
    config: PublicApiConfig,
    *,
    client: httpx.AsyncClient | None = None,
) -> PublicIngestResult:
    """Fetch configured public APIs and persist them into PostgreSQL."""
    outcomes = await fetch_public_api_outcomes(config, client=client)
    if not outcomes:
        raise ValueError("at least one API source must be configured")

    batches = [outcome.batch for outcome in outcomes if outcome.batch is not None]
    failed_checks = [outcome.error for outcome in outcomes if outcome.error is not None]

    for check in failed_checks:
        await record_data_source_check(conn, check)

    if batches:
        source_ids, summary = await _persist_batches(conn, batches)
    else:
        source_ids, summary = [], PersistedBatchSummary(
            skills_upserted=0,
            scans_inserted=0,
            github_profiles_applied=0,
        )
    return _result_from_summary(
        source_ids,
        summary,
        failed_source_ids=[check.source_id for check in failed_checks],
    )


async def probe_sources(
    conn: asyncpg.Connection,
    config: PublicApiConfig,
    *,
    client: httpx.AsyncClient | None = None,
) -> SourceProbeResult:
    """Run Day 0 probes and persist source availability results."""
    checks = await probe_public_api_sources(config, client=client)
    if not checks:
        raise ValueError("at least one API source must be configured")

    for check in checks:
        await record_data_source_check(conn, check)

    return SourceProbeResult(checks=checks)
