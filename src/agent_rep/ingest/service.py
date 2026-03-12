"""Orchestration helpers for public-source ingestion."""

from __future__ import annotations

from dataclasses import dataclass

import asyncpg
import httpx

from agent_rep.ingest.fetch import PublicIngestLocations, load_public_batches
from agent_rep.ingest.repository import persist_public_batch


@dataclass(frozen=True)
class PublicIngestResult:
    """Summary of one end-to-end public-source ingest run."""

    sources_loaded: int
    source_ids: list[str]
    skills_upserted: int
    scans_inserted: int
    github_profiles_applied: int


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

    return PublicIngestResult(
        sources_loaded=len(batches),
        source_ids=source_ids,
        skills_upserted=skills_upserted,
        scans_inserted=scans_inserted,
        github_profiles_applied=github_profiles_applied,
    )
