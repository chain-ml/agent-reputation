"""Orchestration helpers for public-source ingestion."""

from __future__ import annotations

from dataclasses import dataclass

import asyncpg
import httpx

from agent_rep.ingest.api_clients import (
    ClawHubOwnerClient,
    GitHubProfilesClient,
    GitHubReposClient,
    PublicApiConfig,
    fetch_public_api_outcomes,
    probe_public_api_sources,
)
from agent_rep.ingest.base import DataSourceCheck
from agent_rep.ingest.fetch import PublicIngestLocations, load_public_batches
from agent_rep.ingest.repository import (
    apply_clawhub_owner,
    load_clawhub_owner_cache,
    load_clawhub_owner_enrichment_candidates,
    load_github_logins_for_skills,
    load_github_repositories_for_skills,
    persist_public_batch,
    record_data_source_check,
    upsert_clawhub_owner,
    upsert_github_repo,
)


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


@dataclass(frozen=True)
class GitHubRepoIngestResult:
    """Summary of one GitHub repository metadata enrichment run."""

    repos_requested: int
    repos_updated: int


@dataclass(frozen=True)
class ClawHubOwnerEnhancementResult:
    """Summary of one targeted ClawHub owner enrichment run."""

    candidates_selected: int
    owners_cached: int
    owners_applied: int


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
    clawhub_detail_cache: dict[str, str | None] | None = None
    if config.clawhub_url:
        clawhub_detail_cache = await load_clawhub_owner_cache(conn)

    outcomes = await fetch_public_api_outcomes(
        config,
        client=client,
        clawhub_detail_cache=clawhub_detail_cache,
    )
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


async def enhance_clawhub_owners(
    conn: asyncpg.Connection,
    *,
    clawhub_url: str,
    token: str | None = None,
    top_n: int = 100,
    concurrency: int = 2,
    client: httpx.AsyncClient | None = None,
) -> ClawHubOwnerEnhancementResult:
    """Fetch and cache ClawHub owner handles for the most popular weak-provenance skills."""
    candidates = await load_clawhub_owner_enrichment_candidates(conn, limit=top_n)
    if not candidates:
        return ClawHubOwnerEnhancementResult(
            candidates_selected=0,
            owners_cached=0,
            owners_applied=0,
        )

    source_client = ClawHubOwnerClient(
        base_url=clawhub_url,
        token=token,
        slugs=tuple(candidate.skill_slug for candidate in candidates),
        concurrency=concurrency,
    )

    async def _run(active_client: httpx.AsyncClient) -> ClawHubOwnerEnhancementResult:
        owners = await source_client.fetch_owner_records(active_client)
        applied = 0
        for _, owner in owners:
            await upsert_clawhub_owner(conn, owner)
            await apply_clawhub_owner(conn, owner)
            applied += 1
        return ClawHubOwnerEnhancementResult(
            candidates_selected=len(candidates),
            owners_cached=len(owners),
            owners_applied=applied,
        )

    if client is not None:
        return await _run(client)

    async with httpx.AsyncClient(timeout=30.0) as transient_client:
        return await _run(transient_client)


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


async def ingest_github_profiles_for_skills(
    conn: asyncpg.Connection,
    *,
    graphql_url: str,
    token: str,
    registry: str | None = None,
    only_missing: bool = True,
    limit: int = 100,
    client: httpx.AsyncClient | None = None,
) -> PublicIngestResult:
    """Fetch GitHub profiles for developers already referenced in the skills table."""
    logins = await load_github_logins_for_skills(
        conn,
        registry=registry,
        only_missing=only_missing,
        limit=limit,
    )
    if not logins:
        return PublicIngestResult(
            sources_loaded=0,
            source_ids=[],
            skills_upserted=0,
            scans_inserted=0,
            github_profiles_applied=0,
            failed_source_ids=[],
        )

    source_client = GitHubProfilesClient(
        graphql_url=graphql_url,
        token=token,
        logins=tuple(logins),
    )

    async def _run(active_client: httpx.AsyncClient) -> PublicIngestResult:
        batch = await source_client.fetch_batch(active_client)
        source_ids, summary = await _persist_batches(conn, [batch])
        return _result_from_summary(source_ids, summary)

    if client is not None:
        return await _run(client)

    async with httpx.AsyncClient(timeout=30.0) as transient_client:
        return await _run(transient_client)


async def ingest_github_repositories_for_skills(
    conn: asyncpg.Connection,
    *,
    token: str,
    registry: str | None = None,
    only_missing: bool = True,
    limit: int = 100,
    client: httpx.AsyncClient | None = None,
) -> GitHubRepoIngestResult:
    """Fetch GitHub repository metadata for skills already present in the DB."""
    repo_full_names = await load_github_repositories_for_skills(
        conn,
        registry=registry,
        only_missing=only_missing,
        limit=limit,
    )
    if not repo_full_names:
        return GitHubRepoIngestResult(repos_requested=0, repos_updated=0)

    source_client = GitHubReposClient(
        token=token,
        repo_full_names=tuple(repo_full_names),
    )

    async def _run(active_client: httpx.AsyncClient) -> GitHubRepoIngestResult:
        repos = await source_client.fetch_repos(active_client)
        for repo in repos:
            await upsert_github_repo(conn, repo)
        return GitHubRepoIngestResult(
            repos_requested=len(repo_full_names),
            repos_updated=len(repos),
        )

    if client is not None:
        return await _run(client)

    async with httpx.AsyncClient(timeout=30.0) as transient_client:
        return await _run(transient_client)
