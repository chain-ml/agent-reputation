"""PostgreSQL connection and query helpers."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import asyncpg


async def get_pool() -> asyncpg.Pool:
    """Create a connection pool from DATABASE_URL env var."""
    url = os.environ.get("DATABASE_URL", "postgresql://localhost:5432/agent_rep")
    return await asyncpg.create_pool(url, min_size=2, max_size=10)


@asynccontextmanager
async def get_connection(pool: asyncpg.Pool) -> AsyncIterator[asyncpg.Connection]:
    """Acquire a connection from the pool."""
    async with pool.acquire() as conn:
        yield conn


async def needs_scan(
    conn: asyncpg.Connection,
    skill_id: str,
    scanner_name: str,
    max_age_days: int = 7,
) -> bool:
    """Check if we need to scan this skill. Returns True if no recent scan exists."""
    result = await conn.fetchval(
        """
        SELECT scan_timestamp FROM scan_results
        WHERE skill_id = $1 AND scanner_name = $2
        AND scan_timestamp > NOW() - make_interval(days => $3)
        ORDER BY scan_timestamp DESC LIMIT 1
        """,
        skill_id,
        scanner_name,
        max_age_days,
    )
    return result is None


async def upsert_data_source(
    conn: asyncpg.Connection,
    source_id: str,
    source_type: str,
    status: str,
    skills_covered: int = 0,
    notes: str | None = None,
) -> None:
    """Record data source availability (Day 0 spike results)."""
    await conn.execute(
        """
        INSERT INTO data_sources (id, source_type, status, last_checked, skills_covered, notes)
        VALUES ($1, $2, $3, NOW(), $4, $5)
        ON CONFLICT (id) DO UPDATE SET
            status = EXCLUDED.status,
            last_checked = NOW(),
            skills_covered = EXCLUDED.skills_covered,
            notes = EXCLUDED.notes
        """,
        source_id,
        source_type,
        status,
        skills_covered,
        notes,
    )
