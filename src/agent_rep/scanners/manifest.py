"""DB-backed manifest builder for scanner runs."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import asyncpg

from agent_rep.db import query_scannable_skills


@dataclass
class ManifestEntry:
    skill_id: str
    source_url: str
    local_path: Path | None = None
    mcp_servers: list[str] | None = field(default=None)
    developer_github: str | None = None


async def build_manifest(
    pool: asyncpg.Pool,
    scanner_name: str,
    *,
    max_age_days: int = 7,
    limit: int | None = None,
    registry: str | None = None,
) -> list[ManifestEntry]:
    """Query skills table for skills needing scans and return a manifest.

    Args:
        pool: Database connection pool.
        scanner_name: Scanner to check against (e.g. "aguara").
        max_age_days: Skip skills scanned within this many days.
        limit: Max number of skills to return.
        registry: Optional filter by registry name.

    Returns:
        List of ManifestEntry with skill_id and source_url populated.
    """
    async with pool.acquire() as conn:
        rows = await query_scannable_skills(
            conn, scanner_name, max_age_days=max_age_days, limit=limit, registry=registry
        )

    entries = []
    for row in rows:
        mcp_refs = row.get("mcp_server_refs")
        # Preserve [] vs None distinction: [] means "checked, no servers",
        # None means "never checked". _infer_mcp_servers relies on this.
        mcp_servers = list(mcp_refs) if mcp_refs is not None else None
        entries.append(
            ManifestEntry(
                skill_id=row["id"],
                source_url=row["source_url"],
                mcp_servers=mcp_servers,
                developer_github=row.get("developer_github"),
            )
        )
    return entries
