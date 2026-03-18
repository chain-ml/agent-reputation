"""Git clone with cache and rate-limit-aware batch fetching."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

DEFAULT_CACHE_DIR = Path.home() / ".cache" / "agent-rep" / "sources"
CACHE_MAX_AGE_SECONDS = 7 * 24 * 3600  # 7 days


@dataclass
class FetchedSkill:
    skill_id: str
    source_url: str
    local_path: Path


def _url_hash(url: str) -> str:
    return hashlib.sha256(url.encode()).hexdigest()[:16]


def _cache_path(cache_dir: Path, url: str) -> Path:
    return cache_dir / _url_hash(url)


def _is_cache_fresh(path: Path, max_age_seconds: int = CACHE_MAX_AGE_SECONDS) -> bool:
    marker = path / ".git" / "HEAD"
    if not marker.exists():
        return False
    age = time.time() - marker.stat().st_mtime
    return age < max_age_seconds


def _normalize_clone_url(url: str) -> str:
    """Convert deprecated git:// URLs to https:// (GitHub dropped git:// in 2022)."""
    return re.sub(r"^git://github\.com/", "https://github.com/", url)


async def fetch_skill_source(
    source_url: str,
    *,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    force: bool = False,
) -> Path:
    """Git clone --depth 1 into cache_dir/<sha256(url)>/.

    Reuses existing clone if <7 days old and not force.
    """
    clone_url = _normalize_clone_url(source_url)
    dest = _cache_path(cache_dir, source_url)

    if not force and _is_cache_fresh(dest):
        logger.debug("Cache hit for %s at %s", source_url, dest)
        return dest

    # Clean existing dir if present
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)

    dest.mkdir(parents=True, exist_ok=True)

    proc = await asyncio.create_subprocess_exec(
        "git", "clone", "--depth", "1", clone_url, str(dest),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()

    if proc.returncode != 0:
        err_msg = stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git clone failed for {source_url}: {err_msg}")

    logger.info("Cloned %s -> %s", source_url, dest)
    return dest


async def fetch_batch(
    skills: list[tuple[str, str]],
    *,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    max_parallel: int = 5,
) -> list[FetchedSkill]:
    """Semaphore-bounded parallel clones, deduplicating by URL.

    Multiple skills may share the same source repo (e.g. monorepos).
    We clone each unique URL only once and map all skills to the result.

    Args:
        skills: List of (skill_id, source_url) pairs.
        cache_dir: Root directory for cached clones.
        max_parallel: Max concurrent clones (5 default for GitHub rate limits).

    Returns:
        List of successfully fetched skills. Failures are logged and skipped.
    """
    semaphore = asyncio.Semaphore(max_parallel)
    cache_dir.mkdir(parents=True, exist_ok=True)

    # Deduplicate: clone each URL only once, then map skills to results
    url_to_skills: dict[str, list[str]] = {}
    for skill_id, source_url in skills:
        url_to_skills.setdefault(source_url, []).append(skill_id)

    # Per-URL locks to prevent concurrent clones to the same destination
    url_locks: dict[str, asyncio.Lock] = {url: asyncio.Lock() for url in url_to_skills}
    url_results: dict[str, Path | None] = {}

    async def _fetch_url(source_url: str) -> None:
        async with semaphore:
            async with url_locks[source_url]:
                try:
                    local_path = await fetch_skill_source(source_url, cache_dir=cache_dir)
                    url_results[source_url] = local_path
                except Exception:
                    logger.exception("Failed to fetch %s", source_url)
                    url_results[source_url] = None

    tasks = [_fetch_url(url) for url in url_to_skills]
    await asyncio.gather(*tasks)

    # Build results: map each skill to its cloned repo
    fetched: list[FetchedSkill] = []
    for source_url, skill_ids in url_to_skills.items():
        local_path = url_results.get(source_url)
        if local_path is None:
            continue
        for skill_id in skill_ids:
            fetched.append(FetchedSkill(
                skill_id=skill_id,
                source_url=source_url,
                local_path=local_path,
            ))

    return fetched


def cleanup_cache(cache_dir: Path = DEFAULT_CACHE_DIR, max_age_days: int = 30) -> int:
    """Remove cached clones older than max_age_days. Returns count of removed dirs."""
    if not cache_dir.exists():
        return 0

    max_age_seconds = max_age_days * 24 * 3600
    removed = 0
    for entry in cache_dir.iterdir():
        if not entry.is_dir():
            continue
        if not _is_cache_fresh(entry, max_age_seconds):
            import shutil

            shutil.rmtree(entry)
            removed += 1
            logger.info("Removed stale cache: %s", entry)
    return removed
