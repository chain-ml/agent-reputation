"""Git clone with cache and rate-limit-aware batch fetching."""

from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlencode, urlparse, urlunparse
from zipfile import ZipFile

import httpx

logger = logging.getLogger(__name__)

DEFAULT_CACHE_DIR = Path.home() / ".cache" / "agent-rep" / "sources"
CACHE_MAX_AGE_SECONDS = 7 * 24 * 3600  # 7 days
FETCH_STAMP = ".agent_rep_fetch_stamp"
CLAW_HUB_DOWNLOAD_MAX_PARALLEL = 2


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
    markers = [path / ".git" / "HEAD", path / FETCH_STAMP]
    marker = next((candidate for candidate in markers if candidate.exists()), None)
    if marker is None:
        return False
    age = time.time() - marker.stat().st_mtime
    return age < max_age_seconds


def _normalize_clone_url(url: str) -> str:
    """Convert deprecated git:// URLs to https:// (GitHub dropped git:// in 2022)."""
    return re.sub(r"^git://github\.com/", "https://github.com/", url)


def _is_clawhub_skill_url(url: str) -> bool:
    parsed = urlparse(url)
    parts = [part for part in parsed.path.split("/") if part]
    return parsed.netloc == "clawhub.ai" and len(parts) >= 2 and parts[0] == "skills"


def _clawhub_download_url(source_url: str, skill_id: str | None = None) -> str | None:
    if not _is_clawhub_skill_url(source_url):
        return None
    parsed = urlparse(source_url)
    parts = [part for part in parsed.path.split("/") if part]
    slug = parts[1]
    query = {"slug": slug}
    if skill_id and "@" in skill_id:
        version = skill_id.rsplit("@", 1)[1]
        if version:
            query["version"] = version
    return urlunparse(
        parsed._replace(
            path="/api/v1/download",
            query=urlencode(query),
        )
    )


def _fetch_key(source_url: str, skill_id: str | None = None) -> str:
    return _clawhub_download_url(source_url, skill_id) or source_url


def _lookup_original_source_url(
    skills: list[tuple[str, str]],
    fetch_key: str,
) -> str:
    source_url = next(
        (
            source_url
            for skill_id, source_url in skills
            if _fetch_key(source_url, skill_id) == fetch_key
        ),
        None,
    )
    if source_url is None:
        raise KeyError(f"original source URL not found for fetch key {fetch_key!r}")
    return source_url


def _write_fetch_stamp(path: Path) -> None:
    (path / FETCH_STAMP).write_text(str(int(time.time())), encoding="utf-8")


def _extract_zip_bytes(archive: bytes, dest: Path) -> None:
    with ZipFile(io.BytesIO(archive)) as zf:
        for member in zf.infolist():
            member_path = Path(member.filename)
            if member_path.is_absolute() or ".." in member_path.parts:
                raise RuntimeError(f"unsafe zip entry: {member.filename}")
            zf.extract(member, dest)

    top_level = [entry for entry in dest.iterdir() if entry.name != FETCH_STAMP]
    if len(top_level) == 1 and top_level[0].is_dir():
        extracted_root = top_level[0]
        for child in list(extracted_root.iterdir()):
            shutil.move(str(child), dest / child.name)
        extracted_root.rmdir()


async def _download_archive(
    url: str,
    dest: Path,
    *,
    retries: int = 3,
) -> Path:
    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
        for attempt in range(1, retries + 1):
            response = await client.get(url)
            try:
                response.raise_for_status()
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code == 429 and attempt < retries:
                    retry_after = exc.response.headers.get("Retry-After")
                    try:
                        delay = float(retry_after) if retry_after else 5.0 * attempt
                    except ValueError:
                        delay = 5.0 * attempt
                    logger.info(
                        "Rate limited fetching %s; retry %s/%s in %.1fs",
                        url,
                        attempt,
                        retries,
                        delay,
                    )
                    await asyncio.sleep(delay)
                    continue
                raise RuntimeError(f"archive download failed for {url}: {exc}") from exc

            _extract_zip_bytes(response.content, dest)
            _write_fetch_stamp(dest)
            logger.info("Downloaded %s -> %s", url, dest)
            return dest
    raise RuntimeError("unreachable")


async def fetch_skill_source(
    source_url: str,
    *,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    skill_id: str | None = None,
    force: bool = False,
) -> Path:
    """Git clone --depth 1 into cache_dir/<sha256(url)>/.

    Reuses existing clone if <7 days old and not force.
    """
    fetch_key = _fetch_key(source_url, skill_id)
    clone_url = _normalize_clone_url(source_url)
    dest = _cache_path(cache_dir, fetch_key)

    if not force and _is_cache_fresh(dest):
        logger.debug("Cache hit for %s at %s", source_url, dest)
        return dest

    # Clean existing dir if present
    if dest.exists():
        shutil.rmtree(dest, ignore_errors=True)

    dest.mkdir(parents=True, exist_ok=True)

    archive_url = _clawhub_download_url(source_url, skill_id)
    if archive_url is not None:
        return await _download_archive(archive_url, dest)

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
    git_semaphore = asyncio.Semaphore(max_parallel)
    clawhub_parallel = min(max_parallel, CLAW_HUB_DOWNLOAD_MAX_PARALLEL)
    clawhub_semaphore = asyncio.Semaphore(max(1, clawhub_parallel))
    cache_dir.mkdir(parents=True, exist_ok=True)

    # Deduplicate: clone each URL only once, then map skills to results
    url_to_skills: dict[str, list[str]] = {}
    for skill_id, source_url in skills:
        url_to_skills.setdefault(_fetch_key(source_url, skill_id), []).append(skill_id)

    # Per-URL locks to prevent concurrent clones to the same destination
    url_locks: dict[str, asyncio.Lock] = {url: asyncio.Lock() for url in url_to_skills}
    url_results: dict[str, Path | None] = {}

    async def _fetch_url(fetch_key: str, source_url: str, skill_id: str) -> None:
        semaphore = clawhub_semaphore if _is_clawhub_skill_url(source_url) else git_semaphore
        async with semaphore:
            async with url_locks[fetch_key]:
                try:
                    local_path = await fetch_skill_source(
                        source_url,
                        cache_dir=cache_dir,
                        skill_id=skill_id,
                    )
                    url_results[fetch_key] = local_path
                except Exception as exc:
                    if _is_clawhub_skill_url(source_url) and "404" in str(exc):
                        logger.warning("ClawHub source no longer available: %s", source_url)
                    else:
                        logger.exception("Failed to fetch %s", source_url)
                    url_results[fetch_key] = None

    tasks = []
    for fetch_key, skill_ids in url_to_skills.items():
        first_skill_id = skill_ids[0]
        original_source_url = _lookup_original_source_url(skills, fetch_key)
        tasks.append(_fetch_url(fetch_key, original_source_url, first_skill_id))
    await asyncio.gather(*tasks)

    # Build results: map each skill to its cloned repo
    fetched: list[FetchedSkill] = []
    for fetch_key, skill_ids in url_to_skills.items():
        local_path = url_results.get(fetch_key)
        if local_path is None:
            continue
        original_source_url = _lookup_original_source_url(skills, fetch_key)
        for skill_id in skill_ids:
            fetched.append(FetchedSkill(
                skill_id=skill_id,
                source_url=original_source_url,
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
