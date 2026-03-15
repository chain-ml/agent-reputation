"""Resolve non-git source URLs to git-cloneable URLs.

For ClawHub skills (which are npm packages), queries the npm registry
to find the GitHub repository URL.
"""

from __future__ import annotations

import asyncio
import logging
import re

import httpx

logger = logging.getLogger(__name__)

NPM_REGISTRY = "https://registry.npmjs.org"


def _extract_git_url(repo_field: str | dict | None) -> str | None:
    """Extract a git-cloneable URL from npm repository metadata.

    npm `repository` can be:
      - a string like "github:org/repo" or "https://github.com/org/repo"
      - a dict like {"type": "git", "url": "git+https://github.com/org/repo.git"}
    """
    if repo_field is None:
        return None

    if isinstance(repo_field, dict):
        url = repo_field.get("url", "")
    else:
        url = repo_field

    if not url:
        return None

    # Handle "github:org/repo" shorthand
    if url.startswith("github:"):
        path = url[len("github:"):]
        return f"https://github.com/{path}"

    # Strip git+ prefix and .git suffix for clean GitHub URL
    url = re.sub(r"^git\+", "", url)
    url = re.sub(r"\.git$", "", url)

    # Strip ssh:// and convert git@github.com: to https
    if url.startswith("git@github.com:"):
        path = url[len("git@github.com:"):]
        url = f"https://github.com/{path}"
    elif url.startswith("ssh://git@github.com/"):
        path = url[len("ssh://git@github.com/"):]
        url = f"https://github.com/{path}"

    # Only return if it looks like a valid GitHub/GitLab/Bitbucket URL
    for host in ("github.com/", "gitlab.com/", "bitbucket.org/"):
        if host in url:
            return url

    return None


async def resolve_npm_repo(
    package_name: str,
    *,
    client: httpx.AsyncClient | None = None,
) -> str | None:
    """Query npm registry for a package's repository URL.

    Returns a git-cloneable GitHub URL, or None if not found.
    """
    url = f"{NPM_REGISTRY}/{package_name}"

    async def _fetch(c: httpx.AsyncClient) -> str | None:
        try:
            resp = await c.get(url)
            if resp.status_code == 404:
                logger.debug("npm package not found: %s", package_name)
                return None
            resp.raise_for_status()
            data = resp.json()
            return _extract_git_url(data.get("repository"))
        except httpx.HTTPError:
            logger.debug("Failed to fetch npm metadata for %s", package_name, exc_info=True)
            return None

    if client is not None:
        return await _fetch(client)

    async with httpx.AsyncClient(timeout=30.0) as transient_client:
        return await _fetch(transient_client)


async def resolve_source_urls(
    entries: list,
    *,
    max_parallel: int = 10,
) -> dict[str, str]:
    """Resolve non-git source URLs to git-cloneable URLs via npm registry.

    Args:
        entries: ManifestEntry objects with skill_id and source_url.
        max_parallel: Max concurrent npm lookups.

    Returns:
        Dict mapping skill_id → resolved git URL (only for successfully resolved).
    """
    semaphore = asyncio.Semaphore(max_parallel)
    resolved: dict[str, str] = {}

    async def _resolve_one(
        skill_id: str, package_name: str, client: httpx.AsyncClient
    ) -> None:
        async with semaphore:
            git_url = await resolve_npm_repo(package_name, client=client)
            if git_url:
                resolved[skill_id] = git_url
                logger.info("Resolved %s → %s", skill_id, git_url)
            else:
                logger.debug("Could not resolve git URL for %s (npm: %s)", skill_id, package_name)

    async with httpx.AsyncClient(timeout=30.0) as client:
        tasks = []
        for entry in entries:
            # Extract package name from skill_id for ClawHub
            if entry.skill_id.startswith("clawhub:"):
                name_part = entry.skill_id.split(":", 1)[1]
                package_name = name_part.split("@")[0] if "@" in name_part else name_part
                if package_name:
                    tasks.append(_resolve_one(entry.skill_id, package_name, client))

        if tasks:
            await asyncio.gather(*tasks)

    return resolved
