"""Resolve non-git source URLs to git-cloneable URLs.

For ClawHub skills (which are npm packages), queries the npm registry
to find the GitHub repository URL.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
from difflib import SequenceMatcher

import httpx

logger = logging.getLogger(__name__)

NPM_REGISTRY = "https://registry.npmjs.org"
GITHUB_SEARCH_API = "https://api.github.com/search/repositories"

_GENERIC_REPO_TOKENS = {
    "ai",
    "agent",
    "agents",
    "claude",
    "clawhub",
    "mcp",
    "openclaw",
    "skill",
    "skills",
}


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


async def resolve_github_owner_repo(
    owner: str,
    repo_name: str,
    *,
    client: httpx.AsyncClient,
    token: str | None = None,
) -> str | None:
    """Check whether a likely owner/repo exists on GitHub."""
    url = f"https://api.github.com/repos/{owner}/{repo_name}"
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        resp = await client.get(url, headers=headers, follow_redirects=True)
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        payload = resp.json()
        full_name = payload.get("full_name")
        if full_name:
            return f"https://github.com/{full_name}"
    except httpx.HTTPError:
        logger.debug("Failed to fetch GitHub metadata for %s/%s", owner, repo_name, exc_info=True)
    return None


def _normalize_repo_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def _repo_name_tokens(value: str) -> list[str]:
    return [
        token
        for token in re.split(r"[^a-z0-9]+", value.lower())
        if token and token not in _GENERIC_REPO_TOKENS
    ]


def _score_repo_name_match(skill_slug: str, repo_name: str) -> float:
    normalized_slug = _normalize_repo_name(skill_slug)
    normalized_repo = _normalize_repo_name(repo_name)
    if normalized_slug == normalized_repo:
        return 1.0
    if normalized_slug in normalized_repo or normalized_repo in normalized_slug:
        return 0.92

    slug_tokens = set(_repo_name_tokens(skill_slug))
    repo_tokens = set(_repo_name_tokens(repo_name))
    token_score = 0.0
    if slug_tokens and repo_tokens:
        token_score = len(slug_tokens & repo_tokens) / len(slug_tokens | repo_tokens)

    sequence_score = SequenceMatcher(None, normalized_slug, normalized_repo).ratio()
    return max(token_score, sequence_score)


async def resolve_github_owner_search(
    owner: str,
    skill_slug: str,
    *,
    client: httpx.AsyncClient,
    token: str | None = None,
) -> str | None:
    """Search GitHub repos within a known owner and accept only strong name matches."""
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    query = f"user:{owner} {skill_slug} in:name"
    try:
        resp = await client.get(
            GITHUB_SEARCH_API,
            headers=headers,
            params={"q": query, "per_page": 5},
            follow_redirects=True,
        )
        if resp.status_code in {403, 422}:
            return None
        resp.raise_for_status()
        items = resp.json().get("items") or []
    except httpx.HTTPError:
        logger.debug("Failed GitHub search for owner=%s slug=%s", owner, skill_slug, exc_info=True)
        return None

    best_match: tuple[float, str] | None = None
    for item in items:
        full_name = item.get("full_name")
        if not full_name or "/" not in full_name:
            continue
        _, repo_name = full_name.split("/", 1)
        score = _score_repo_name_match(skill_slug, repo_name)
        if best_match is None or score > best_match[0]:
            best_match = (score, full_name)

    if best_match and best_match[0] >= 0.75:
        return f"https://github.com/{best_match[1]}"
    return None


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
    github_token = os.environ.get("GITHUB_TOKEN")

    async def _resolve_one(
        entry,
        package_name: str,
        client: httpx.AsyncClient,
    ) -> None:
        async with semaphore:
            git_url = await resolve_npm_repo(package_name, client=client)
            if (
                git_url is None
                and entry.skill_id.startswith("clawhub:")
                and getattr(entry, "developer_github", None)
            ):
                git_url = await resolve_github_owner_repo(
                    entry.developer_github,
                    package_name,
                    client=client,
                    token=github_token,
                )
            if (
                git_url is None
                and entry.skill_id.startswith("clawhub:")
                and getattr(entry, "developer_github", None)
            ):
                git_url = await resolve_github_owner_search(
                    entry.developer_github,
                    package_name,
                    client=client,
                    token=github_token,
                )
            if git_url:
                resolved[entry.skill_id] = git_url
                logger.info("Resolved %s → %s", entry.skill_id, git_url)
            else:
                logger.debug(
                    "Could not resolve git URL for %s (npm/github guess: %s)",
                    entry.skill_id,
                    package_name,
                )

    async with httpx.AsyncClient(timeout=30.0) as client:
        tasks = []
        for entry in entries:
            # Extract package name from skill_id for ClawHub
            if entry.skill_id.startswith("clawhub:"):
                name_part = entry.skill_id.split(":", 1)[1]
                package_name = name_part.split("@")[0] if "@" in name_part else name_part
                if package_name:
                    tasks.append(_resolve_one(entry, package_name, client))

        if tasks:
            await asyncio.gather(*tasks)

    return resolved
