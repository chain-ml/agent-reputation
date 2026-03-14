"""Helpers for GitHub repository metadata enrichment."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlparse


@dataclass(frozen=True)
class GitHubRepoMetadata:
    """Normalized GitHub repository signals used for repo credibility."""

    repo_full_name: str
    owner_login: str
    repo_name: str
    stars: int
    forks: int
    watchers: int
    archived: bool
    repo_created_at: datetime | None
    repo_updated_at: datetime | None
    raw: dict


def extract_github_repo_full_name(source_url: str | None) -> str | None:
    """Derive owner/repo from either a skills.sh or github.com source URL."""
    if not source_url:
        return None
    parsed = urlparse(source_url)
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if parsed.netloc == "skills.sh" and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    if parsed.netloc == "github.com" and len(parts) >= 2:
        return f"{parts[0]}/{parts[1]}"
    return None


def parse_github_repo(payload: dict) -> GitHubRepoMetadata:
    """Normalize a GitHub REST repository payload."""
    full_name = payload["full_name"]
    owner, repo = full_name.split("/", 1)
    created_at_raw = payload.get("created_at")
    updated_at_raw = payload.get("updated_at")
    return GitHubRepoMetadata(
        repo_full_name=full_name,
        owner_login=owner,
        repo_name=repo,
        stars=payload.get("stargazers_count", 0),
        forks=payload.get("forks_count", 0),
        watchers=payload.get("subscribers_count", payload.get("watchers_count", 0)),
        archived=bool(payload.get("archived", False)),
        repo_created_at=(
            datetime.fromisoformat(created_at_raw.replace("Z", "+00:00"))
            if created_at_raw
            else None
        ),
        repo_updated_at=(
            datetime.fromisoformat(updated_at_raw.replace("Z", "+00:00"))
            if updated_at_raw
            else None
        ),
        raw=payload,
    )
