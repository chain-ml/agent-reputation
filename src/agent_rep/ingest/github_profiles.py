"""Normalization helpers for GitHub profile data."""

from __future__ import annotations

from datetime import UTC, datetime


def parse_github_profile(payload: dict) -> dict[str, int | str | dict | None]:
    """Extract maintainer features from either a GitHub user or organization node."""
    data = payload["data"]
    owner = data.get("user") or data.get("organization")
    if owner is None:
        raise ValueError("GitHub profile payload must contain user or organization data")

    owner_type = owner.get("__typename", "User")
    created_at = datetime.fromisoformat(owner["createdAt"].replace("Z", "+00:00"))
    now = datetime.now(UTC)
    account_age_days = max(0, (now - created_at).days)
    repositories = owner.get("repositories", {})
    profile_raw = {
        **owner,
        "github_owner_type": owner_type,
    }

    if owner_type == "Organization":
        profile_raw["github_org_members"] = owner.get("membersWithRole", {}).get(
            "totalCount",
        )
        return {
            "github_account_age_days": account_age_days,
            "github_public_repos": repositories.get("totalCount", 0),
            "github_contributions_last_year": None,
            "profile_raw": profile_raw,
        }

    return {
        "github_account_age_days": account_age_days,
        "github_public_repos": repositories.get("totalCount", 0),
        "github_contributions_last_year": owner.get("contributionsCollection", {}).get(
            "contributionCalendar",
            {},
        ).get("totalContributions", 0),
        "profile_raw": profile_raw,
    }
