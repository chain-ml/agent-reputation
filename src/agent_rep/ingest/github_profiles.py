"""Normalization helpers for GitHub profile data."""

from __future__ import annotations

from datetime import UTC, datetime


def parse_github_profile(payload: dict) -> dict[str, int | dict]:
    """Extract the developer features used by the POC."""
    user = payload["data"]["user"]
    created_at = datetime.fromisoformat(user["createdAt"].replace("Z", "+00:00"))
    now = datetime.now(UTC)
    account_age_days = max(0, (now - created_at).days)

    return {
        "github_account_age_days": account_age_days,
        "github_public_repos": user.get("repositories", {}).get("totalCount", 0),
        "github_contributions_last_year": user.get("contributionsCollection", {}).get(
            "contributionCalendar",
            {},
        ).get("totalContributions", 0),
        "profile_raw": user,
    }
