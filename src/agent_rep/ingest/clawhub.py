"""Normalization helpers for ClawHub skill metadata."""

from __future__ import annotations

from typing import Any

from agent_rep.ingest.base import (
    ClawHubOwnerRecord,
    GroundTruthLabel,
    SkillPopularityRecord,
    SkillRecord,
    canonical_skill_id,
    normalize_skill_id,
    stable_content_hash,
)


def _clawhub_root(payload: dict[str, Any]) -> dict[str, Any]:
    return payload.get("skill") if isinstance(payload.get("skill"), dict) else payload


def parse_clawhub_skill(payload: dict[str, Any]) -> SkillRecord:
    """Normalize a ClawHub metadata record."""
    root = _clawhub_root(payload)
    name = root.get("slug") or root.get("name") or root.get("displayName")
    if not name:
        raise KeyError("name")

    latest_version = payload.get("latestVersion") or root.get("latestVersion") or {}
    version = payload.get("version") or latest_version.get("version")
    skill_id = normalize_skill_id("clawhub", name, version)
    source_url = (
        payload.get("source_url")
        or payload.get("url")
        or root.get("source_url")
        or root.get("url")
        or f"https://clawhub.ai/skills/{name}"
    )
    content_hash = payload.get("content_hash")
    if content_hash is None and source_url:
        content_hash = stable_content_hash(source_url)

    developer = payload.get("author", {}) or root.get("author", {})
    owner = payload.get("owner", {}) or root.get("owner", {})
    developer_github = (
        developer.get("github")
        or owner.get("handle")
        or payload.get("developer_github")
    )
    return SkillRecord(
        id=skill_id,
        registry="clawhub",
        name=name,
        version=version,
        source_url=source_url,
        description=payload.get("description") or root.get("description") or root.get("summary"),
        content_hash=content_hash,
        canonical_id=canonical_skill_id(content_hash, skill_id),
        developer_github=developer_github,
        ground_truth_label=GroundTruthLabel.UNKNOWN,
    )


def parse_clawhub_popularity(
    payload: dict[str, Any],
    *,
    source_id: str = "clawhub_metadata",
) -> SkillPopularityRecord:
    """Extract listing popularity metrics from a ClawHub skill payload."""
    root = _clawhub_root(payload)
    name = root.get("slug") or root.get("name") or root.get("displayName")
    if not name:
        raise KeyError("name")

    latest_version = payload.get("latestVersion") or root.get("latestVersion") or {}
    version = payload.get("version") or latest_version.get("version")
    stats = payload.get("stats") or root.get("stats") or {}
    return SkillPopularityRecord(
        skill_id=normalize_skill_id("clawhub", name, version),
        source_id=source_id,
        downloads=stats.get("downloads"),
        installs_all_time=stats.get("installsAllTime"),
        installs_current=stats.get("installsCurrent"),
        stars=stats.get("stars"),
        comments=stats.get("comments"),
        versions=stats.get("versions"),
        raw=stats or None,
    )


def parse_clawhub_owner(payload: dict[str, Any]) -> ClawHubOwnerRecord:
    """Extract owner metadata from a ClawHub detail payload."""
    root = _clawhub_root(payload)
    slug = root.get("slug") or root.get("name") or root.get("displayName")
    if not slug:
        raise KeyError("name")

    owner = payload.get("owner") or root.get("owner") or {}
    return ClawHubOwnerRecord(
        skill_slug=str(slug),
        developer_github=owner.get("handle"),
        owner_display_name=owner.get("displayName"),
        owner_image_url=owner.get("image"),
        raw=owner or None,
    )
