"""Normalization helpers for ClawHub skill metadata."""

from __future__ import annotations

from agent_rep.ingest.base import (
    GroundTruthLabel,
    SkillRecord,
    canonical_skill_id,
    normalize_skill_id,
    stable_content_hash,
)


def parse_clawhub_skill(payload: dict) -> SkillRecord:
    """Normalize a ClawHub metadata record."""
    name = payload["name"]
    version = payload.get("version")
    skill_id = normalize_skill_id("clawhub", name, version)
    source_url = payload.get("source_url") or payload.get("url")
    content_hash = payload.get("content_hash")
    if content_hash is None and source_url:
        content_hash = stable_content_hash(source_url)

    developer = payload.get("author", {})
    developer_github = developer.get("github") or payload.get("developer_github")
    return SkillRecord(
        id=skill_id,
        registry="clawhub",
        name=name,
        version=version,
        source_url=source_url,
        description=payload.get("description"),
        content_hash=content_hash,
        canonical_id=canonical_skill_id(content_hash, skill_id),
        developer_github=developer_github,
        ground_truth_label=GroundTruthLabel.UNKNOWN,
    )
