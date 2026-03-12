"""Normalization helpers for Koi Security clawdex data."""

from __future__ import annotations

from agent_rep.ingest.base import (
    GroundTruthLabel,
    SkillRecord,
    canonical_skill_id,
    normalize_skill_id,
    stable_content_hash,
)


def parse_koi_skill(record: dict) -> SkillRecord:
    """Normalize one Koi Security entry into a `SkillRecord`."""
    registry = record.get("registry", "clawhub")
    name = record["name"]
    version = record.get("version")
    source_url = record.get("source_url") or record.get("url")
    content_hash = record.get("content_hash")

    if content_hash is None and source_url:
        content_hash = stable_content_hash(source_url)

    skill_id = normalize_skill_id(registry, name, version)
    return SkillRecord(
        id=skill_id,
        registry=registry,
        name=name,
        version=version,
        source_url=source_url,
        description=record.get("description"),
        content_hash=content_hash,
        canonical_id=canonical_skill_id(content_hash, skill_id),
        developer_github=record.get("developer_github"),
        ground_truth_label=GroundTruthLabel.MALICIOUS,
        ground_truth_source="koi_security",
        ground_truth_detail=record.get("attack_category") or record.get("detail"),
        ground_truth_derived_from=record.get("derived_from", []),
    )


def parse_koi_listing(payload: dict) -> list[SkillRecord]:
    """Normalize a Koi payload containing multiple entries."""
    entries = payload.get("results") or payload.get("skills") or []
    return [parse_koi_skill(entry) for entry in entries]
