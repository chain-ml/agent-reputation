"""Batch builders for public-source ingestion."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agent_rep.ingest.aguara import parse_aguara_result
from agent_rep.ingest.base import (
    DataSourceCheck,
    DataSourceStatus,
    DataSourceType,
    GroundTruthLabel,
    SkillPopularityRecord,
    SkillRecord,
    canonical_skill_id,
    normalize_skill_id,
    stable_content_hash,
)
from agent_rep.ingest.clawhub import parse_clawhub_popularity, parse_clawhub_skill
from agent_rep.ingest.clawsecure import build_clawsecure_scan
from agent_rep.ingest.github_profiles import parse_github_profile
from agent_rep.ingest.koi_security import parse_koi_listing
from agent_rep.ingest.skills_sh import (
    extract_skills_sh_audits_payload,
    parse_skills_sh_audit,
    parse_skills_sh_audit_skill,
    parse_skills_sh_audits_row,
)
from agent_rep.models import RiskLayer, ScanResult


@dataclass(frozen=True)
class PublicSourceBatch:
    """Normalized rows produced from one public data source."""

    source_check: DataSourceCheck
    skills: list[SkillRecord] = field(default_factory=list)
    scans: list[ScanResult] = field(default_factory=list)
    github_profiles: dict[str, dict[str, Any]] = field(default_factory=dict)
    skill_popularity: list[SkillPopularityRecord] = field(default_factory=list)


def _coerce_entries(payload: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return payload
    return payload.get("results") or payload.get("skills") or payload.get("items") or []


def _skill_record_from_payload(payload: dict[str, Any], default_registry: str) -> SkillRecord:
    registry = payload.get("registry", default_registry)
    name = payload["name"]
    version = payload.get("version")
    skill_id = normalize_skill_id(registry, name, version)
    source_url = payload.get("source_url") or payload.get("url")
    content_hash = payload.get("content_hash")
    if content_hash is None and source_url:
        content_hash = stable_content_hash(source_url)

    developer = payload.get("author", {})
    developer_github = developer.get("github") or payload.get("developer_github")
    return SkillRecord(
        id=skill_id,
        registry=registry,
        name=name,
        version=version,
        source_url=source_url,
        description=payload.get("description"),
        content_hash=content_hash,
        canonical_id=canonical_skill_id(content_hash, skill_id),
        developer_github=developer_github,
        ground_truth_label=GroundTruthLabel.UNKNOWN,
    )


def build_koi_batch(
    payload: dict[str, Any],
    *,
    source_id: str = "koi_security_clawdex",
) -> PublicSourceBatch:
    """Normalize a Koi listing into skills plus source-availability metadata."""
    skills = parse_koi_listing(payload)
    return PublicSourceBatch(
        source_check=DataSourceCheck(
            source_id=source_id,
            source_type=DataSourceType.PUBLIC_API,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(skills),
            notes="Koi Security clawdex ground-truth listing",
        ),
        skills=skills,
    )


def build_clawhub_batch(
    payload: dict[str, Any] | list[dict[str, Any]],
    *,
    source_id: str = "clawhub_metadata",
) -> PublicSourceBatch:
    """Normalize ClawHub metadata records."""
    entries = _coerce_entries(payload)
    skills = [parse_clawhub_skill(entry) for entry in entries]
    skill_popularity = [
        parse_clawhub_popularity(entry, source_id=source_id)
        for entry in entries
    ]
    return PublicSourceBatch(
        source_check=DataSourceCheck(
            source_id=source_id,
            source_type=DataSourceType.SCRAPE,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(skills),
            notes="ClawHub metadata scrape",
        ),
        skills=skills,
        skill_popularity=skill_popularity,
    )


def build_skills_sh_batch(
    payload: dict[str, Any] | list[dict[str, Any]],
    *,
    scanner_name: str,
    layer: RiskLayer = RiskLayer.L3_ORCHESTRATION,
    source_id: str | None = None,
) -> PublicSourceBatch:
    """Normalize skills.sh audit payloads into skill and scan rows."""
    entries = _coerce_entries(payload)
    scans = [
        parse_skills_sh_audit(entry, scanner_name=scanner_name, layer=layer)
        for entry in entries
    ]
    skills = [_skill_record_from_payload(entry, "skills_sh") for entry in entries]
    return PublicSourceBatch(
        source_check=DataSourceCheck(
            source_id=source_id or f"skills_sh_{scanner_name}",
            source_type=DataSourceType.PUBLIC_API,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(entries),
            notes=f"skills.sh public audit feed for {scanner_name}",
        ),
        skills=skills,
        scans=scans,
    )


def build_skills_sh_audits_batch(
    payload: str | dict[str, Any],
    *,
    source_id: str = "skills_sh_audits",
) -> PublicSourceBatch:
    """Normalize the public skills.sh audits page into skill and scan rows."""
    snapshot = (
        extract_skills_sh_audits_payload(payload)
        if isinstance(payload, str)
        else payload
    )
    rows = snapshot.get("initialRows", [])
    skills = [parse_skills_sh_audit_skill(row) for row in rows]
    scans = [
        scan
        for row in rows
        for scan in parse_skills_sh_audits_row(row)
    ]
    total_rows = snapshot.get("totalRows")
    coverage_note = f"{len(rows)} rows"
    if total_rows is not None:
        coverage_note = f"{coverage_note} from {total_rows} reported"
    return PublicSourceBatch(
        source_check=DataSourceCheck(
            source_id=source_id,
            source_type=DataSourceType.SCRAPE,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(skills),
            notes=f"skills.sh audits page ({coverage_note})",
        ),
        skills=skills,
        scans=scans,
    )


def build_clawsecure_batch(
    payload: dict[str, Any] | list[dict[str, Any]],
    *,
    source_id: str = "clawsecure_api",
) -> PublicSourceBatch:
    """Normalize ClawSecure API results into skill and scan rows."""
    entries = _coerce_entries(payload)
    scans = [build_clawsecure_scan(entry) for entry in entries]
    skills = [_skill_record_from_payload(entry, "clawhub") for entry in entries]
    return PublicSourceBatch(
        source_check=DataSourceCheck(
            source_id=source_id,
            source_type=DataSourceType.PUBLIC_API,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(entries),
            notes="ClawSecure API aggregation feed",
        ),
        skills=skills,
        scans=scans,
    )


def build_aguara_batch(
    payload: dict[str, Any] | list[dict[str, Any]],
    *,
    source_id: str = "aguara_watch",
) -> PublicSourceBatch:
    """Normalize Aguara Watch results into skill and scan rows."""
    entries = _coerce_entries(payload)
    scans = [parse_aguara_result(entry) for entry in entries]
    skills = [_skill_record_from_payload(entry, "aguara") for entry in entries]
    return PublicSourceBatch(
        source_check=DataSourceCheck(
            source_id=source_id,
            source_type=DataSourceType.PUBLIC_API,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(entries),
            notes="Aguara Watch scan feed",
        ),
        skills=skills,
        scans=scans,
    )


def build_github_profile_batch(
    payload_by_login: dict[str, dict[str, Any]],
    *,
    source_id: str = "github_profiles",
) -> PublicSourceBatch:
    """Normalize GitHub profile payloads keyed by login."""
    profiles = {
        login: parse_github_profile(payload)
        for login, payload in payload_by_login.items()
    }
    return PublicSourceBatch(
        source_check=DataSourceCheck(
            source_id=source_id,
            source_type=DataSourceType.PUBLIC_API,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(profiles),
            notes="GitHub GraphQL developer profiles",
        ),
        github_profiles=profiles,
    )


def merge_batches(*batches: PublicSourceBatch) -> PublicSourceBatch:
    """Combine multiple batches into one write unit."""
    skills_by_id: dict[str, SkillRecord] = {}
    scans: list[ScanResult] = []
    github_profiles: dict[str, dict[str, Any]] = {}
    popularity_by_key: dict[tuple[str, str], SkillPopularityRecord] = {}
    notes: list[str] = []
    skills_covered = 0

    for batch in batches:
        for skill in batch.skills:
            skills_by_id[skill.id] = skill
        scans.extend(batch.scans)
        github_profiles.update(batch.github_profiles)
        for metric in batch.skill_popularity:
            popularity_by_key[(metric.skill_id, metric.source_id)] = metric
        skills_covered += batch.source_check.skills_covered
        if batch.source_check.notes:
            notes.append(batch.source_check.notes)

    return PublicSourceBatch(
        source_check=DataSourceCheck(
            source_id="merged_public_sources",
            source_type=DataSourceType.PUBLIC_API,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=skills_covered,
            notes="; ".join(notes) if notes else None,
        ),
        skills=list(skills_by_id.values()),
        scans=scans,
        github_profiles=github_profiles,
        skill_popularity=list(popularity_by_key.values()),
    )
