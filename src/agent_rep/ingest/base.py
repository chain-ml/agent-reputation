"""Shared ingestion models and normalization helpers."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

from agent_rep.models import Finding, RiskLayer, ScanResult, Severity

SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CLEAN: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

SEVERITY_SCORE_FLOORS: tuple[tuple[float, Severity], ...] = (
    (1.0, Severity.CRITICAL),
    (0.8, Severity.HIGH),
    (0.5, Severity.MEDIUM),
    (0.0, Severity.LOW),
)


class GroundTruthLabel(StrEnum):
    MALICIOUS = "MALICIOUS"
    SAFE = "SAFE"
    SUSPICIOUS = "SUSPICIOUS"
    UNKNOWN = "UNKNOWN"


class DataSourceType(StrEnum):
    PUBLIC_API = "public_api"
    SCRAPE = "scrape"
    SELF_RUN = "self_run"
    ADVISORY_FEED = "advisory_feed"


class DataSourceStatus(StrEnum):
    UNTESTED = "untested"
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    RATE_LIMITED = "rate_limited"
    AUTH_REQUIRED = "auth_required"


class SkillRecord(BaseModel):
    """Normalized skill metadata ready for DB persistence."""

    id: str
    registry: str
    name: str
    version: str | None = None
    source_url: str | None = None
    description: str | None = None
    content_hash: str | None = None
    canonical_id: str | None = None
    developer_github: str | None = None
    ground_truth_label: GroundTruthLabel = GroundTruthLabel.UNKNOWN
    ground_truth_source: str | None = None
    ground_truth_detail: str | None = None
    ground_truth_derived_from: list[str] = Field(default_factory=list)
    in_holdout_set: bool = False
    dev_github_account_age_days: int | None = None
    dev_github_public_repos: int | None = None
    dev_github_contributions_last_year: int | None = None
    dev_skills_published: int | None = None
    dev_profile_raw: dict[str, Any] | None = None


class SkillPopularityRecord(BaseModel):
    """Source-specific popularity metrics for a skill listing."""

    skill_id: str
    source_id: str
    downloads: int | None = None
    installs_all_time: int | None = None
    installs_current: int | None = None
    stars: int | None = None
    comments: int | None = None
    versions: int | None = None
    raw: dict[str, Any] | None = None


class ClawHubOwnerRecord(BaseModel):
    """Cached owner metadata from the ClawHub detail endpoint."""

    skill_slug: str
    developer_github: str | None = None
    owner_display_name: str | None = None
    owner_image_url: str | None = None
    raw: dict[str, Any] | None = None


class DataSourceCheck(BaseModel):
    """Structured result from a Day 0 data source probe."""

    source_id: str
    source_type: DataSourceType
    status: DataSourceStatus
    checked_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    skills_covered: int = 0
    notes: str | None = None


def normalize_skill_id(registry: str, name: str, version: str | None = None) -> str:
    """Build a stable registry-scoped identifier."""
    normalized_name = name.strip().lower().replace(" ", "-")
    return f"{registry}:{normalized_name}@{version}" if version else f"{registry}:{normalized_name}"


def stable_content_hash(value: str | bytes) -> str:
    """Compute a reproducible SHA-256 hash."""
    payload = value.encode("utf-8") if isinstance(value, str) else value
    return hashlib.sha256(payload).hexdigest()


def canonical_skill_id(content_hash: str | None, fallback_id: str) -> str:
    """Prefer content hash for cross-registry dedup, otherwise fall back to the source id."""
    return content_hash or fallback_id


def severity_from_score(score: float | None) -> Severity | None:
    """Convert a normalized numeric score to the closest severity bucket.

    The thresholds intentionally align with the normalized severity scores used
    by the analysis pipeline so score-only scanners round-trip consistently.
    """
    if score is None:
        return None
    for floor, severity in SEVERITY_SCORE_FLOORS:
        if score >= floor:
            return severity
    return Severity.CLEAN


def build_scan_result(
    *,
    skill_id: str,
    scanner_name: str,
    risk_layer: RiskLayer,
    findings: list[Finding] | None = None,
    risk_score: float | None = None,
    raw_output: dict[str, Any] | None = None,
    content_hash: str | None = None,
    scanner_version: str | None = None,
    scanned_at: datetime | None = None,
) -> ScanResult:
    """Construct a normalized scan result with derived summary fields."""
    findings = findings or []
    risk_level = severity_from_score(risk_score)
    if findings:
        highest = max(findings, key=lambda finding: SEVERITY_ORDER[finding.severity])
        if risk_level is None or highest.severity in {Severity.CRITICAL, Severity.HIGH}:
            risk_level = highest.severity

    return ScanResult(
        skill_id=skill_id,
        content_hash=content_hash,
        scanner_name=scanner_name,
        scanner_version=scanner_version,
        risk_layer=risk_layer,
        scan_timestamp=scanned_at or datetime.now(UTC),
        findings=findings,
        risk_score=risk_score,
        risk_level=risk_level,
        findings_count=len(findings),
        raw_output=raw_output or {},
    )
