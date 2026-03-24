"""Criterion 4 false-positive amplification analysis."""

from __future__ import annotations

from dataclasses import dataclass
from math import sqrt
from typing import Any

from agent_rep.ingest.repository import ReviewedSkillAnalysisEntry
from agent_rep.models import ScanResult, Severity

POSITIVE_IMPRESSIONS = {"needs_review", "high_concern"}
NEGATIVE_IMPRESSIONS = {"noise"}
AMBIGUOUS_IMPRESSIONS = {"ambiguous"}


@dataclass(frozen=True)
class ReviewerImpression:
    skill_id: str
    impression: str
    notes: str | None = None


@dataclass(frozen=True)
class ScannerPrecisionProfile:
    scanner_name: str
    flags_reviewed: int
    concern_flags: int
    noise_flags: int
    ambiguous_flags: int
    precision: float | None


@dataclass(frozen=True)
class FlagThresholdResult:
    min_flags: int
    skills_flagged: int
    concern_count: int
    noise_count: int
    ambiguous_count: int
    concern_rate: float | None


@dataclass(frozen=True)
class CorrelationCell:
    scanner_a: str
    scanner_b: str
    overlap_count: int
    phi_correlation: float | None


@dataclass(frozen=True)
class AggregationStrategyResult:
    strategy_name: str
    skills_flagged: int
    concern_count: int
    noise_count: int
    ambiguous_count: int
    concern_rate: float | None
    details: dict[str, Any]


@dataclass(frozen=True)
class FalsePositiveAnalysisReport:
    reviewer_count: int
    decisive_reviews: int
    concern_reviews: int
    noise_reviews: int
    ambiguous_reviews: int
    scanners: list[str]
    per_scanner_precision: list[ScannerPrecisionProfile]
    flag_thresholds: list[FlagThresholdResult]
    correlation_matrix: list[CorrelationCell]
    aggregation_strategies: list[AggregationStrategyResult]
    best_individual_precision: ScannerPrecisionProfile | None
    best_strategy: AggregationStrategyResult | None


def normalize_impression(value: str) -> str:
    normalized = value.strip().lower().replace("-", "_").replace(" ", "_")
    aliases = {
        "concern": "needs_review",
        "review": "needs_review",
        "likely_safe": "noise",
        "false_positive": "noise",
        "false_alarm": "noise",
        "unclear": "ambiguous",
    }
    return aliases.get(normalized, normalized)


def parse_reviewer_impressions(
    payload: dict[str, Any] | list[dict[str, Any]],
) -> list[ReviewerImpression]:
    rows = payload.get("reviews", []) if isinstance(payload, dict) else payload
    impressions: list[ReviewerImpression] = []
    for row in rows:
        if not row.get("skill_id"):
            raise ValueError("each review must include skill_id")
        impression = normalize_impression(str(row.get("impression", "")))
        if impression not in POSITIVE_IMPRESSIONS | NEGATIVE_IMPRESSIONS | AMBIGUOUS_IMPRESSIONS:
            raise ValueError(f"unsupported impression {row.get('impression')!r}")
        impressions.append(
            ReviewerImpression(
                skill_id=row["skill_id"],
                impression=impression,
                notes=row.get("notes"),
            )
        )
    if not impressions:
        raise ValueError("review file must include at least one review")
    return impressions


def _is_flagged(scan: ScanResult) -> bool:
    return scan.findings_count > 0 or (
        scan.risk_level is not None and scan.risk_level != Severity.CLEAN
    )


def _concern_outcome(impression: str) -> bool | None:
    if impression in POSITIVE_IMPRESSIONS:
        return True
    if impression in NEGATIVE_IMPRESSIONS:
        return False
    return None


def _flagged_scanners(entry: ReviewedSkillAnalysisEntry) -> set[str]:
    return {scan.scanner_name for scan in entry.scans if _is_flagged(scan)}


def _credibility_multiplier(entry: ReviewedSkillAnalysisEntry) -> float:
    age = entry.dev_github_account_age_days
    repos = entry.dev_github_public_repos
    members = entry.dev_github_org_members
    owner_type = entry.github_owner_type

    if owner_type == "Organization" and age is not None and age >= 365 and (members or 0) >= 5:
        return 0.75
    if age is not None and age <= 180:
        return 1.35
    if repos is not None and repos <= 1:
        return 1.25
    if owner_type == "Organization" and (members or 0) == 0:
        return 1.2
    return 1.0


def _rate(concern_count: int, noise_count: int) -> float | None:
    denominator = concern_count + noise_count
    if denominator == 0:
        return None
    return concern_count / denominator


def _phi_correlation(values_a: list[bool], values_b: list[bool]) -> float | None:
    if len(values_a) != len(values_b):
        raise ValueError("correlation inputs must have the same length")
    n11 = sum(1 for a, b in zip(values_a, values_b, strict=True) if a and b)
    n10 = sum(1 for a, b in zip(values_a, values_b, strict=True) if a and not b)
    n01 = sum(1 for a, b in zip(values_a, values_b, strict=True) if not a and b)
    n00 = sum(1 for a, b in zip(values_a, values_b, strict=True) if not a and not b)
    denominator = sqrt((n11 + n10) * (n01 + n00) * (n11 + n01) * (n10 + n00))
    if denominator == 0:
        return None
    return ((n11 * n00) - (n10 * n01)) / denominator


def build_false_positive_analysis_report(
    reviewed_entries: dict[str, ReviewedSkillAnalysisEntry],
    impressions: list[ReviewerImpression],
) -> FalsePositiveAnalysisReport:
    reviewed = {
        impression.skill_id: reviewed_entries[impression.skill_id]
        for impression in impressions
        if impression.skill_id in reviewed_entries
    }
    if not reviewed:
        raise ValueError("no reviewed skills matched the DB dataset")

    impression_by_skill = {impression.skill_id: impression for impression in impressions}
    scanners = sorted(
        {
            scan.scanner_name
            for entry in reviewed.values()
            for scan in entry.scans
            if _is_flagged(scan)
        }
    )

    concern_reviews = sum(
        1 for impression in impressions if impression.impression in POSITIVE_IMPRESSIONS
    )
    noise_reviews = sum(
        1 for impression in impressions if impression.impression in NEGATIVE_IMPRESSIONS
    )
    ambiguous_reviews = sum(
        1 for impression in impressions if impression.impression in AMBIGUOUS_IMPRESSIONS
    )
    decisive_reviews = concern_reviews + noise_reviews

    per_scanner_precision: list[ScannerPrecisionProfile] = []
    precision_weights: dict[str, float] = {}
    for scanner_name in scanners:
        concern_flags = 0
        noise_flags = 0
        ambiguous_flags = 0
        flags_reviewed = 0
        for skill_id, entry in reviewed.items():
            if scanner_name not in _flagged_scanners(entry):
                continue
            flags_reviewed += 1
            outcome = _concern_outcome(impression_by_skill[skill_id].impression)
            if outcome is True:
                concern_flags += 1
            elif outcome is False:
                noise_flags += 1
            else:
                ambiguous_flags += 1
        precision = _rate(concern_flags, noise_flags)
        precision_weights[scanner_name] = precision if precision is not None else 0.0
        per_scanner_precision.append(
            ScannerPrecisionProfile(
                scanner_name=scanner_name,
                flags_reviewed=flags_reviewed,
                concern_flags=concern_flags,
                noise_flags=noise_flags,
                ambiguous_flags=ambiguous_flags,
                precision=precision,
            )
        )

    max_flags = max((len(_flagged_scanners(entry)) for entry in reviewed.values()), default=0)
    flag_thresholds: list[FlagThresholdResult] = []
    for min_flags in range(1, max_flags + 1):
        concern_count = 0
        noise_count = 0
        ambiguous_count = 0
        skills_flagged = 0
        for skill_id, entry in reviewed.items():
            if len(_flagged_scanners(entry)) < min_flags:
                continue
            skills_flagged += 1
            outcome = _concern_outcome(impression_by_skill[skill_id].impression)
            if outcome is True:
                concern_count += 1
            elif outcome is False:
                noise_count += 1
            else:
                ambiguous_count += 1
        flag_thresholds.append(
            FlagThresholdResult(
                min_flags=min_flags,
                skills_flagged=skills_flagged,
                concern_count=concern_count,
                noise_count=noise_count,
                ambiguous_count=ambiguous_count,
                concern_rate=_rate(concern_count, noise_count),
            )
        )

    correlation_matrix: list[CorrelationCell] = []
    ordered_skills = sorted(reviewed)
    for index, scanner_a in enumerate(scanners):
        values_a = [
            scanner_a in _flagged_scanners(reviewed[skill_id])
            for skill_id in ordered_skills
        ]
        for scanner_b in scanners[index + 1:]:
            values_b = [
                scanner_b in _flagged_scanners(reviewed[skill_id])
                for skill_id in ordered_skills
            ]
            overlap_count = sum(1 for a, b in zip(values_a, values_b, strict=True) if a and b)
            correlation_matrix.append(
                CorrelationCell(
                    scanner_a=scanner_a,
                    scanner_b=scanner_b,
                    overlap_count=overlap_count,
                    phi_correlation=_phi_correlation(values_a, values_b),
                )
            )

    def _evaluate_strategy(
        name: str,
        predicate,
        *,
        details: dict[str, Any],
    ) -> AggregationStrategyResult:
        concern_count = 0
        noise_count = 0
        ambiguous_count = 0
        skills_flagged = 0
        for skill_id, entry in reviewed.items():
            if not predicate(entry):
                continue
            skills_flagged += 1
            outcome = _concern_outcome(impression_by_skill[skill_id].impression)
            if outcome is True:
                concern_count += 1
            elif outcome is False:
                noise_count += 1
            else:
                ambiguous_count += 1
        return AggregationStrategyResult(
            strategy_name=name,
            skills_flagged=skills_flagged,
            concern_count=concern_count,
            noise_count=noise_count,
            ambiguous_count=ambiguous_count,
            concern_rate=_rate(concern_count, noise_count),
            details=details,
        )

    aggregation_strategies = [
        _evaluate_strategy(
            "union",
            lambda entry: bool(_flagged_scanners(entry)),
            details={},
        ),
        _evaluate_strategy(
            "intersection_2plus",
            lambda entry: len(_flagged_scanners(entry)) >= 2,
            details={"min_flags": 2},
        ),
        _evaluate_strategy(
            "weighted_voting",
            lambda entry: sum(
                precision_weights[scanner_name]
                for scanner_name in _flagged_scanners(entry)
            ) >= 1.0,
            details={"weight_threshold": 1.0},
        ),
        _evaluate_strategy(
            "scanner_credibility_hybrid",
            lambda entry: (
                sum(
                    precision_weights[scanner_name]
                    for scanner_name in _flagged_scanners(entry)
                )
                * _credibility_multiplier(entry)
            ) >= 1.0,
            details={"weight_threshold": 1.0},
        ),
    ]

    best_individual_precision = max(
        (profile for profile in per_scanner_precision if profile.precision is not None),
        key=lambda profile: (profile.precision, profile.flags_reviewed),
        default=None,
    )
    best_strategy = max(
        (result for result in aggregation_strategies if result.concern_rate is not None),
        key=lambda result: (result.concern_rate, result.skills_flagged),
        default=None,
    )

    return FalsePositiveAnalysisReport(
        reviewer_count=len(impressions),
        decisive_reviews=decisive_reviews,
        concern_reviews=concern_reviews,
        noise_reviews=noise_reviews,
        ambiguous_reviews=ambiguous_reviews,
        scanners=scanners,
        per_scanner_precision=per_scanner_precision,
        flag_thresholds=flag_thresholds,
        correlation_matrix=correlation_matrix,
        aggregation_strategies=aggregation_strategies,
        best_individual_precision=best_individual_precision,
        best_strategy=best_strategy,
    )
