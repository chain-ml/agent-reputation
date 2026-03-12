"""Minimal Week 2 evaluation runner for public-data-only experiments."""

from __future__ import annotations

from dataclasses import dataclass

from agent_rep.analysis.ablation import run_layer_combinations
from agent_rep.analysis.aggregate import scan_score
from agent_rep.analysis.metrics import (
    BinaryMetrics,
    compute_binary_metrics,
    relative_improvement,
    wilson_interval,
)
from agent_rep.analysis.risk_level import assess_skill
from agent_rep.ingest.repository import load_labeled_skill_dataset
from agent_rep.models import RiskLayer, RiskLevel, ScanResult


@dataclass(frozen=True)
class Week2ExperimentReport:
    """Summary metrics for the public-data-only Phase 1 evaluation."""

    skill_count: int
    malicious_count: int
    safe_count: int
    aggregated_metrics: BinaryMetrics
    aggregated_recall_ci: tuple[float, float]
    aggregated_fpr_ci: tuple[float, float]
    scanner_metrics: dict[str, BinaryMetrics]
    best_single_scanner: str | None
    best_single_scanner_metrics: BinaryMetrics | None
    aggregation_f1_lift: float | None
    layer_f1_scores: dict[str, float]
    layer_coverage: dict[str, int]
    scanner_coverage: dict[str, int]
    scanner_calibration: dict[str, tuple[float, float, float, float]]
    scanner_score_ranges: dict[str, tuple[float, float, float]]
    assessment_by_skill: dict[str, RiskLevel]


def _ordered_truth(truth: dict[str, bool]) -> tuple[list[str], list[bool]]:
    skill_ids = sorted(truth)
    return skill_ids, [truth[skill_id] for skill_id in skill_ids]


def evaluate_aggregated_system(
    dataset: dict[str, list[ScanResult]],
    truth: dict[str, bool],
    *,
    positive_risk_levels: frozenset[RiskLevel] = frozenset({RiskLevel.HIGH}),
) -> tuple[BinaryMetrics, dict[str, RiskLevel]]:
    """Evaluate the aggregated assessment policy on labeled skills."""
    skill_ids, ordered_truth = _ordered_truth(truth)
    assessments = {
        skill_id: assess_skill(skill_id, dataset.get(skill_id, []))
        for skill_id in skill_ids
    }
    predictions = [
        assessments[skill_id].risk_level in positive_risk_levels
        for skill_id in skill_ids
    ]
    return (
        compute_binary_metrics(ordered_truth, predictions),
        {skill_id: assessment.risk_level for skill_id, assessment in assessments.items()},
    )


def evaluate_single_scanner(
    dataset: dict[str, list[ScanResult]],
    truth: dict[str, bool],
    scanner_name: str,
    *,
    positive_threshold: float = 0.7,
) -> BinaryMetrics:
    """Evaluate one scanner in isolation using its max per-skill score."""
    skill_ids, ordered_truth = _ordered_truth(truth)
    predictions: list[bool] = []

    for skill_id in skill_ids:
        scans = [scan for scan in dataset.get(skill_id, []) if scan.scanner_name == scanner_name]
        scanner_max = max((scan_score(scan) for scan in scans), default=0.0)
        predictions.append(scanner_max >= positive_threshold)

    return compute_binary_metrics(ordered_truth, predictions)


def _scanner_coverage(dataset: dict[str, list[ScanResult]]) -> dict[str, int]:
    coverage: dict[str, set[str]] = {}
    for skill_id, scans in dataset.items():
        for scan in scans:
            coverage.setdefault(scan.scanner_name, set()).add(skill_id)
    return {
        scanner_name: len(skill_ids)
        for scanner_name, skill_ids in sorted(coverage.items())
    }


def _layer_coverage(dataset: dict[str, list[ScanResult]]) -> dict[str, int]:
    coverage: dict[RiskLayer, set[str]] = {}
    for skill_id, scans in dataset.items():
        for scan in scans:
            coverage.setdefault(scan.risk_layer, set()).add(skill_id)
    return {
        layer.value: len(skill_ids)
        for layer, skill_ids in sorted(coverage.items(), key=lambda item: item[0].value)
    }


def _scanner_score_ranges(
    dataset: dict[str, list[ScanResult]],
) -> dict[str, tuple[float, float, float]]:
    scores: dict[str, list[float]] = {}
    for scans in dataset.values():
        for scan in scans:
            scores.setdefault(scan.scanner_name, []).append(scan_score(scan))
    return {
        scanner_name: (
            min(scanner_scores),
            sum(scanner_scores) / len(scanner_scores),
            max(scanner_scores),
        )
        for scanner_name, scanner_scores in sorted(scores.items())
        if scanner_scores
    }


def _scanner_calibration(
    dataset: dict[str, list[ScanResult]],
    truth: dict[str, bool],
) -> dict[str, tuple[float, float, float, float]]:
    skill_ids, ordered_truth = _ordered_truth(truth)
    calibrations: dict[str, tuple[float, float, float, float]] = {}

    for scanner_name in sorted({scan.scanner_name for scans in dataset.values() for scan in scans}):
        scores = [
            max(
                (
                    scan_score(scan)
                    for scan in dataset.get(skill_id, [])
                    if scan.scanner_name == scanner_name
                ),
                default=0.0,
            )
            for skill_id in skill_ids
        ]
        unique_scores = sorted(set(scores))
        candidates = {0.0, 1.0, *unique_scores}
        candidates.update(
            (left + right) / 2
            for left, right in zip(
                unique_scores,
                unique_scores[1:],
                strict=False,
            )
        )

        best_threshold = 0.7
        best_metrics = None
        for threshold in sorted(candidates):
            metrics = compute_binary_metrics(
                ordered_truth,
                [score >= threshold for score in scores],
            )
            candidate_key = (
                metrics.f1_score,
                metrics.recall,
                -metrics.false_positive_rate,
                -threshold,
            )
            best_key = None
            if best_metrics is not None:
                best_key = (
                    best_metrics.f1_score,
                    best_metrics.recall,
                    -best_metrics.false_positive_rate,
                    -best_threshold,
                )
            if best_key is None or candidate_key > best_key:
                best_threshold = threshold
                best_metrics = metrics

        if best_metrics is not None:
            calibrations[scanner_name] = (
                best_threshold,
                best_metrics.recall,
                best_metrics.false_positive_rate,
                best_metrics.f1_score,
            )

    return calibrations


def run_week2_experiment(
    dataset: dict[str, list[ScanResult]],
    truth: dict[str, bool],
) -> Week2ExperimentReport:
    """Run the minimal experiment suite described in the POC spec."""
    aggregated_metrics, assessment_levels = evaluate_aggregated_system(dataset, truth)

    malicious_total = sum(1 for value in truth.values() if value)
    safe_total = sum(1 for value in truth.values() if not value)
    aggregated_recall_ci = wilson_interval(aggregated_metrics.true_positives, malicious_total)
    aggregated_fpr_ci = wilson_interval(aggregated_metrics.false_positives, safe_total)

    scanner_names = sorted({scan.scanner_name for scans in dataset.values() for scan in scans})
    scanner_metrics = {
        scanner_name: evaluate_single_scanner(dataset, truth, scanner_name)
        for scanner_name in scanner_names
    }

    best_single_scanner = None
    best_single_scanner_metrics = None
    if scanner_metrics:
        best_single_scanner, best_single_scanner_metrics = max(
            scanner_metrics.items(),
            key=lambda item: item[1].f1_score,
        )

    aggregation_f1_lift = None
    if best_single_scanner_metrics is not None and best_single_scanner_metrics.f1_score > 0:
        aggregation_f1_lift = relative_improvement(
            best_single_scanner_metrics.f1_score,
            aggregated_metrics.f1_score,
        )

    layer_f1_scores = run_layer_combinations(
        dataset,
        [
            {RiskLayer.L1_IMPLEMENTATION},
            {RiskLayer.L2_METADATA},
            {RiskLayer.L3_ORCHESTRATION},
            {RiskLayer.L1_IMPLEMENTATION, RiskLayer.L2_METADATA},
            {RiskLayer.L2_METADATA, RiskLayer.L3_ORCHESTRATION},
            {RiskLayer.L1_IMPLEMENTATION, RiskLayer.L3_ORCHESTRATION},
            {RiskLayer.L1_IMPLEMENTATION, RiskLayer.L2_METADATA, RiskLayer.L3_ORCHESTRATION},
        ],
        lambda filtered: evaluate_aggregated_system(filtered, truth)[0].f1_score,
    )
    layer_coverage = _layer_coverage(dataset)
    scanner_coverage = _scanner_coverage(dataset)
    scanner_calibration = _scanner_calibration(dataset, truth)
    scanner_score_ranges = _scanner_score_ranges(dataset)

    return Week2ExperimentReport(
        skill_count=len(truth),
        malicious_count=malicious_total,
        safe_count=safe_total,
        aggregated_metrics=aggregated_metrics,
        aggregated_recall_ci=aggregated_recall_ci,
        aggregated_fpr_ci=aggregated_fpr_ci,
        scanner_metrics=scanner_metrics,
        best_single_scanner=best_single_scanner,
        best_single_scanner_metrics=best_single_scanner_metrics,
        aggregation_f1_lift=aggregation_f1_lift,
        layer_f1_scores=layer_f1_scores,
        layer_coverage=layer_coverage,
        scanner_coverage=scanner_coverage,
        scanner_calibration=scanner_calibration,
        scanner_score_ranges=scanner_score_ranges,
        assessment_by_skill=assessment_levels,
    )


async def run_week2_experiment_from_db(
    conn,
    *,
    holdout_only: bool = False,
    exclude_ground_truth_derived: bool = True,
) -> Week2ExperimentReport:
    """Load labeled data from PostgreSQL and run the Week 2 experiment."""
    dataset, truth = await load_labeled_skill_dataset(
        conn,
        holdout_only=holdout_only,
        exclude_ground_truth_derived=exclude_ground_truth_derived,
    )
    if not truth:
        raise ValueError("no labeled skills are available for Week 2 evaluation")
    return run_week2_experiment(dataset, truth)


def render_week2_report(report: Week2ExperimentReport) -> str:
    """Render a compact text report for the Week 2 checkpoint."""
    best_scanner_line = "none"
    if report.best_single_scanner and report.best_single_scanner_metrics:
        best_scanner_line = (
            f"{report.best_single_scanner} "
            f"(f1={report.best_single_scanner_metrics.f1_score:.2f})"
        )

    lift = "n/a"
    if report.aggregation_f1_lift is not None:
        lift = f"{report.aggregation_f1_lift:.1%}"

    layer_coverage = "none"
    if report.layer_coverage:
        layer_coverage = ", ".join(
            f"{layer}={count}"
            for layer, count in sorted(report.layer_coverage.items())
        )

    scanner_coverage = "none"
    if report.scanner_coverage:
        scanner_coverage = ", ".join(
            f"{scanner}={count}"
            for scanner, count in sorted(report.scanner_coverage.items())
        )

    calibration = "none"
    if report.scanner_calibration:
        calibration = ", ".join(
            (
                f"{scanner}=thr:{stats[0]:.2f}/rec:{stats[1]:.2f}/"
                f"fpr:{stats[2]:.2f}/f1:{stats[3]:.2f}"
            )
            for scanner, stats in sorted(report.scanner_calibration.items())
        )

    score_ranges = "none"
    if report.scanner_score_ranges:
        score_ranges = ", ".join(
            (
                f"{scanner}=min:{stats[0]:.2f}/avg:{stats[1]:.2f}/max:{stats[2]:.2f}"
            )
            for scanner, stats in sorted(report.scanner_score_ranges.items())
        )

    return "\n".join(
        [
            (
                f"skills={report.skill_count} "
                f"malicious={report.malicious_count} "
                f"safe={report.safe_count}"
            ),
            (
                "aggregated "
                f"recall={report.aggregated_metrics.recall:.2f} "
                f"fpr={report.aggregated_metrics.false_positive_rate:.2f} "
                f"f1={report.aggregated_metrics.f1_score:.2f}"
            ),
            (
                "recall_ci95="
                f"({report.aggregated_recall_ci[0]:.2f}, {report.aggregated_recall_ci[1]:.2f}) "
                "fpr_ci95="
                f"({report.aggregated_fpr_ci[0]:.2f}, {report.aggregated_fpr_ci[1]:.2f})"
            ),
            f"best_single_scanner={best_scanner_line}",
            f"aggregation_f1_lift={lift}",
            f"layer_coverage={layer_coverage}",
            f"scanner_coverage={scanner_coverage}",
            f"scanner_calibration={calibration}",
            f"scanner_score_ranges={score_ranges}",
        ]
    )
