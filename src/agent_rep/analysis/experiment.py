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
        assessment_by_skill=assessment_levels,
    )


async def run_week2_experiment_from_db(
    conn,
    *,
    holdout_only: bool = False,
) -> Week2ExperimentReport:
    """Load labeled data from PostgreSQL and run the Week 2 experiment."""
    dataset, truth = await load_labeled_skill_dataset(conn, holdout_only=holdout_only)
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
        ]
    )
