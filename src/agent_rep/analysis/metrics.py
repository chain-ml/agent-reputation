"""Metrics helpers for evaluating aggregation strategies."""

from __future__ import annotations

from dataclasses import dataclass
from math import sqrt


@dataclass(frozen=True)
class BinaryMetrics:
    recall: float
    precision: float
    false_positive_rate: float
    accuracy: float
    f1_score: float
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int


def compute_binary_metrics(
    truth: list[bool],
    predictions: list[bool],
) -> BinaryMetrics:
    """Compute core binary classification metrics."""
    if len(truth) != len(predictions):
        raise ValueError("truth and predictions must have the same length")
    if not truth:
        raise ValueError("truth and predictions must be non-empty")

    tp = sum(1 for actual, pred in zip(truth, predictions, strict=True) if actual and pred)
    fp = sum(1 for actual, pred in zip(truth, predictions, strict=True) if not actual and pred)
    tn = sum(1 for actual, pred in zip(truth, predictions, strict=True) if not actual and not pred)
    fn = sum(1 for actual, pred in zip(truth, predictions, strict=True) if actual and not pred)

    recall = tp / (tp + fn) if (tp + fn) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0
    accuracy = (tp + tn) / len(truth)
    f1_score = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return BinaryMetrics(
        recall=recall,
        precision=precision,
        false_positive_rate=false_positive_rate,
        accuracy=accuracy,
        f1_score=f1_score,
        true_positives=tp,
        false_positives=fp,
        true_negatives=tn,
        false_negatives=fn,
    )


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Compute a Wilson score confidence interval for a binomial proportion."""
    if total <= 0:
        raise ValueError("total must be positive")

    p_hat = successes / total
    denominator = 1 + (z**2 / total)
    center = (p_hat + (z**2 / (2 * total))) / denominator
    margin = (
        z
        * sqrt((p_hat * (1 - p_hat) / total) + (z**2 / (4 * total**2)))
        / denominator
    )
    return max(0.0, center - margin), min(1.0, center + margin)


def relative_improvement(baseline: float, candidate: float) -> float:
    """Compute percent improvement over a baseline metric."""
    if baseline == 0:
        if candidate == 0:
            return 0.0
        raise ValueError("baseline must be non-zero when candidate is non-zero")
    return (candidate - baseline) / baseline
