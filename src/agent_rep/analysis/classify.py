"""Feature extraction and optional ML helpers."""

from __future__ import annotations

from dataclasses import dataclass

from agent_rep.analysis.aggregate import aggregate_layer_scores, scan_score
from agent_rep.models import RiskLayer, ScanResult


@dataclass(frozen=True)
class FeatureRow:
    """Feature vector for a single skill."""

    skill_id: str
    features: dict[str, float]
    label: int | None = None


def build_feature_row(
    skill_id: str,
    scans: list[ScanResult],
    developer_features: dict[str, float] | None = None,
    label: int | None = None,
) -> FeatureRow:
    """Convert scans plus developer metadata into a flat feature vector."""
    features: dict[str, float] = {}

    layer_scores = aggregate_layer_scores(scans)
    for layer in RiskLayer:
        features[f"layer_score::{layer.value}"] = layer_scores.get(layer, 0.0)
        features[f"layer_present::{layer.value}"] = 1.0 if layer in layer_scores else 0.0

    scanner_names = sorted({scan.scanner_name for scan in scans})
    for scanner_name in scanner_names:
        scanner_scans = [scan for scan in scans if scan.scanner_name == scanner_name]
        features[f"scanner_score::{scanner_name}"] = max(scan_score(scan) for scan in scanner_scans)
        features[f"scanner_count::{scanner_name}"] = float(len(scanner_scans))

    if developer_features:
        for key, value in developer_features.items():
            features[f"developer::{key}"] = value

    return FeatureRow(skill_id=skill_id, features=features, label=label)


def rows_to_matrix(rows: list[FeatureRow]) -> tuple[list[str], list[list[float]], list[int] | None]:
    """Convert sparse feature rows into a dense matrix for sklearn/xgboost."""
    feature_names = sorted({name for row in rows for name in row.features})
    matrix = [[row.features.get(name, 0.0) for name in feature_names] for row in rows]
    labels = [row.label for row in rows]

    if any(label is None for label in labels):
        return feature_names, matrix, None

    assert all(label is not None for label in labels)
    return feature_names, matrix, [int(label) for label in labels]


def train_xgboost_classifier(rows: list[FeatureRow]):
    """Train an XGBoost classifier lazily so analysis deps remain optional."""
    try:
        from xgboost import XGBClassifier
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "xgboost is not installed; run `uv sync --extra analysis` before training"
        ) from exc

    feature_names, matrix, labels = rows_to_matrix(rows)
    if labels is None:
        raise ValueError("all rows must include labels for training")

    model = XGBClassifier(
        n_estimators=100,
        max_depth=4,
        learning_rate=0.1,
        subsample=0.9,
        colsample_bytree=0.9,
        eval_metric="logloss",
    )
    model.fit(matrix, labels)
    return model, feature_names
