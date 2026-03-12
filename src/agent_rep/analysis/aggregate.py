"""Signal aggregation helpers for Phase 1 analysis."""

from __future__ import annotations

from collections import defaultdict

from agent_rep.models import RiskLayer, ScanResult, Severity

SEVERITY_SCORES: dict[Severity, float] = {
    Severity.CLEAN: 0.0,
    Severity.LOW: 0.2,
    Severity.MEDIUM: 0.5,
    Severity.HIGH: 0.8,
    Severity.CRITICAL: 1.0,
}

LAYER_WEIGHTS: dict[RiskLayer, float] = {
    RiskLayer.L1_IMPLEMENTATION: 0.35,
    RiskLayer.L2_METADATA: 0.30,
    RiskLayer.L3_ORCHESTRATION: 0.35,
}


def severity_to_score(severity: Severity | str) -> float:
    """Convert a normalized severity label into a comparable score."""
    normalized = severity if isinstance(severity, Severity) else Severity(str(severity))
    return SEVERITY_SCORES[normalized]


def scan_score(scan: ScanResult) -> float:
    """Return a normalized score for a single scan result."""
    if scan.risk_score is not None:
        return max(0.0, min(1.0, scan.risk_score))
    if scan.findings:
        return max(severity_to_score(finding.severity) for finding in scan.findings)
    if scan.risk_level is not None:
        return severity_to_score(scan.risk_level)
    return 0.0


def aggregate_layer_scores(scans: list[ScanResult]) -> dict[RiskLayer, float]:
    """Collapse scan results into one conservative score per risk layer."""
    scores_by_layer: dict[RiskLayer, list[float]] = defaultdict(list)
    for scan in scans:
        scores_by_layer[scan.risk_layer].append(scan_score(scan))

    return {
        layer: max(layer_scores)
        for layer, layer_scores in scores_by_layer.items()
        if layer_scores
    }


def weighted_risk_score(scans: list[ScanResult], missing_layer_penalty: float = 0.17) -> float:
    """Compute a risk score that penalizes missing scan coverage."""
    if not scans:
        return 0.5

    layer_scores = aggregate_layer_scores(scans)
    weighted_sum = 0.0
    weights_sum = 0.0

    for layer, weight in LAYER_WEIGHTS.items():
        if layer in layer_scores:
            weighted_sum += layer_scores[layer] * weight
            weights_sum += weight

    if weights_sum == 0:
        return 0.5

    score = weighted_sum / weights_sum
    missing_layers = len(LAYER_WEIGHTS) - len(layer_scores)
    return min(1.0, score + (missing_layers * missing_layer_penalty))


def union_high_risk(scans: list[ScanResult]) -> bool:
    """Return True when any scan reports a high-severity issue."""
    for scan in scans:
        if any(finding.severity in {Severity.HIGH, Severity.CRITICAL} for finding in scan.findings):
            return True
        if scan.risk_level in {Severity.HIGH, Severity.CRITICAL}:
            return True
        if scan_score(scan) >= SEVERITY_SCORES[Severity.HIGH]:
            return True
    return False


def top_findings(scans: list[ScanResult], limit: int = 3) -> list[dict[str, str]]:
    """Return the most severe findings across scans for explanations and reports."""
    findings: list[tuple[float, dict[str, str]]] = []
    for scan in scans:
        for finding in scan.findings:
            findings.append(
                (
                    severity_to_score(finding.severity),
                    {
                        "scanner": scan.scanner_name,
                        "layer": scan.risk_layer.value,
                        "severity": finding.severity.value,
                        "category": finding.category,
                        "description": finding.description,
                    },
                )
            )

    findings.sort(key=lambda item: item[0], reverse=True)
    return [item[1] for item in findings[:limit]]
