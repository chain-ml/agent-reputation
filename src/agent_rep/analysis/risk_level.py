"""Opinionated LOW/MEDIUM/HIGH assignment helpers."""

from __future__ import annotations

from agent_rep.analysis.aggregate import top_findings, union_high_risk, weighted_risk_score
from agent_rep.models import RiskAssessment, RiskLevel, ScanResult


def summarize_top_signals(scans: list[ScanResult], limit: int = 2) -> str:
    """Generate a short explanation from the highest-signal findings."""
    signals = top_findings(scans, limit=limit)
    if not signals:
        return ""

    parts = [
        f"{signal['scanner']} flagged {signal['category']} ({signal['severity']})"
        for signal in signals
    ]
    return "; ".join(parts)


def assign_risk_level(score: float, scans: list[ScanResult]) -> tuple[RiskLevel, str]:
    """Assign a user-facing risk level with a brief explanation."""
    if not scans:
        return RiskLevel.MEDIUM, "No scan data available; unscanned is not safe"

    if union_high_risk(scans):
        explanation = summarize_top_signals(scans, limit=2) or "High-severity findings reported"
        return RiskLevel.HIGH, explanation

    layers_scanned = {scan.risk_layer for scan in scans}
    if score > 0.7:
        explanation = summarize_top_signals(scans, limit=2) or "Elevated aggregate risk score"
        return RiskLevel.HIGH, explanation
    if score > 0.4 or len(layers_scanned) < 2:
        return RiskLevel.MEDIUM, summarize_top_signals(scans, limit=2) or "Incomplete scan coverage"

    explanation = (
        f"Scanned by {len(scans)} scanners across {len(layers_scanned)} layers "
        "with no significant findings"
    )
    return (
        RiskLevel.LOW,
        explanation,
    )


def assess_skill(skill_id: str, scans: list[ScanResult]) -> RiskAssessment:
    """Build a full risk assessment record for a skill."""
    score = weighted_risk_score(scans)
    risk_level, explanation = assign_risk_level(score, scans)
    layers_scanned = sorted({scan.risk_layer for scan in scans}, key=lambda layer: layer.value)
    return RiskAssessment(
        skill_id=skill_id,
        risk_level=risk_level,
        risk_explanation=explanation,
        aggregated_score=score,
        scanners_run=len({scan.scanner_name for scan in scans}),
        layers_scanned=layers_scanned,
        top_signals=top_findings(scans),
    )
