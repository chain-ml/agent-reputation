from __future__ import annotations

from datetime import UTC, datetime

from agent_rep.analysis.experiment import render_week2_report, run_week2_experiment
from agent_rep.ingest.base import build_scan_result
from agent_rep.models import Finding, RiskLayer, RiskLevel, Severity


def make_scan(
    *,
    skill_id: str,
    scanner_name: str,
    risk_layer: RiskLayer,
    severity: Severity | None = None,
    risk_score: float | None = None,
):
    findings = []
    if severity and severity is not Severity.CLEAN:
        findings.append(
            Finding(
                category="test",
                severity=severity,
                description=f"{severity.value} issue",
            )
        )

    return build_scan_result(
        skill_id=skill_id,
        scanner_name=scanner_name,
        risk_layer=risk_layer,
        findings=findings,
        risk_score=risk_score,
        scanned_at=datetime(2026, 3, 12, tzinfo=UTC),
    )


def test_week2_experiment_report_captures_scanner_baseline_and_lift() -> None:
    dataset = {
        "skill-mal": [
            make_scan(
                skill_id="skill-mal",
                scanner_name="clawsecure",
                risk_layer=RiskLayer.L3_ORCHESTRATION,
                severity=Severity.CRITICAL,
            ),
            make_scan(
                skill_id="skill-mal",
                scanner_name="metadata-watch",
                risk_layer=RiskLayer.L2_METADATA,
                risk_score=0.6,
            ),
        ],
        "skill-safe": [
            make_scan(
                skill_id="skill-safe",
                scanner_name="clawsecure",
                risk_layer=RiskLayer.L3_ORCHESTRATION,
                risk_score=0.1,
            ),
            make_scan(
                skill_id="skill-safe",
                scanner_name="metadata-watch",
                risk_layer=RiskLayer.L2_METADATA,
                risk_score=0.1,
            ),
            make_scan(
                skill_id="skill-safe",
                scanner_name="github-signals",
                risk_layer=RiskLayer.L2_METADATA,
                risk_score=0.0,
            ),
        ],
    }
    truth = {"skill-mal": True, "skill-safe": False}

    report = run_week2_experiment(dataset, truth)

    assert report.skill_count == 2
    assert report.aggregated_metrics.recall == 1.0
    assert report.best_single_scanner == "clawsecure"
    assert report.assessment_by_skill["skill-mal"] == RiskLevel.HIGH
    assert report.layer_f1_scores["L3_orchestration"] >= 0.0

    rendered = render_week2_report(report)
    assert "best_single_scanner=clawsecure" in rendered
    assert "aggregation_f1_lift=" in rendered
