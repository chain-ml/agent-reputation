from __future__ import annotations

from datetime import UTC, datetime
from math import isclose

from agent_rep.analysis.ablation import run_layer_combinations, run_leave_one_scanner_out
from agent_rep.analysis.aggregate import union_high_risk, weighted_risk_score
from agent_rep.analysis.classify import build_feature_row, rows_to_matrix
from agent_rep.analysis.metrics import compute_binary_metrics, relative_improvement, wilson_interval
from agent_rep.analysis.risk_level import assess_skill
from agent_rep.models import Finding, RiskLayer, Severity


def make_scan(
    *,
    skill_id: str,
    scanner_name: str,
    risk_layer: RiskLayer,
    severity: Severity | None = None,
    risk_score: float | None = None,
):
    from agent_rep.ingest.base import build_scan_result

    findings = []
    if severity is not None and severity is not Severity.CLEAN:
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


def test_weighted_risk_score_penalizes_missing_layers() -> None:
    scans = [
        make_scan(
            skill_id="clawhub:weather@1.0.0",
            scanner_name="clawsecure",
            risk_layer=RiskLayer.L3_ORCHESTRATION,
            risk_score=0.1,
        )
    ]

    assert weighted_risk_score(scans) > 0.4


def test_union_high_risk_detects_high_finding() -> None:
    scans = [
        make_scan(
            skill_id="clawhub:weather@1.0.0",
            scanner_name="skills_sh_snyk",
            risk_layer=RiskLayer.L3_ORCHESTRATION,
            severity=Severity.HIGH,
        )
    ]
    assert union_high_risk(scans) is True


def test_assess_skill_returns_high_for_critical_signal() -> None:
    scans = [
        make_scan(
            skill_id="clawhub:banking@1.0.0",
            scanner_name="clawsecure",
            risk_layer=RiskLayer.L3_ORCHESTRATION,
            severity=Severity.CRITICAL,
        )
    ]

    assessment = assess_skill("clawhub:banking@1.0.0", scans)
    assert assessment.risk_level.value == "HIGH"
    assert assessment.top_signals[0]["scanner"] == "clawsecure"


def test_metrics_and_confidence_interval() -> None:
    metrics = compute_binary_metrics(
        truth=[True, True, False, False],
        predictions=[True, False, True, False],
    )

    assert metrics.recall == 0.5
    assert metrics.false_positive_rate == 0.5
    low, high = wilson_interval(17, 20)
    assert 0.0 <= low <= high <= 1.0
    assert isclose(relative_improvement(0.5, 0.6), 0.2)


def test_feature_rows_and_ablation_helpers() -> None:
    dataset = {
        "skill-a": [
            make_scan(
                skill_id="skill-a",
                scanner_name="clawsecure",
                risk_layer=RiskLayer.L3_ORCHESTRATION,
                risk_score=0.8,
            ),
            make_scan(
                skill_id="skill-a",
                scanner_name="mcphound",
                risk_layer=RiskLayer.L2_METADATA,
                risk_score=0.6,
            ),
        ],
        "skill-b": [
            make_scan(
                skill_id="skill-b",
                scanner_name="clawsecure",
                risk_layer=RiskLayer.L3_ORCHESTRATION,
                risk_score=0.1,
            )
        ],
    }

    row = build_feature_row("skill-a", dataset["skill-a"], {"account_age_days": 30}, label=1)
    names, matrix, labels = rows_to_matrix([row])
    assert "developer::account_age_days" in names
    assert len(matrix) == 1
    assert labels == [1]

    def evaluator(scans_by_skill):
        return float(sum(len(scans) for scans in scans_by_skill.values()))

    scanner_results = run_leave_one_scanner_out(dataset, evaluator)
    assert set(scanner_results) == {"clawsecure", "mcphound"}

    layer_results = run_layer_combinations(
        dataset,
        [
            {RiskLayer.L3_ORCHESTRATION},
            {RiskLayer.L2_METADATA, RiskLayer.L3_ORCHESTRATION},
        ],
        evaluator,
    )
    assert len(layer_results) == 2
