"""Normalization helpers for Aguara results."""

from __future__ import annotations

from typing import Any

from agent_rep.ingest.base import build_scan_result, normalize_skill_id
from agent_rep.models import Finding, RiskLayer, Severity


def parse_aguara_result(payload: dict[str, Any]):
    """Normalize Aguara output into a `ScanResult`.

    Aguara payloads have been observed using both `results` and `findings`
    envelopes across different integration modes, so accept either.
    """
    raw_findings = payload.get("results") or payload.get("findings") or []
    findings = [
        Finding(
            category=item.get("rule_id", "aguara_rule"),
            severity=Severity(item.get("severity", "MEDIUM").upper()),
            description=item.get("message") or item.get("description") or "No description provided",
            evidence=item.get("evidence"),
        )
        for item in raw_findings
    ]
    skill_id = normalize_skill_id(
        payload.get("registry", "unknown"),
        payload["name"],
        payload.get("version"),
    )
    return build_scan_result(
        skill_id=skill_id,
        content_hash=payload.get("content_hash"),
        scanner_name="aguara",
        scanner_version=payload.get("scanner_version"),
        risk_layer=RiskLayer.L3_ORCHESTRATION,
        findings=findings,
        risk_score=payload.get("risk_score"),
        raw_output=payload,
    )
