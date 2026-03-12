"""Normalization helpers for ClawSecure API responses."""

from __future__ import annotations

from typing import Any

from agent_rep.ingest.base import build_scan_result, normalize_skill_id, stable_content_hash
from agent_rep.models import Finding, RiskLayer, Severity


def parse_clawsecure_response(payload: dict[str, Any]) -> tuple[str, list[Finding], float | None]:
    """Extract the normalized pieces needed to build a `ScanResult`."""
    findings: list[Finding] = []
    for item in payload.get("findings", []):
        description = (
            item.get("description") or item.get("title") or "No description provided"
        )
        findings.append(
            Finding(
                category=item.get("category", "unknown"),
                severity=Severity(item.get("severity", "MEDIUM").upper()),
                description=description,
                evidence=item.get("evidence"),
                owasp_category=item.get("owasp_category"),
                cwe_id=item.get("cwe_id"),
            )
        )

    registry = payload.get("registry", "clawhub")
    name = payload["name"]
    version = payload.get("version")
    skill_id = normalize_skill_id(registry, name, version)
    return skill_id, findings, payload.get("risk_score")


def build_clawsecure_scan(payload: dict[str, Any]):
    """Normalize a full ClawSecure payload into a `ScanResult`."""
    skill_id, findings, risk_score = parse_clawsecure_response(payload)
    source_url = payload.get("source_url") or payload.get("url") or skill_id
    return build_scan_result(
        skill_id=skill_id,
        content_hash=payload.get("content_hash") or stable_content_hash(source_url),
        scanner_name="clawsecure",
        scanner_version=payload.get("scanner_version"),
        risk_layer=RiskLayer.L3_ORCHESTRATION,
        findings=findings,
        risk_score=risk_score,
        raw_output=payload,
    )
