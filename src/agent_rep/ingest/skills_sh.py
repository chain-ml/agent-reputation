"""Normalization helpers for skills.sh audits."""

from __future__ import annotations

from typing import Any

from agent_rep.ingest.base import build_scan_result, normalize_skill_id, stable_content_hash
from agent_rep.models import Finding, RiskLayer, ScanResult, Severity


def _extract_findings(items: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for item in items:
        severity = Severity(item.get("severity", "MEDIUM").upper())
        description = item.get("description") or item.get("message") or "No description provided"
        findings.append(
            Finding(
                category=item.get("category", "unknown"),
                severity=severity,
                description=description,
                evidence=item.get("evidence"),
                owasp_category=item.get("owasp_category"),
                cwe_id=item.get("cwe_id"),
            )
        )
    return findings


def parse_skills_sh_audit(
    payload: dict[str, Any],
    *,
    scanner_name: str,
    layer: RiskLayer = RiskLayer.L3_ORCHESTRATION,
) -> ScanResult:
    """Normalize one skills.sh audit result."""
    registry = payload.get("registry", "skills_sh")
    name = payload["name"]
    version = payload.get("version")
    skill_id = normalize_skill_id(registry, name, version)
    source_url = payload.get("source_url") or payload.get("url") or skill_id
    findings = _extract_findings(payload.get("findings", []))

    return build_scan_result(
        skill_id=skill_id,
        content_hash=payload.get("content_hash") or stable_content_hash(source_url),
        scanner_name=scanner_name,
        scanner_version=payload.get("scanner_version"),
        risk_layer=layer,
        findings=findings,
        risk_score=payload.get("risk_score"),
        raw_output=payload,
    )
