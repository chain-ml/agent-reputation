"""Normalization helpers for skills.sh audits."""

from __future__ import annotations

import json
import re
from typing import Any

from agent_rep.ingest.base import (
    GroundTruthLabel,
    SkillRecord,
    build_scan_result,
    canonical_skill_id,
    normalize_skill_id,
    stable_content_hash,
)
from agent_rep.models import Finding, RiskLayer, ScanResult, Severity

SKILLS_SH_AUDITS_PAYLOAD_RE = re.compile(
    r'(\{\\\"initialRows\\\"\s*:\s*.*?\\\"totalRows\\\"\s*:\s*\d+\})',
    re.DOTALL,
)

RISK_SCORE_BY_LABEL: dict[str, float] = {
    "SAFE": 0.0,
    "CLEAN": 0.0,
    "LOW": 0.25,
    "MEDIUM": 0.6,
    "MED": 0.6,
    "HIGH": 0.85,
    "CRITICAL": 1.0,
}


def _coerce_severity(value: str | None, default: Severity = Severity.MEDIUM) -> Severity:
    if not value:
        return default
    try:
        return Severity(value.upper())
    except ValueError:
        return default


def _risk_score_from_label(value: str | None) -> float | None:
    if not value:
        return None
    normalized = value.upper()
    if normalized in {"SAFE", "CLEAN"}:
        return None
    return RISK_SCORE_BY_LABEL.get(normalized)


def _normalize_category(value: str | None, fallback: str) -> str:
    if not value:
        return fallback
    return value.strip().lower().replace(" ", "_")


def _extract_findings(items: list[dict[str, Any]]) -> list[Finding]:
    findings: list[Finding] = []
    for item in items:
        severity = _coerce_severity(item.get("severity"))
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


def extract_skills_sh_audits_payload(document: str) -> dict[str, Any]:
    """Decode the embedded `initialRows` payload from the public audits page."""
    stripped = document.lstrip()
    if stripped.startswith("{"):
        payload = json.loads(stripped)
        if "initialRows" in payload:
            return payload

    match = SKILLS_SH_AUDITS_PAYLOAD_RE.search(document)
    if match is None:
        raise ValueError("Could not locate skills.sh audits payload in document")

    encoded_payload = match.group(1)
    decoded_payload = encoded_payload.encode("utf-8").decode("unicode_escape")
    payload = json.loads(decoded_payload)
    if "initialRows" not in payload:
        raise ValueError("skills.sh audits payload missing initialRows")
    return payload


def _skills_sh_row_name(payload: dict[str, Any]) -> str:
    source = payload.get("source", "").strip("/")
    skill_id = payload.get("skillId") or payload.get("name")
    if not skill_id:
        raise ValueError("skills.sh audit row missing skillId/name")
    return f"{source}/{skill_id}" if source else str(skill_id)


def _skills_sh_source_url(payload: dict[str, Any]) -> str:
    source = payload.get("source", "").strip("/")
    skill_id = payload.get("skillId") or payload.get("name")
    if source and skill_id:
        return f"https://skills.sh/{source}/{skill_id}"
    return "https://skills.sh/audits"


def _skills_sh_content_hash(payload: dict[str, Any]) -> str:
    for partner_key in ("agentTrustHub", "socket", "snyk"):
        partner = payload.get(partner_key) or {}
        skill_folder_hash = partner.get("skillFolderHash")
        if skill_folder_hash:
            return skill_folder_hash
    return stable_content_hash(_skills_sh_source_url(payload))


def parse_skills_sh_audit_skill(payload: dict[str, Any]) -> SkillRecord:
    """Normalize one combined skills.sh audit row into a canonical skill record."""
    name = _skills_sh_row_name(payload)
    source_url = _skills_sh_source_url(payload)
    content_hash = _skills_sh_content_hash(payload)
    owner = payload.get("source", "").split("/", 1)[0] or None
    skill_id = normalize_skill_id("skills_sh", name)
    return SkillRecord(
        id=skill_id,
        registry="skills_sh",
        name=name,
        source_url=source_url,
        content_hash=content_hash,
        canonical_id=canonical_skill_id(content_hash, skill_id),
        developer_github=owner,
        ground_truth_label=GroundTruthLabel.UNKNOWN,
    )


def _build_gen_findings(payload: dict[str, Any], *, severity: Severity) -> list[Finding]:
    gemini_analysis = payload.get("gemini_analysis", {})
    summary = gemini_analysis.get("summary") or payload.get("summary") or "No description provided"
    categories = gemini_analysis.get("categories") or []
    findings = [
        Finding(
            category=_normalize_category(category, "agent_trust_hub"),
            severity=severity,
            description=summary,
        )
        for category in categories
        if str(category).upper() != "SAFE"
    ]
    if findings or severity in {Severity.CLEAN, Severity.LOW}:
        return findings
    return [
        Finding(
            category="agent_trust_hub",
            severity=severity,
            description=summary,
        )
    ]


def _build_socket_findings(payload: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for alert in payload.get("alerts", []):
        props = alert.get("props", {})
        findings.append(
            Finding(
                category=_normalize_category(alert.get("category"), "socket_alert"),
                severity=_coerce_severity(alert.get("severity"), Severity.LOW),
                description=props.get("notes") or alert.get("type") or "Socket alert",
                evidence=alert.get("file"),
            )
        )
    return findings


def _build_snyk_findings(payload: dict[str, Any], *, severity: Severity) -> list[Finding]:
    findings = _extract_findings(payload.get("issues", []))
    if findings:
        return findings

    summary = payload.get("summary")
    if not summary or severity in {Severity.CLEAN, Severity.LOW}:
        return []

    return [
        Finding(
            category="snyk_audit",
            severity=severity,
            description=summary,
        )
    ]


def parse_skills_sh_audits_row(payload: dict[str, Any]) -> list[ScanResult]:
    """Normalize one combined audits row into per-partner scan results."""
    skill = parse_skills_sh_audit_skill(payload)
    scans: list[ScanResult] = []

    gen_payload = (payload.get("agentTrustHub") or {}).get("result", {})
    gen_label = gen_payload.get("overall_risk_level")
    gen_severity = _coerce_severity(gen_label, Severity.CLEAN)
    scans.append(
        build_scan_result(
            skill_id=skill.id,
            content_hash=skill.content_hash,
            scanner_name="skills_sh_gen",
            risk_layer=RiskLayer.L3_ORCHESTRATION,
            findings=_build_gen_findings(gen_payload, severity=gen_severity),
            risk_score=_risk_score_from_label(gen_label),
            raw_output=payload.get("agentTrustHub") or {},
        )
    )

    socket_payload = (payload.get("socket") or {}).get("result", {})
    socket_findings = _build_socket_findings(socket_payload)
    socket_score = None
    if socket_findings:
        socket_score = max(
            _risk_score_from_label(finding.severity.value) or 0.0
            for finding in socket_findings
        )
    scans.append(
        build_scan_result(
            skill_id=skill.id,
            content_hash=skill.content_hash,
            scanner_name="skills_sh_socket",
            risk_layer=RiskLayer.L2_METADATA,
            findings=socket_findings,
            risk_score=socket_score,
            raw_output=payload.get("socket") or {},
        )
    )

    snyk_payload = (payload.get("snyk") or {}).get("result", {})
    snyk_label = snyk_payload.get("overall_risk_level")
    snyk_severity = _coerce_severity(snyk_label, Severity.CLEAN)
    scans.append(
        build_scan_result(
            skill_id=skill.id,
            content_hash=skill.content_hash,
            scanner_name="skills_sh_snyk",
            risk_layer=RiskLayer.L3_ORCHESTRATION,
            findings=_build_snyk_findings(snyk_payload, severity=snyk_severity),
            risk_score=_risk_score_from_label(snyk_label),
            raw_output=payload.get("snyk") or {},
        )
    )
    return scans
