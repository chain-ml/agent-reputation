"""Core data models for scan results and findings."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class RiskLayer(StrEnum):
    L1_IMPLEMENTATION = "L1_implementation"
    L2_METADATA = "L2_metadata"
    L3_ORCHESTRATION = "L3_orchestration"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    CLEAN = "CLEAN"


class RiskLevel(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Finding(BaseModel):
    category: str  # e.g., "prompt_injection", "credential_access", "tool_poisoning"
    severity: Severity
    description: str
    evidence: str | None = None
    owasp_category: str | None = None
    cwe_id: str | None = None


class ScanResult(BaseModel):
    skill_id: str  # registry:name@version
    content_hash: str | None = None  # SHA-256 (Gen Skill ID compatible)
    scanner_name: str
    scanner_version: str | None = None
    risk_layer: RiskLayer
    scan_timestamp: datetime = Field(default_factory=datetime.now)

    findings: list[Finding] = Field(default_factory=list)

    risk_score: float | None = None  # 0.0-1.0 if scanner provides one
    risk_level: Severity | None = None
    findings_count: int = 0

    raw_output: dict | None = None


class RiskAssessment(BaseModel):
    """Aggregated risk assessment for a skill."""

    skill_id: str
    risk_level: RiskLevel
    risk_explanation: str
    aggregated_score: float
    scanners_run: int = 0
    layers_scanned: list[RiskLayer] = Field(default_factory=list)
    top_signals: list[dict] = Field(default_factory=list)
