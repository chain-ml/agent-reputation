"""Cisco AI Skill Scanner adapter.

Runs `cisco-ai-skill-scanner` inside a Docker container.
Outputs SARIF format, parsed into Finding objects.

Risk layer: L3_ORCHESTRATION
Priority: P1

Ownership: Claude Code (ccode-spike branch)
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from agent_rep.models import Finding, RiskLayer, ScanResult, Severity
from agent_rep.scanners.base import BaseScanner, DockerSandbox

logger = logging.getLogger(__name__)

CISCO_SKILL_IMAGE = "agent-rep/cisco-skill-scanner:latest"

# SARIF level -> our Severity
SARIF_LEVEL_MAP = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.CLEAN,
}


class CiscoSkillScanner(BaseScanner):
    """Adapter for Cisco AI Skill Scanner (SARIF output)."""

    @property
    def scanner_name(self) -> str:
        return "cisco-skill-scanner"

    @property
    def scanner_version(self) -> str | None:
        return None

    @property
    def risk_layer(self) -> RiskLayer:
        return RiskLayer.L3_ORCHESTRATION

    def __init__(self):
        self._sandbox = DockerSandbox(image=CISCO_SKILL_IMAGE)

    async def scan(self, skill_path: Path, *, skill_id: str | None = None) -> ScanResult:
        """Run Cisco Skill Scanner on a skill directory."""
        result = await self._sandbox.run(
            skill_path,
            ["cisco-ai-skill-scanner", "--format", "sarif", "/skill"],
        )

        findings = self.parse_output(result.stdout)
        raw_output = None
        try:
            raw_output = json.loads(result.stdout)
        except (json.JSONDecodeError, TypeError):
            raw_output = {"stdout": result.stdout, "stderr": result.stderr}

        return self._make_result(
            skill_id=skill_id or str(skill_path),
            findings=findings,
            raw_output=raw_output,
        )

    def parse_output(self, raw: str) -> list[Finding]:
        """Parse SARIF output into Finding objects."""
        try:
            sarif = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            logger.warning("Failed to parse Cisco Skill Scanner output as SARIF JSON")
            return []

        findings: list[Finding] = []
        runs = sarif.get("runs", [])

        for run in runs:
            rules = {
                r["id"]: r
                for r in run.get("tool", {}).get("driver", {}).get("rules", [])
            }

            for result in run.get("results", []):
                rule_id = result.get("ruleId", "unknown")
                level = result.get("level", "warning")
                message = result.get("message", {}).get("text", "")

                # Enrich from rule metadata
                rule = rules.get(rule_id, {})
                rule_desc = rule.get("shortDescription", {}).get("text", "")

                # Extract CWE from rule tags
                cwe_id = None
                owasp = None
                for tag in rule.get("properties", {}).get("tags", []):
                    if tag.startswith("CWE-"):
                        cwe_id = tag
                    if tag.startswith("OWASP"):
                        owasp = tag

                findings.append(
                    Finding(
                        category=rule_id,
                        severity=SARIF_LEVEL_MAP.get(level, Severity.MEDIUM),
                        description=message or rule_desc,
                        evidence=_extract_evidence(result),
                        owasp_category=owasp,
                        cwe_id=cwe_id,
                    )
                )

        return findings


def _extract_evidence(result: dict) -> str | None:
    """Extract location info from SARIF result as evidence string."""
    locations = result.get("locations", [])
    if not locations:
        return None

    loc = locations[0].get("physicalLocation", {})
    artifact = loc.get("artifactLocation", {}).get("uri", "")
    region = loc.get("region", {})
    line = region.get("startLine", "?")
    return f"{artifact}:{line}" if artifact else None
