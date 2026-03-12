"""MCPhound adapter.

Python package, Docker sandboxed.
Unique features: attack path graphs (NetworkX), rug-pull detection via
tool definition hashing.

Risk layer: L2_METADATA
Priority: P2

Ownership: Claude Code (ccode-spike branch)
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from agent_rep.models import Finding, RiskLayer, ScanResult, Severity
from agent_rep.scanners.base import BaseScanner, DockerSandbox

logger = logging.getLogger(__name__)

MCPHOUND_IMAGE = "agent-rep/mcphound:latest"


class McpHoundScanner(BaseScanner):
    """Adapter for MCPhound (trust scores + attack path analysis)."""

    @property
    def scanner_name(self) -> str:
        return "mcphound"

    @property
    def scanner_version(self) -> str | None:
        return None

    @property
    def risk_layer(self) -> RiskLayer:
        return RiskLayer.L2_METADATA

    def __init__(self):
        self._sandbox = DockerSandbox(image=MCPHOUND_IMAGE)

    async def scan(self, skill_path: Path, *, skill_id: str | None = None) -> ScanResult:
        """Run MCPhound on a skill directory."""
        result = await self._sandbox.run(
            skill_path,
            ["mcphound", "analyze", "--format", "json", "/skill"],
        )

        findings = self.parse_output(result.stdout)

        raw_output = None
        try:
            raw_output = json.loads(result.stdout)
        except (json.JSONDecodeError, TypeError):
            raw_output = {"stdout": result.stdout, "stderr": result.stderr}

        # Extract trust score if available
        risk_score = None
        if isinstance(raw_output, dict):
            risk_score = raw_output.get("trust_score")
            # MCPhound trust score is 0-1 where lower = more risky
            # Invert to match our convention (higher = more risky)
            if risk_score is not None:
                risk_score = 1.0 - float(risk_score)

        return self._make_result(
            skill_id=skill_id or str(skill_path),
            findings=findings,
            raw_output=raw_output,
            risk_score=risk_score,
        )

    def parse_output(self, raw: str) -> list[Finding]:
        """Parse MCPhound JSON output into Finding objects."""
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            logger.warning("Failed to parse MCPhound output")
            return []

        findings: list[Finding] = []

        # Attack patterns
        patterns = data.get("attack_patterns", [])
        for pattern in patterns:
            severity_str = pattern.get("severity", "medium").lower()
            severity_map = {
                "critical": Severity.CRITICAL,
                "high": Severity.HIGH,
                "medium": Severity.MEDIUM,
                "low": Severity.LOW,
            }

            findings.append(
                Finding(
                    category=pattern.get("pattern_type", "attack_pattern"),
                    severity=severity_map.get(severity_str, Severity.MEDIUM),
                    description=pattern.get("description", ""),
                    evidence=pattern.get("evidence", None),
                )
            )

        # Rug-pull detection
        rug_pull = data.get("rug_pull_detection", {})
        if rug_pull.get("detected"):
            findings.append(
                Finding(
                    category="rug_pull",
                    severity=Severity.CRITICAL,
                    description=(
                        f"Rug-pull detected: tool definition hash changed. "
                        f"Previous: {rug_pull.get('previous_hash', '?')}, "
                        f"Current: {rug_pull.get('current_hash', '?')}"
                    ),
                    evidence=json.dumps(rug_pull),
                )
            )

        # Tool poisoning from attack graph
        poisoned_tools = data.get("poisoned_tools", [])
        for tool in poisoned_tools:
            findings.append(
                Finding(
                    category="tool_poisoning",
                    severity=Severity.HIGH,
                    description=f"Tool poisoning detected in: {tool.get('tool_name', '?')}",
                    evidence=tool.get("evidence", None),
                )
            )

        return findings
