"""MCPhound adapter.

npm package, Docker sandboxed.
Scans MCP config files for security issues: typosquatting, prompt injection,
exposed secrets, trust scoring.

Requires network access to the MCPhound API (https://mcphound-api.fly.dev).

CLI: mcphound --config /skill/mcp-config.json --format json --no-color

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

SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.LOW,
}


class McpHoundScanner(BaseScanner):
    """Adapter for MCPhound (MCP config security scanning).

    MCPhound scans MCP configuration files (e.g. claude_desktop_config.json)
    for security issues. The config file must be at ``skill_path/mcp-config.json``.
    """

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
        # MCPhound needs network to call its API
        self._sandbox = DockerSandbox(
            image=MCPHOUND_IMAGE,
            network="mcphound-api",
        )

    async def scan(self, skill_path: Path, *, skill_id: str | None = None) -> ScanResult:
        """Run MCPhound on an MCP config file."""
        result = await self._sandbox.run(
            skill_path,
            ["--config", "/skill/mcp-config.json", "--format", "json", "--no-color"],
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
        """Parse MCPhound JSON output.

        Output structure:
        {
          "scanId": "...",
          "summary": {"serverCount": N, "toolCount": N, "critical": N, "high": N, "medium": N},
          "findings": [
            {
              "ruleId": "PROMPT-INJECTION",
              "severity": "high",
              "title": "...",
              "narrative": "...",
              "remediation": "...",
              "servers": [...]
            }
          ],
          "remediationActions": [...]
        }
        """
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            logger.warning("Failed to parse MCPhound output")
            return []

        findings: list[Finding] = []

        for item in data.get("findings", []):
            severity_str = item.get("severity", "medium").lower()
            severity = SEVERITY_MAP.get(severity_str, Severity.MEDIUM)

            servers = item.get("servers", [])
            evidence = ", ".join(servers) if servers else None

            findings.append(
                Finding(
                    category=item.get("ruleId", "unknown"),
                    severity=severity,
                    description=item.get("title", item.get("narrative", "")),
                    evidence=evidence,
                )
            )

        return findings
