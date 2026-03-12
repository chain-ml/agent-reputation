"""Cisco MCP Scanner adapter.

Docker sandboxed, --network none.
Uses YARA rules + optional LLM-as-a-judge component.
Only for top ~200 MCP servers with GitHub source.

Risk layer: L1_IMPLEMENTATION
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

CISCO_MCP_IMAGE = "agent-rep/cisco-mcp-scanner:latest"


class CiscoMcpScanner(BaseScanner):
    """Adapter for Cisco MCP Scanner (YARA rules + LLM-as-a-judge)."""

    @property
    def scanner_name(self) -> str:
        return "cisco-mcp-scanner"

    @property
    def scanner_version(self) -> str | None:
        return None

    @property
    def risk_layer(self) -> RiskLayer:
        return RiskLayer.L1_IMPLEMENTATION

    def __init__(self, *, llm_api_key: str | None = None):
        self._sandbox = DockerSandbox(image=CISCO_MCP_IMAGE)
        self._llm_api_key = llm_api_key

    async def scan(self, skill_path: Path, *, skill_id: str | None = None) -> ScanResult:
        """Run Cisco MCP Scanner on a skill directory."""
        cmd = ["mcp-scanner", "--format", "json", "/skill"]

        # If LLM API key is available, enable LLM-as-a-judge
        sandbox = self._sandbox
        if self._llm_api_key:
            sandbox = DockerSandbox(
                image=CISCO_MCP_IMAGE,
                extra_flags=["-e", f"LLM_API_KEY={self._llm_api_key}"],
            )
            cmd.append("--enable-llm-judge")

        result = await sandbox.run(skill_path, cmd)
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
        """Parse Cisco MCP Scanner JSON output."""
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            logger.warning("Failed to parse Cisco MCP Scanner output")
            return []

        findings: list[Finding] = []
        results = data if isinstance(data, list) else data.get("results", [])

        for item in results:
            # YARA match results
            severity_str = item.get("severity", "medium").lower()
            severity_map = {
                "critical": Severity.CRITICAL,
                "high": Severity.HIGH,
                "medium": Severity.MEDIUM,
                "low": Severity.LOW,
            }

            findings.append(
                Finding(
                    category=item.get("rule", item.get("category", "yara_match")),
                    severity=severity_map.get(severity_str, Severity.MEDIUM),
                    description=item.get("description", item.get("message", "")),
                    evidence=item.get("matched_data", item.get("evidence", None)),
                    cwe_id=item.get("cwe", None),
                )
            )

        return findings
