"""Cisco MCP Scanner adapter.

Docker sandboxed, --network none.
Uses YARA rules + optional LLM analyzer.
Only for top ~200 MCP servers with GitHub source.

CLI: mcp-scanner [global-flags] static --tools /skill/tools.json
Global flags must precede the subcommand.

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

SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "safe": Severity.CLEAN,
}


class CiscoMcpScanner(BaseScanner):
    """Adapter for Cisco MCP Scanner (YARA rules + LLM analyzer).

    Uses the ``static`` subcommand with a pre-generated MCP tools.json file.
    The tools.json must be in MCP ``tools/list`` response format and placed
    inside the skill directory before scanning.
    """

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
        """Run Cisco MCP Scanner on a skill directory.

        Expects ``skill_path/tools.json`` to contain MCP tools/list output.
        """
        # Global flags come before the subcommand
        cmd = ["--analyzers", "yara", "--format", "raw", "--raw"]

        sandbox = self._sandbox
        if self._llm_api_key:
            # LLM analyzer needs network access to reach the LLM backend
            sandbox = DockerSandbox(
                image=CISCO_MCP_IMAGE,
                extra_flags=["-e", f"LLM_API_KEY={self._llm_api_key}"],
                network="cisco-mcp-llm",
            )
            cmd = ["--analyzers", "yara,llm", "--llm-api-key", self._llm_api_key,
                   "--format", "raw", "--raw"]

        # static subcommand with tools.json path
        cmd.extend(["static", "--tools", "/skill/tools.json"])

        result = await sandbox.run(skill_path, cmd)
        findings = self.parse_output(result.stdout)

        raw_output = None
        try:
            parsed = json.loads(result.stdout)
            # Wrap list output in a dict for ScanResult compatibility
            raw_output = parsed if isinstance(parsed, dict) else {"results": parsed}
        except (json.JSONDecodeError, TypeError):
            raw_output = {"stdout": result.stdout, "stderr": result.stderr}

        return self._make_result(
            skill_id=skill_id or str(skill_path),
            findings=findings,
            raw_output=raw_output,
        )

    def parse_output(self, raw: str) -> list[Finding]:
        """Parse Cisco MCP Scanner raw JSON output.

        Output is a JSON array of per-tool results:
        [
          {
            "is_safe": false,
            "findings": {
              "yara_analyzer": {
                "severity": "HIGH",
                "threat_names": ["CREDENTIAL HARVESTING"],
                "threat_summary": "...",
                "total_findings": 1,
                "mcp_taxonomies": [...]
              }
            },
            "tool_name": "read_credentials",
            "tool_description": "...",
            "item_type": "tool"
          }
        ]
        """
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            logger.warning("Failed to parse Cisco MCP Scanner output")
            return []

        findings: list[Finding] = []
        items = data if isinstance(data, list) else [data]

        for item in items:
            if item.get("is_safe", True):
                continue

            tool_name = item.get("tool_name", "unknown")
            item_findings = item.get("findings", {})

            for analyzer_name, analyzer_result in item_findings.items():
                severity_str = analyzer_result.get("severity", "medium").lower()
                severity = SEVERITY_MAP.get(severity_str, Severity.MEDIUM)

                threat_names = analyzer_result.get("threat_names", [])
                threat_summary = analyzer_result.get("threat_summary", "")

                # Create one finding per threat
                if threat_names:
                    for threat in threat_names:
                        findings.append(
                            Finding(
                                category=threat.lower().replace(" ", "_"),
                                severity=severity,
                                description=f"{threat} in tool '{tool_name}': {threat_summary}",
                                evidence=f"analyzer={analyzer_name}, tool={tool_name}",
                            )
                        )
                elif not item.get("is_safe", True):
                    findings.append(
                        Finding(
                            category=f"{analyzer_name}_finding",
                            severity=severity,
                            description=f"Finding in tool '{tool_name}': {threat_summary}",
                            evidence=f"analyzer={analyzer_name}, tool={tool_name}",
                        )
                    )

        return findings
