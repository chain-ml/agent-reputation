"""Snyk Agent Scan adapter.

Docker with network access whitelisted to api.snyk.io only.
Requires free Snyk API token (env var SNYK_TOKEN).
Only for skills NOT on skills.sh (they have Snyk data via API).

Risk layer: L2_METADATA + L3_ORCHESTRATION
Priority: P2

Ownership: Claude Code (ccode-spike branch)
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from agent_rep.models import Finding, RiskLayer, ScanResult, Severity
from agent_rep.scanners.base import BaseScanner, DockerSandbox

logger = logging.getLogger(__name__)

SNYK_IMAGE = "agent-rep/snyk:latest"


class SnykAgentScanner(BaseScanner):
    """Adapter for Snyk Agent Scan."""

    @property
    def scanner_name(self) -> str:
        return "snyk-agent-scan"

    @property
    def scanner_version(self) -> str | None:
        return None

    @property
    def risk_layer(self) -> RiskLayer:
        # Snyk covers both metadata and orchestration layers
        return RiskLayer.L2_METADATA

    def __init__(self, *, snyk_token: str | None = None):
        token = snyk_token or os.environ.get("SNYK_TOKEN")
        if not token:
            logger.warning("SNYK_TOKEN not set; Snyk scans will fail")

        # Snyk needs network access to api.snyk.io and writable+exec dirs
        # for its self-extracting binary cache
        extra = []
        if token:
            extra.extend(["-e", f"SNYK_TOKEN={token}"])
        # Override default noexec tmpfs — Snyk extracts and executes binaries
        extra.extend([
            "--tmpfs", "/home/scanner:exec,uid=1000,gid=1000",
            "--tmpfs", "/tmp:exec,nosuid,size=256M",  # override base noexec
        ])
        self._sandbox = DockerSandbox(
            image=SNYK_IMAGE,
            network="snyk-only",  # Docker network whitelisting api.snyk.io
            extra_flags=extra,
        )

    async def scan(self, skill_path: Path, *, skill_id: str | None = None) -> ScanResult:
        """Run Snyk Agent Scan on a skill directory."""
        result = await self._sandbox.run(
            skill_path,
            ["test", "--json", "/skill"],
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
        """Parse Snyk JSON output into Finding objects."""
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            logger.warning("Failed to parse Snyk output")
            return []

        findings: list[Finding] = []
        vulnerabilities = data.get("vulnerabilities", [])

        for vuln in vulnerabilities:
            severity_str = vuln.get("severity", "medium").lower()
            severity_map = {
                "critical": Severity.CRITICAL,
                "high": Severity.HIGH,
                "medium": Severity.MEDIUM,
                "low": Severity.LOW,
            }

            cwe_ids = vuln.get("identifiers", {}).get("CWE", [])
            cwe_id = cwe_ids[0] if cwe_ids else None

            findings.append(
                Finding(
                    category=vuln.get("type", vuln.get("packageName", "vulnerability")),
                    severity=severity_map.get(severity_str, Severity.MEDIUM),
                    description=vuln.get("title", vuln.get("description", "")),
                    evidence=(
                        f"{vuln.get('packageName', '')}@{vuln.get('version', '')}"
                        if vuln.get("packageName")
                        else None
                    ),
                    cwe_id=cwe_id,
                )
            )

        return findings
