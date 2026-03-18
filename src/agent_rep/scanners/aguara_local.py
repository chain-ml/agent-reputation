"""Aguara local scan adapter.

Aguara is a Go binary for static analysis of agent skills.
Uses nsjail for lightweight sandboxing when available, falls back to Docker.

Risk layer: L3_ORCHESTRATION
Priority: P1 (lowest friction — no dependencies, no cloud API)

Ownership: Claude Code (ccode-spike branch)
"""

from __future__ import annotations

import json
import logging
import os
import shutil
from pathlib import Path

from agent_rep.models import Finding, RiskLayer, ScanResult, Severity
from agent_rep.scanners.base import BaseScanner, DockerSandbox

logger = logging.getLogger(__name__)

AGUARA_IMAGE = "agent-rep/aguara:latest"

# Severity mapping from Aguara output to our model
# Aguara uses numeric severity in JSON: 4=critical, 3=high, 2=medium, 1=low, 0=info
AGUARA_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.LOW,
}

AGUARA_SEVERITY_INT_MAP = {
    4: Severity.CRITICAL,
    3: Severity.HIGH,
    2: Severity.MEDIUM,
    1: Severity.LOW,
    0: Severity.LOW,
}
AGUARA_SCAN_TIMEOUT_SECONDS = int(os.environ.get("AGUARA_SCAN_TIMEOUT_SECONDS", "90"))


class AguaraLocalScanner(BaseScanner):
    """Adapter for the Aguara static analysis scanner."""

    @property
    def scanner_name(self) -> str:
        return "aguara"

    @property
    def scanner_version(self) -> str | None:
        return None  # Detected at runtime

    @property
    def risk_layer(self) -> RiskLayer:
        return RiskLayer.L3_ORCHESTRATION

    def __init__(self, *, use_nsjail: bool | None = None, timeout: int | None = None):
        if use_nsjail is None:
            self._use_nsjail = shutil.which("nsjail") is not None
        else:
            self._use_nsjail = use_nsjail

        self.timeout = timeout or AGUARA_SCAN_TIMEOUT_SECONDS
        self._sandbox = DockerSandbox(image=AGUARA_IMAGE, timeout=self.timeout)

    async def scan(self, skill_path: Path, *, skill_id: str | None = None) -> ScanResult:
        """Run Aguara on a skill directory."""
        if self._use_nsjail:
            result = await self._scan_nsjail(skill_path)
        else:
            result = await self._scan_docker(skill_path)

        raw = result.stdout
        findings = self.parse_output(raw)
        raw_output = None
        try:
            raw_output = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            raw_output = {"stdout": raw, "stderr": result.stderr}

        return self._make_result(
            skill_id=skill_id or str(skill_path),
            findings=findings,
            raw_output=raw_output,
        )

    async def _scan_docker(self, skill_path: Path):
        """Run via Docker sandbox."""
        return await self._sandbox.run(
            skill_path, ["scan", "--format", "json", "/skill"]
        )

    async def _scan_nsjail(self, skill_path: Path):
        """Run via nsjail (lightweight, for static analysis only)."""
        import asyncio

        aguara_bin = shutil.which("aguara")
        if not aguara_bin:
            logger.warning("aguara binary not found, falling back to Docker")
            return await self._scan_docker(skill_path)

        cmd = [
            "nsjail",
            "--mode", "o",
            "--chroot", "/",
            "--rlimit_as", "512",
            "--time_limit", str(self.timeout),
            "-R", f"{skill_path}:/skill",
            "--", aguara_bin, "scan", "--format", "json", "/skill",
        ]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)

        import subprocess
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=proc.returncode or 0,
            stdout=stdout.decode("utf-8", errors="replace"),
            stderr=stderr.decode("utf-8", errors="replace"),
        )

    def parse_output(self, raw: str) -> list[Finding]:
        """Parse Aguara JSON output into Finding objects."""
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            logger.warning("Failed to parse Aguara output as JSON")
            return []

        findings: list[Finding] = []

        # Accept whatever top-level key Aguara's native output uses.
        # We haven't verified the exact schema yet, so accept both "results"
        # (common in tool output) and "findings" (if it matches our convention).
        if isinstance(data, list):
            results = data
        else:
            results = data.get("results") or data.get("findings") or []

        for item in results:
            raw_sev = item.get("severity", "medium")
            if isinstance(raw_sev, int):
                severity = AGUARA_SEVERITY_INT_MAP.get(raw_sev, Severity.MEDIUM)
            else:
                severity = AGUARA_SEVERITY_MAP.get(str(raw_sev).lower(), Severity.MEDIUM)
            findings.append(
                Finding(
                    category=item.get("rule_id", item.get("category", "unknown")),
                    severity=severity,
                    description=item.get("message", item.get("description", "")),
                    evidence=item.get("evidence", item.get("matched_text", None)),
                    owasp_category=item.get("owasp", None),
                    cwe_id=item.get("cwe", None),
                )
            )

        return findings
