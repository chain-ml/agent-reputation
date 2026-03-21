"""Base scanner class, Docker sandbox runner, and batch orchestration.

Ownership: Claude Code (ccode-spike branch)
"""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path

import asyncpg

from agent_rep.db import needs_scan
from agent_rep.models import Finding, RiskLayer, ScanResult

logger = logging.getLogger(__name__)

# Default Docker security flags per spec
DOCKER_SECURITY_FLAGS = [
    "--rm",
    "--read-only",
    "--cap-drop=ALL",
    "--network", "none",
    "--cpus", "0.5",
    "--memory", "512m",
    "--pids-limit", "256",
    "--tmpfs", "/tmp:noexec,nosuid,size=256M",
]

SCAN_TIMEOUT_SECONDS = 30


class DockerSandbox:
    """Wraps `docker run` with hardened config for scanner execution."""

    def __init__(
        self,
        image: str,
        *,
        extra_flags: list[str] | None = None,
        timeout: int = SCAN_TIMEOUT_SECONDS,
        network: str | None = None,
        tmpfs_exec: bool = False,
    ):
        self.image = image
        self.extra_flags = extra_flags or []
        self.timeout = timeout
        self.network = network  # override --network none if scanner needs access
        self.tmpfs_exec = tmpfs_exec  # use exec instead of noexec for /tmp

    def _build_cmd(self, skill_path: Path, scanner_cmd: list[str]) -> list[str]:
        cmd = ["docker", "run"]
        cmd.extend(DOCKER_SECURITY_FLAGS)

        # Override network if specified (e.g. for Snyk)
        if self.network:
            # Remove the default --network none
            idx = cmd.index("--network")
            cmd[idx + 1] = self.network

        # Replace default noexec /tmp with exec version (e.g. for Snyk)
        if self.tmpfs_exec:
            idx = cmd.index("--tmpfs")
            cmd[idx + 1] = "/tmp:exec,nosuid,size=256M"

        cmd.extend(self.extra_flags)

        # Mount skill directory read-only
        cmd.extend(["-v", f"{skill_path.resolve()}:/skill:ro"])

        cmd.append(self.image)
        cmd.extend(scanner_cmd)
        return cmd

    async def run(self, skill_path: Path, scanner_cmd: list[str]) -> subprocess.CompletedProcess:
        """Run a scanner command inside the Docker sandbox.

        Timeout is enforced by the orchestrator (not the container).
        """
        cmd = self._build_cmd(skill_path, scanner_cmd)
        logger.info("Running: %s", " ".join(cmd))

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout
            )
        except TimeoutError:
            proc.kill()
            await proc.communicate()
            raise TimeoutError(
                f"Scanner timed out after {self.timeout}s: {self.image}"
            )

        return subprocess.CompletedProcess(
            args=cmd,
            returncode=proc.returncode or 0,
            stdout=stdout.decode("utf-8", errors="replace"),
            stderr=stderr.decode("utf-8", errors="replace"),
        )


class BaseScanner(ABC):
    """Abstract base class for all scanner adapters."""

    @property
    @abstractmethod
    def scanner_name(self) -> str:
        """Unique identifier for this scanner."""

    @property
    @abstractmethod
    def scanner_version(self) -> str | None:
        """Version string of the scanner, if known."""

    @property
    @abstractmethod
    def risk_layer(self) -> RiskLayer:
        """Which risk layer this scanner operates at."""

    @abstractmethod
    async def scan(self, skill_path: Path, *, skill_id: str | None = None) -> ScanResult:
        """Run the scanner on a skill directory and return structured results.

        Args:
            skill_path: Local filesystem path to the skill directory.
            skill_id: Registry-scoped identifier (registry:name@version). If not
                provided, the path string is used as a fallback, but callers should
                always supply a proper ID for results to join correctly with the
                skills table.
        """

    @abstractmethod
    def parse_output(self, raw: str) -> list[Finding]:
        """Parse raw scanner output into a list of Finding objects."""

    def _make_result(
        self,
        skill_id: str,
        findings: list[Finding],
        *,
        raw_output: dict | None = None,
        risk_score: float | None = None,
        content_hash: str | None = None,
    ) -> ScanResult:
        """Helper to construct a ScanResult with common fields filled in."""
        from agent_rep.models import Severity

        # Derive risk_level from worst finding
        risk_level = Severity.CLEAN
        if findings:
            severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]
            for sev in severity_order:
                if any(f.severity == sev for f in findings):
                    risk_level = sev
                    break

        return ScanResult(
            skill_id=skill_id,
            content_hash=content_hash,
            scanner_name=self.scanner_name,
            scanner_version=self.scanner_version,
            risk_layer=self.risk_layer,
            findings=findings,
            findings_count=len(findings),
            risk_score=risk_score,
            risk_level=risk_level,
            raw_output=raw_output,
        )


async def store_result(conn: asyncpg.Connection, result: ScanResult) -> int:
    """INSERT a ScanResult into the scan_results table. Returns the row id."""
    row_id = await conn.fetchval(
        """
        INSERT INTO scan_results
            (skill_id, content_hash, scanner_name, scanner_version, risk_layer,
             scan_timestamp, risk_score, risk_level, findings_count, findings, raw_output)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11::jsonb)
        RETURNING id
        """,
        result.skill_id,
        result.content_hash,
        result.scanner_name,
        result.scanner_version,
        result.risk_layer.value,
        result.scan_timestamp,
        result.risk_score,
        result.risk_level.value if result.risk_level else None,
        result.findings_count,
        json.dumps([f.model_dump() for f in result.findings]),
        json.dumps(result.raw_output) if result.raw_output else None,
    )
    return row_id


async def scan_batch(
    manifest: list[tuple[str, Path]],
    scanner: BaseScanner,
    pool: asyncpg.Pool,
    *,
    max_parallel: int = 20,
    max_age_days: int = 7,
    on_progress: Callable[[str, str, int, int], None] | None = None,
) -> list[ScanResult]:
    """Run a scanner across a batch of skills with bounded parallelism.

    Args:
        manifest: List of (skill_id, skill_path) pairs. skill_id is the
            registry-scoped identifier stored in the DB; skill_path is the
            local filesystem path passed to the scanner.
        scanner: The scanner adapter instance.
        pool: Database connection pool. Each concurrent task acquires its own
            connection, since asyncpg connections are not safe for concurrent
            in-flight operations.
        max_parallel: Maximum concurrent scans.
        max_age_days: Skip scans newer than this many days.
        on_progress: Optional callback(skill_id, status, completed, total).
            status is one of "stored", "skipped", "failed".
            Only called on terminal outcomes (not on scan start).
    """
    semaphore = asyncio.Semaphore(max_parallel)
    total = len(manifest)
    completed_count = 0
    lock = asyncio.Lock()

    async def _report(skill_id: str, status: str) -> None:
        nonlocal completed_count
        if on_progress is None:
            return
        async with lock:
            completed_count += 1
            on_progress(skill_id, status, completed_count, total)

    async def _scan_one(skill_id: str, skill_path: Path) -> ScanResult | None:
        async with pool.acquire() as conn:
            # Skip if recently scanned
            if not await needs_scan(
                conn,
                skill_id,
                scanner.scanner_name,
                max_age_days=max_age_days,
            ):
                logger.info("Skipping %s (recently scanned by %s)", skill_id, scanner.scanner_name)
                await _report(skill_id, "skipped")
                return None

        async with semaphore:
            try:
                result = await scanner.scan(skill_path, skill_id=skill_id)
                async with pool.acquire() as conn:
                    await store_result(conn, result)
                logger.info(
                    "Scanned %s: %d findings", skill_id, result.findings_count
                )
                await _report(skill_id, "stored")
                return result
            except Exception:
                logger.exception("Failed to scan %s with %s", skill_id, scanner.scanner_name)
                await _report(skill_id, "failed")
                return None

    tasks = [_scan_one(sid, path) for sid, path in manifest]
    completed = await asyncio.gather(*tasks)
    return [r for r in completed if r is not None]
