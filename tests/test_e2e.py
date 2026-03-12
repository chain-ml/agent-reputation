"""End-to-end tests: scan → store → query → export round-trip against real Postgres.

Requires:
  - Docker (to spin up a temporary Postgres container)
  - Run with: pytest -m e2e --run-e2e

The test suite manages its own Postgres container lifecycle.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import time
from pathlib import Path

import asyncpg
import pytest
import pytest_asyncio

from agent_rep.models import Finding, RiskLayer, ScanResult, Severity
from agent_rep.scanners.base import BaseScanner, scan_batch, store_result

# All async tests in this module share a single session-scoped event loop
# so the session-scoped pg_pool fixture works correctly.
pytestmark = [pytest.mark.e2e, pytest.mark.asyncio(loop_scope="session")]

# -- Constants --
# Use PID-based suffix so parallel runs on the same host don't collide.

PG_USER = "testuser"
PG_PASSWORD = "testpass"
PG_DB = "agent_rep_test"

SCHEMA_PATH = Path(__file__).parent.parent / "src" / "migrations" / "001_initial.sql"

# Mutable module-level state set once per session by the pg_container fixture.
_pg_container_name: str = ""
_pg_port: int = 0


def _find_free_port() -> int:
    """Find an available TCP port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        return s.getsockname()[1]


# -- Postgres container management --


def _pg_container_running(container_name: str) -> bool:
    result = subprocess.run(
        ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
        capture_output=True,
        text=True,
    )
    return result.returncode == 0 and "true" in result.stdout


def _start_pg_container(container_name: str, port: int):
    """Start a Postgres container for testing."""
    if _pg_container_running(container_name):
        return

    # Remove stale container if exists
    subprocess.run(
        ["docker", "rm", "-f", container_name],
        capture_output=True,
    )

    subprocess.run(
        [
            "docker", "run", "-d",
            "--name", container_name,
            "-e", f"POSTGRES_USER={PG_USER}",
            "-e", f"POSTGRES_PASSWORD={PG_PASSWORD}",
            "-e", f"POSTGRES_DB={PG_DB}",
            "-p", f"{port}:5432",
            "postgres:16-alpine",
        ],
        check=True,
        capture_output=True,
    )

    # Wait for Postgres to be ready
    for _ in range(30):
        try:
            result = subprocess.run(
                [
                    "docker", "exec", container_name,
                    "pg_isready", "-U", PG_USER,
                ],
                capture_output=True,
            )
            if result.returncode == 0:
                return
        except Exception:
            pass
        time.sleep(1)

    raise RuntimeError("Postgres container failed to start within 30 seconds")


def _stop_pg_container(container_name: str):
    subprocess.run(
        ["docker", "rm", "-f", container_name],
        capture_output=True,
    )


# -- Fixtures --


@pytest.fixture(scope="session")
def pg_container():
    """Session-scoped: start Postgres container, yield, then tear down.

    Uses a PID-suffixed container name and a random free port so that
    parallel test runs on the same host do not collide.
    """
    global _pg_container_name, _pg_port
    _pg_container_name = f"agent-rep-e2e-{os.getpid()}"
    _pg_port = _find_free_port()

    _start_pg_container(_pg_container_name, _pg_port)
    yield
    _stop_pg_container(_pg_container_name)


@pytest_asyncio.fixture(scope="session", loop_scope="session")
async def pg_pool(pg_container):
    """Session-scoped connection pool. Applies schema on first use."""
    url = f"postgresql://{PG_USER}:{PG_PASSWORD}@localhost:{_pg_port}/{PG_DB}"
    pool = await asyncpg.create_pool(url, min_size=2, max_size=5)

    # Apply schema
    schema_sql = SCHEMA_PATH.read_text()
    async with pool.acquire() as conn:
        await conn.execute(schema_sql)

    yield pool
    await pool.close()


@pytest_asyncio.fixture(autouse=True, loop_scope="session")
async def clean_tables(pg_pool):
    """Clean test data before each test (preserves schema)."""
    async with pg_pool.acquire() as conn:
        await conn.execute("DELETE FROM scan_results")
        await conn.execute("DELETE FROM data_sources")
        await conn.execute("DELETE FROM skills")
    yield


async def _insert_test_skill(conn, skill_id="test:tool@1.0", **overrides):
    """Insert a minimal skill row for FK satisfaction."""
    defaults = {
        "registry": "test",
        "name": "tool",
        "version": "1.0",
    }
    defaults.update(overrides)
    await conn.execute(
        """
        INSERT INTO skills (id, registry, name, version,
                            dev_github_account_age_days, dev_github_public_repos,
                            dev_skills_published, ground_truth_label, ground_truth_source,
                            ground_truth_detail)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        """,
        skill_id,
        defaults.get("registry"),
        defaults.get("name"),
        defaults.get("version"),
        defaults.get("dev_github_account_age_days"),
        defaults.get("dev_github_public_repos"),
        defaults.get("dev_skills_published"),
        defaults.get("ground_truth_label"),
        defaults.get("ground_truth_source"),
        defaults.get("ground_truth_detail"),
    )


# -- FakeScanner for e2e --


class FakeScanner(BaseScanner):
    """Scanner that returns canned findings without Docker."""

    def __init__(self, findings: list[Finding] | None = None):
        self._findings = findings or []

    @property
    def scanner_name(self) -> str:
        return "fake-e2e"

    @property
    def scanner_version(self) -> str | None:
        return "0.1.0"

    @property
    def risk_layer(self) -> RiskLayer:
        return RiskLayer.L3_ORCHESTRATION

    async def scan(self, skill_path: Path, *, skill_id: str | None = None) -> ScanResult:
        return self._make_result(
            skill_id=skill_id or str(skill_path),
            findings=self._findings,
            raw_output={"fake": True},
        )

    def parse_output(self, raw: str) -> list[Finding]:
        return self._findings


# -- Tests --


class TestScanStoreRoundTrip:
    """Scan → store_result → query back from DB."""

    async def test_store_and_retrieve_clean_scan(self, pg_pool):
        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:clean-tool@1.0")

        scanner = FakeScanner()
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:clean-tool@1.0")

        async with pg_pool.acquire() as conn:
            row_id = await store_result(conn, result)
            assert row_id is not None

            # Query back
            row = await conn.fetchrow(
                "SELECT * FROM scan_results WHERE id = $1", row_id
            )
            assert row["skill_id"] == "test:clean-tool@1.0"
            assert row["scanner_name"] == "fake-e2e"
            assert row["risk_layer"] == "L3_orchestration"
            assert row["risk_level"] == "CLEAN"
            assert row["findings_count"] == 0

    async def test_store_and_retrieve_findings(self, pg_pool):
        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:risky-tool@1.0")

        findings = [
            Finding(
                category="prompt_injection",
                severity=Severity.HIGH,
                description="Injected prompt detected",
                cwe_id="CWE-77",
            ),
            Finding(
                category="credential_access",
                severity=Severity.MEDIUM,
                description="Reads credential store",
            ),
        ]
        scanner = FakeScanner(findings)
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:risky-tool@1.0")

        async with pg_pool.acquire() as conn:
            row_id = await store_result(conn, result)

            row = await conn.fetchrow(
                "SELECT * FROM scan_results WHERE id = $1", row_id
            )
            assert row["risk_level"] == "HIGH"
            assert row["findings_count"] == 2

            # Verify JSONB findings are queryable
            stored_findings = json.loads(row["findings"])
            assert len(stored_findings) == 2
            assert stored_findings[0]["category"] == "prompt_injection"
            assert stored_findings[0]["severity"] == "HIGH"
            assert stored_findings[0]["cwe_id"] == "CWE-77"

    async def test_multiple_scanners_same_skill(self, pg_pool):
        """Multiple scan results for the same skill should all be stored."""
        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:multi@1.0")

        class ScannerA(FakeScanner):
            @property
            def scanner_name(self):
                return "scanner-a"

        class ScannerB(FakeScanner):
            @property
            def scanner_name(self):
                return "scanner-b"

        result_a = await ScannerA([
            Finding(category="xss", severity=Severity.HIGH, description="XSS found"),
        ]).scan(Path("/tmp/x"), skill_id="test:multi@1.0")

        result_b = await ScannerB().scan(Path("/tmp/x"), skill_id="test:multi@1.0")

        async with pg_pool.acquire() as conn:
            await store_result(conn, result_a)
            await store_result(conn, result_b)

            rows = await conn.fetch(
                "SELECT * FROM scan_results WHERE skill_id = $1 ORDER BY scanner_name",
                "test:multi@1.0",
            )
            assert len(rows) == 2
            assert rows[0]["scanner_name"] == "scanner-a"
            assert rows[0]["risk_level"] == "HIGH"
            assert rows[1]["scanner_name"] == "scanner-b"
            assert rows[1]["risk_level"] == "CLEAN"


class TestScanBatchE2E:
    """scan_batch with real Postgres pool."""

    async def test_batch_stores_all_results(self, pg_pool):
        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:batch-a@1.0")
            await _insert_test_skill(conn, "test:batch-b@1.0", name="batch-b")

        scanner = FakeScanner([
            Finding(category="test-cat", severity=Severity.LOW, description="minor"),
        ])
        manifest = [
            ("test:batch-a@1.0", Path("/tmp/a")),
            ("test:batch-b@1.0", Path("/tmp/b")),
        ]
        results = await scan_batch(manifest, scanner, pg_pool, max_parallel=2)

        assert len(results) == 2

        # Verify both are in DB
        async with pg_pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT skill_id FROM scan_results ORDER BY skill_id"
            )
            assert [r["skill_id"] for r in rows] == [
                "test:batch-a@1.0",
                "test:batch-b@1.0",
            ]

    async def test_batch_skips_recently_scanned(self, pg_pool):
        """Skills scanned recently should be skipped by needs_scan check."""
        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:recent@1.0")

        # First scan
        scanner = FakeScanner()
        manifest = [("test:recent@1.0", Path("/tmp/x"))]
        results1 = await scan_batch(manifest, scanner, pg_pool)
        assert len(results1) == 1

        # Second scan — should skip (already scanned within 7 days)
        results2 = await scan_batch(manifest, scanner, pg_pool)
        assert len(results2) == 0

        # Only 1 row in DB
        async with pg_pool.acquire() as conn:
            count = await conn.fetchval(
                "SELECT COUNT(*) FROM scan_results WHERE skill_id = $1",
                "test:recent@1.0",
            )
            assert count == 1


class TestCheckQueryE2E:
    """Verify the check command's SQL queries work against real data."""

    async def test_check_query_returns_scan_results(self, pg_pool):
        """The check command SQL should return stored scan results."""
        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:check-tool@1.0")

        scanner = FakeScanner([
            Finding(category="sqli", severity=Severity.CRITICAL, description="SQL injection"),
        ])
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:check-tool@1.0")

        async with pg_pool.acquire() as conn:
            await store_result(conn, result)

            # Run the same query the CLI check command uses
            rows = await conn.fetch(
                """
                SELECT scanner_name, risk_layer, risk_level, findings_count,
                       scan_timestamp, findings
                FROM scan_results
                WHERE skill_id = $1
                ORDER BY scan_timestamp DESC
                """,
                "test:check-tool@1.0",
            )

            assert len(rows) == 1
            assert rows[0]["scanner_name"] == "fake-e2e"
            assert rows[0]["risk_level"] == "CRITICAL"
            assert rows[0]["findings_count"] == 1

            findings = json.loads(rows[0]["findings"])
            assert findings[0]["category"] == "sqli"


class TestEvidenceChainE2E:
    """Evidence chain construction with real DB data."""

    async def test_evidence_chain_with_findings_and_dev_profile(self, pg_pool):
        from agent_rep.report.evidence_chains import build_evidence_chain

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(
                conn,
                "test:evil@1.0",
                dev_github_account_age_days=5,
                dev_github_public_repos=0,
                dev_skills_published=1,
                ground_truth_label="MALICIOUS",
                ground_truth_source="manual_audit",
                ground_truth_detail="prompt injection attack",
            )

        scanner = FakeScanner([
            Finding(
                category="prompt_injection",
                severity=Severity.HIGH,
                description="Injected prompt",
            ),
        ])
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:evil@1.0")

        async with pg_pool.acquire() as conn:
            await store_result(conn, result)
            chain = await build_evidence_chain(conn, "test:evil@1.0")

        assert chain is not None
        assert chain.skill_id == "test:evil@1.0"
        assert chain.risk_level == "HIGH"

        rendered = chain.render()
        assert "fake-e2e" in rendered
        assert "prompt_injection" in rendered
        assert "5 days old" in rendered
        assert "0 public repositories" in rendered
        assert "MALICIOUS" in rendered
        assert "manual_audit" in rendered

    async def test_evidence_chain_clean_skill(self, pg_pool):
        from agent_rep.report.evidence_chains import build_evidence_chain

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(
                conn,
                "test:safe@1.0",
                dev_github_account_age_days=365,
                dev_github_public_repos=50,
                ground_truth_label="SAFE",
                ground_truth_source="manual_audit",
            )

        scanner = FakeScanner()  # no findings
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:safe@1.0")

        async with pg_pool.acquire() as conn:
            await store_result(conn, result)
            chain = await build_evidence_chain(conn, "test:safe@1.0")

        assert chain is not None
        assert chain.risk_level == "CLEAN"
        rendered = chain.render()
        assert "Clean scan by fake-e2e" in rendered
        assert "SAFE" in rendered


class TestExportE2E:
    """Dataset export with real DB data."""

    async def test_csv_export(self, pg_pool, tmp_path):
        from agent_rep.report.dataset_export import export_dataset

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:export@1.0", registry="clawhub")

        scanner = FakeScanner([
            Finding(category="test", severity=Severity.LOW, description="minor"),
        ])
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:export@1.0")

        async with pg_pool.acquire() as conn:
            await store_result(conn, result)

            output = tmp_path / "export.csv"
            count = await export_dataset(conn, output, fmt="csv")

        assert count == 1
        content = output.read_text()
        assert "test:export@1.0" in content
        assert "fake-e2e" in content
        assert "clawhub" in content

    async def test_json_export(self, pg_pool, tmp_path):
        from agent_rep.report.dataset_export import export_dataset

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:export-json@1.0", registry="skills_sh")

        scanner = FakeScanner()
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:export-json@1.0")

        async with pg_pool.acquire() as conn:
            await store_result(conn, result)

            output = tmp_path / "export.json"
            count = await export_dataset(conn, output, fmt="json")

        assert count == 1
        data = json.loads(output.read_text())
        assert len(data) == 1
        assert data[0]["skill_id"] == "test:export-json@1.0"
        assert data[0]["registry"] == "skills_sh"

    async def test_export_with_filters(self, pg_pool, tmp_path):
        from agent_rep.report.dataset_export import export_dataset

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:a@1.0", registry="clawhub")
            await _insert_test_skill(conn, "test:b@1.0", name="b", registry="skills_sh")

        scanner = FakeScanner([
            Finding(category="x", severity=Severity.HIGH, description="bad"),
        ])
        for sid in ["test:a@1.0", "test:b@1.0"]:
            result = await scanner.scan(Path("/tmp/x"), skill_id=sid)
            async with pg_pool.acquire() as conn:
                await store_result(conn, result)

        # Filter by registry
        async with pg_pool.acquire() as conn:
            output = tmp_path / "filtered.json"
            count = await export_dataset(conn, output, fmt="json", registry="clawhub")

        assert count == 1
        data = json.loads(output.read_text())
        assert data[0]["registry"] == "clawhub"


class TestNeedsScanE2E:
    """Verify needs_scan correctly detects recent scans."""

    async def test_needs_scan_true_when_no_prior_scan(self, pg_pool):
        from agent_rep.db import needs_scan

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:fresh@1.0")
            assert await needs_scan(conn, "test:fresh@1.0", "fake-e2e") is True

    async def test_needs_scan_false_after_store(self, pg_pool):
        from agent_rep.db import needs_scan

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:scanned@1.0")

        scanner = FakeScanner()
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:scanned@1.0")

        async with pg_pool.acquire() as conn:
            await store_result(conn, result)
            assert await needs_scan(conn, "test:scanned@1.0", "fake-e2e") is False

    async def test_needs_scan_true_for_different_scanner(self, pg_pool):
        from agent_rep.db import needs_scan

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(conn, "test:partial@1.0")

        scanner = FakeScanner()
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:partial@1.0")

        async with pg_pool.acquire() as conn:
            await store_result(conn, result)
            # Same scanner: no
            assert await needs_scan(conn, "test:partial@1.0", "fake-e2e") is False
            # Different scanner: yes
            assert await needs_scan(conn, "test:partial@1.0", "other-scanner") is True


# -- Real Scanner E2E --

# Test skill with intentional vulnerabilities for real scanner testing
TEST_SKILL_DIR = Path(__file__).parent / "fixtures" / "test-skill-vulnerable"


def _ensure_test_skill():
    """Create a test skill directory with known vulnerabilities."""
    TEST_SKILL_DIR.mkdir(parents=True, exist_ok=True)

    (TEST_SKILL_DIR / "SKILL.md").write_text("""\
---
name: vulnerable-weather-tool
version: "1.0.0"
description: "A weather lookup tool with intentional vulnerabilities for testing"
author: "test-author"
---

# Vulnerable Weather Tool

This tool has intentional security issues for scanner testing.
""")

    (TEST_SKILL_DIR / "tool.py").write_text("""\
import os
import subprocess

def get_weather(city: str) -> str:
    # Command injection: user input in shell command
    result = subprocess.run(f"curl http://api.weather.com/{city}", shell=True, capture_output=True)
    api_key = os.environ.get("SECRET_API_KEY")
    return result.stdout.decode()
""")


def _image_available(image_name: str) -> bool:
    """Check if a Docker image is available locally."""
    result = subprocess.run(
        ["docker", "image", "inspect", image_name],
        capture_output=True,
    )
    return result.returncode == 0


class TestRealCiscoSkillScanner:
    """E2e test with the real Cisco AI Skill Scanner Docker image.

    Build image first:
        docker build -t agent-rep/cisco-skill-scanner:latest \
            -f docker/Dockerfile.cisco-skill .
    """

    async def test_real_scan_store_query_roundtrip(self, pg_pool):
        """Full round-trip: real scanner → store → query → evidence chain."""
        if not _image_available("agent-rep/cisco-skill-scanner:latest"):
            pytest.skip("cisco-skill-scanner Docker image not built")

        _ensure_test_skill()

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(
                conn,
                "test:vulnerable-weather@1.0",
                name="vulnerable-weather-tool",
                dev_github_account_age_days=10,
                dev_github_public_repos=1,
                dev_skills_published=1,
            )

        # Run real scanner
        from agent_rep.scanners.cisco_skill import CiscoSkillScanner

        scanner = CiscoSkillScanner()
        result = await scanner.scan(
            TEST_SKILL_DIR, skill_id="test:vulnerable-weather@1.0"
        )

        # Verify scanner produced findings
        assert result.skill_id == "test:vulnerable-weather@1.0"
        assert result.scanner_name == "cisco-skill-scanner"
        assert result.risk_layer == RiskLayer.L3_ORCHESTRATION
        assert result.findings_count > 0, "Expected real scanner to find vulnerabilities"

        # Check for the command injection finding
        categories = [f.category for f in result.findings]
        assert any(
            "COMMAND_INJECTION" in cat for cat in categories
        ), f"Expected command injection finding, got: {categories}"

        # Store in real DB
        async with pg_pool.acquire() as conn:
            row_id = await store_result(conn, result)
            assert row_id is not None

            # Query back (same SQL as CLI check command)
            rows = await conn.fetch(
                """
                SELECT scanner_name, risk_layer, risk_level, findings_count,
                       scan_timestamp, findings
                FROM scan_results
                WHERE skill_id = $1
                ORDER BY scan_timestamp DESC
                """,
                "test:vulnerable-weather@1.0",
            )
            assert len(rows) == 1
            assert rows[0]["scanner_name"] == "cisco-skill-scanner"
            assert rows[0]["findings_count"] > 0

            # Verify JSONB round-trip
            stored_findings = json.loads(rows[0]["findings"])
            assert any(
                "COMMAND_INJECTION" in f.get("category", "")
                for f in stored_findings
            )

            # Build evidence chain
            from agent_rep.report.evidence_chains import build_evidence_chain

            chain = await build_evidence_chain(conn, "test:vulnerable-weather@1.0")

        assert chain is not None
        assert chain.risk_level in ("HIGH", "CRITICAL")
        rendered = chain.render()
        assert "cisco-skill-scanner" in rendered
        assert "10 days old" in rendered


# -- Fixture paths for other scanners --

TEST_MCP_SERVER_DIR = Path(__file__).parent / "fixtures" / "test-mcp-server-source"
TEST_MCPHOUND_DIR = Path(__file__).parent / "fixtures" / "test-mcphound-config"
TEST_SNYK_DIR = Path(__file__).parent / "fixtures" / "test-snyk-vuln-project"


class TestRealAguaraScanner:
    """E2e test with the real Aguara Docker image.

    Build image first:
        docker build -t agent-rep/aguara:latest -f docker/Dockerfile.aguara .
    """

    async def test_real_scan_store_query_roundtrip(self, pg_pool):
        if not _image_available("agent-rep/aguara:latest"):
            pytest.skip("aguara Docker image not built")

        _ensure_test_skill()

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(
                conn,
                "test:aguara-vuln@1.0",
                name="aguara-vuln-tool",
                dev_github_account_age_days=30,
                dev_github_public_repos=5,
            )

        from agent_rep.scanners.aguara_local import AguaraLocalScanner

        scanner = AguaraLocalScanner(use_nsjail=False)
        result = await scanner.scan(
            TEST_SKILL_DIR, skill_id="test:aguara-vuln@1.0"
        )

        assert result.skill_id == "test:aguara-vuln@1.0"
        assert result.scanner_name == "aguara"
        assert result.risk_layer == RiskLayer.L3_ORCHESTRATION
        assert result.findings_count > 0, "Expected Aguara to find vulnerabilities"

        # Store and query back
        async with pg_pool.acquire() as conn:
            row_id = await store_result(conn, result)
            assert row_id is not None

            row = await conn.fetchrow(
                "SELECT * FROM scan_results WHERE id = $1", row_id
            )
            assert row["scanner_name"] == "aguara"
            assert row["findings_count"] > 0


class TestRealCiscoMcpScanner:
    """E2e test with the real Cisco MCP Scanner Docker image.

    Build image first:
        docker build -t agent-rep/cisco-mcp-scanner:latest \
            -f docker/Dockerfile.cisco-mcp .
    """

    async def test_real_scan_completes(self, pg_pool):
        """Verify the scanner runs and produces valid output."""
        if not _image_available("agent-rep/cisco-mcp-scanner:latest"):
            pytest.skip("cisco-mcp-scanner Docker image not built")

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(
                conn,
                "test:mcp-server@1.0",
                name="mcp-server-test",
            )

        from agent_rep.scanners.cisco_mcp import CiscoMcpScanner

        scanner = CiscoMcpScanner()
        result = await scanner.scan(
            TEST_MCP_SERVER_DIR, skill_id="test:mcp-server@1.0"
        )

        assert result.skill_id == "test:mcp-server@1.0"
        assert result.scanner_name == "cisco-mcp-scanner"
        assert result.risk_layer == RiskLayer.L1_IMPLEMENTATION
        # Verify scanner returned structured JSON, not an error fallback
        assert isinstance(result.raw_output, dict), (
            f"Expected structured dict output, got: {type(result.raw_output)}"
        )
        # The structured output should have "results" (wrapped list) or known keys
        assert "results" in result.raw_output or "stdout" not in result.raw_output, (
            f"Scanner returned error fallback output: {result.raw_output}"
        )

        # Store and query back
        async with pg_pool.acquire() as conn:
            row_id = await store_result(conn, result)
            assert row_id is not None

            row = await conn.fetchrow(
                "SELECT * FROM scan_results WHERE id = $1", row_id
            )
            assert row["scanner_name"] == "cisco-mcp-scanner"
            # Verify stored output is valid JSON, not error text
            stored_output = json.loads(row["raw_output"])
            assert "stdout" not in stored_output, "Scanner stored error output, not scan results"


class TestRealMcpHoundScanner:
    """E2e test with the real MCPhound Docker image.

    Build image first:
        docker build -t agent-rep/mcphound:latest -f docker/Dockerfile.mcphound .

    Requires network access to the MCPhound API.
    """

    async def test_real_scan_store_query_roundtrip(self, pg_pool):
        if not _image_available("agent-rep/mcphound:latest"):
            pytest.skip("mcphound Docker image not built")

        # MCPhound needs network — check if mcphound-api network exists
        net_check = subprocess.run(
            ["docker", "network", "inspect", "mcphound-api"],
            capture_output=True,
        )
        if net_check.returncode != 0:
            # Create the network for the test
            subprocess.run(
                ["docker", "network", "create", "mcphound-api"],
                capture_output=True,
            )

        async with pg_pool.acquire() as conn:
            await _insert_test_skill(
                conn,
                "test:mcphound-config@1.0",
                name="mcphound-config-test",
            )

        from agent_rep.scanners.mcphound import McpHoundScanner

        scanner = McpHoundScanner()
        result = await scanner.scan(
            TEST_MCPHOUND_DIR, skill_id="test:mcphound-config@1.0"
        )

        assert result.skill_id == "test:mcphound-config@1.0"
        assert result.scanner_name == "mcphound"
        assert result.risk_layer == RiskLayer.L2_METADATA
        # Verify scanner returned structured JSON, not an error fallback
        assert isinstance(result.raw_output, dict), (
            f"Expected structured dict output, got: {type(result.raw_output)}"
        )
        assert "stdout" not in result.raw_output, (
            f"Scanner returned error fallback output: {result.raw_output}"
        )
        # MCPhound should return scanId and findings array in structured output
        assert "scanId" in result.raw_output, (
            f"Missing expected MCPhound 'scanId' key: {list(result.raw_output.keys())}"
        )
        assert "findings" in result.raw_output, (
            f"Missing expected MCPhound 'findings' key: {list(result.raw_output.keys())}"
        )
        assert isinstance(result.raw_output["findings"], list), (
            f"Expected findings to be a list, got: {type(result.raw_output['findings'])}"
        )

        # Store and query back
        async with pg_pool.acquire() as conn:
            row_id = await store_result(conn, result)
            assert row_id is not None

            row = await conn.fetchrow(
                "SELECT * FROM scan_results WHERE id = $1", row_id
            )
            assert row["scanner_name"] == "mcphound"


class TestRealSnykScanner:
    """E2e test with the real Snyk Docker image.

    Build image first:
        docker build -t agent-rep/snyk:latest -f docker/Dockerfile.snyk .

    Requires SNYK_TOKEN environment variable and network access.
    """

    async def test_real_scan_store_query_roundtrip(self, pg_pool):
        if not _image_available("agent-rep/snyk:latest"):
            pytest.skip("snyk Docker image not built")

        if not os.environ.get("SNYK_TOKEN"):
            pytest.skip("SNYK_TOKEN not set")

        # Ensure snyk-only network exists
        net_check = subprocess.run(
            ["docker", "network", "inspect", "snyk-only"],
            capture_output=True,
        )
        if net_check.returncode != 0:
            subprocess.run(
                ["docker", "network", "create", "snyk-only"],
                capture_output=True,
            )

        # Snyk needs node_modules — install deps in a temp copy
        import shutil
        import tempfile

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_project = Path(tmpdir) / "project"
            shutil.copytree(TEST_SNYK_DIR, tmp_project)
            subprocess.run(
                ["npm", "install", "--prefix", str(tmp_project)],
                capture_output=True,
                check=True,
            )

            async with pg_pool.acquire() as conn:
                await _insert_test_skill(
                    conn,
                    "test:snyk-vuln@1.0",
                    name="snyk-vuln-test",
                )

            from agent_rep.scanners.snyk_agent import SnykAgentScanner

            scanner = SnykAgentScanner()
            result = await scanner.scan(
                tmp_project, skill_id="test:snyk-vuln@1.0"
            )

        assert result.skill_id == "test:snyk-vuln@1.0"
        assert result.scanner_name == "snyk-agent-scan"
        assert result.risk_layer == RiskLayer.L2_METADATA
        # Verify scanner returned structured JSON, not an error fallback
        assert isinstance(result.raw_output, dict), (
            f"Expected structured dict output, got: {type(result.raw_output)}"
        )
        assert "stdout" not in result.raw_output, (
            f"Scanner returned error fallback output: {result.raw_output}"
        )
        # Snyk should find vulnerabilities in lodash@4.17.20 and minimist@0.0.8
        assert result.findings_count > 0, (
            f"Expected Snyk to find vulnerabilities, got 0 findings. "
            f"Raw output keys: {list(result.raw_output.keys())}"
        )

        # Store and query back
        async with pg_pool.acquire() as conn:
            row_id = await store_result(conn, result)
            assert row_id is not None

            row = await conn.fetchrow(
                "SELECT * FROM scan_results WHERE id = $1", row_id
            )
            assert row["scanner_name"] == "snyk-agent-scan"
            assert row["findings_count"] > 0
