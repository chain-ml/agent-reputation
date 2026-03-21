"""Integration tests for scan → store → query round-trip and batch concurrency.

These test the data flow semantics that unit tests miss:
- skill_id propagation (not filesystem paths)
- _make_result severity derivation
- store_result serialization format
- scan_batch pool-per-task concurrency
- Evidence chain construction from stored results
"""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from agent_rep.models import Finding, RiskLayer, ScanResult, Severity
from agent_rep.scanners.base import BaseScanner, scan_batch, store_result

# -- A concrete scanner for testing the full flow --


class FakeScanner(BaseScanner):
    """Minimal scanner that returns canned results without Docker."""

    def __init__(self, canned_output: str = "{}"):
        self._canned = canned_output

    @property
    def scanner_name(self) -> str:
        return "fake-scanner"

    @property
    def scanner_version(self) -> str | None:
        return "0.1.0"

    @property
    def risk_layer(self) -> RiskLayer:
        return RiskLayer.L3_ORCHESTRATION

    async def scan(self, skill_path: Path, *, skill_id: str | None = None) -> ScanResult:
        findings = self.parse_output(self._canned)
        return self._make_result(
            skill_id=skill_id or str(skill_path),
            findings=findings,
            raw_output={"canned": True},
        )

    def parse_output(self, raw: str) -> list[Finding]:
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return []
        return [
            Finding(
                category=item.get("category", "test"),
                severity=Severity(item.get("severity", "MEDIUM")),
                description=item.get("description", ""),
            )
            for item in data.get("results", [])
        ]


# -- Tests --


class TestSkillIdPropagation:
    """Verify that skill_id flows correctly through the scan pipeline."""

    @pytest.mark.asyncio
    async def test_scan_uses_skill_id_not_path(self):
        """When skill_id is provided, the result uses it instead of the path."""
        scanner = FakeScanner()
        result = await scanner.scan(
            Path("/tmp/some/local/path"),
            skill_id="clawhub:weather-tool@1.0.0",
        )
        assert result.skill_id == "clawhub:weather-tool@1.0.0"
        assert "/tmp" not in result.skill_id

    @pytest.mark.asyncio
    async def test_scan_falls_back_to_path_without_skill_id(self):
        """Without skill_id, the path is used as fallback."""
        scanner = FakeScanner()
        result = await scanner.scan(Path("/tmp/skill-dir"))
        assert result.skill_id == "/tmp/skill-dir"

    @pytest.mark.asyncio
    async def test_all_adapters_accept_skill_id(self):
        """Every scanner adapter's scan() signature accepts skill_id kwarg."""
        import inspect

        from agent_rep.scanners.aguara_local import AguaraLocalScanner
        from agent_rep.scanners.cisco_mcp import CiscoMcpScanner
        from agent_rep.scanners.cisco_skill import CiscoSkillScanner
        from agent_rep.scanners.mcphound import McpHoundScanner
        from agent_rep.scanners.snyk_agent import SnykAgentScanner

        for cls in [
            AguaraLocalScanner,
            CiscoSkillScanner,
            CiscoMcpScanner,
            McpHoundScanner,
            SnykAgentScanner,
        ]:
            sig = inspect.signature(cls.scan)
            assert "skill_id" in sig.parameters, (
                f"{cls.__name__}.scan() missing skill_id parameter"
            )


class TestMakeResultSeverityDerivation:
    """Verify _make_result correctly derives risk_level from findings."""

    @pytest.mark.asyncio
    async def test_critical_outranks_medium(self):
        """CRITICAL finding should produce CRITICAL risk_level, not MEDIUM."""
        scanner = FakeScanner(json.dumps({
            "results": [
                {"category": "a", "severity": "MEDIUM", "description": "minor"},
                {"category": "b", "severity": "CRITICAL", "description": "severe"},
            ]
        }))
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:skill@1")
        assert result.risk_level == Severity.CRITICAL

    @pytest.mark.asyncio
    async def test_clean_when_no_findings(self):
        scanner = FakeScanner("{}")
        result = await scanner.scan(Path("/tmp/x"), skill_id="test:skill@1")
        assert result.risk_level == Severity.CLEAN
        assert result.findings_count == 0


class TestStoreResultSerialization:
    """Verify store_result passes correctly serialized data to the DB."""

    @pytest.mark.asyncio
    async def test_store_result_args(self):
        """store_result should serialize findings as JSON and pass all fields."""
        conn = AsyncMock()
        conn.fetchval.return_value = 42

        result = ScanResult(
            skill_id="clawhub:tool@1.0",
            scanner_name="fake",
            scanner_version="0.1",
            risk_layer=RiskLayer.L3_ORCHESTRATION,
            findings=[
                Finding(
                    category="prompt_injection",
                    severity=Severity.HIGH,
                    description="bad prompt",
                )
            ],
            findings_count=1,
            risk_level=Severity.HIGH,
            raw_output={"key": "value"},
        )

        row_id = await store_result(conn, result)
        assert row_id == 42

        # Verify the SQL was called with correct args
        call_args = conn.fetchval.call_args
        args = call_args[0]  # positional args: (query, $1, $2, ...)

        assert args[1] == "clawhub:tool@1.0"  # skill_id
        assert args[3] == "fake"  # scanner_name
        assert args[5] == "L3_orchestration"  # risk_layer.value
        assert args[8] == "HIGH"  # risk_level.value
        assert args[9] == 1  # findings_count

        # findings should be valid JSON
        findings_json = json.loads(args[10])
        assert len(findings_json) == 1
        assert findings_json[0]["category"] == "prompt_injection"

        # raw_output should be valid JSON
        raw_json = json.loads(args[11])
        assert raw_json["key"] == "value"


class TestScanBatchConcurrency:
    """Verify scan_batch uses separate connections per task."""

    @pytest.mark.asyncio
    async def test_batch_acquires_separate_connections(self):
        """Each concurrent scan should acquire its own connection from the pool."""
        connections_used: list[int] = []
        conn_counter = 0

        @asynccontextmanager
        async def mock_acquire():
            nonlocal conn_counter
            conn_counter += 1
            conn_id = conn_counter
            connections_used.append(conn_id)

            conn = AsyncMock()
            conn.fetchval.return_value = None  # needs_scan returns None -> needs scan
            conn.fetchval.side_effect = [None, conn_id]  # needs_scan, then store
            yield conn

        pool = AsyncMock()
        pool.acquire = mock_acquire

        scanner = FakeScanner()
        manifest = [
            ("clawhub:a@1", Path("/tmp/a")),
            ("clawhub:b@1", Path("/tmp/b")),
            ("clawhub:c@1", Path("/tmp/c")),
        ]
        results = await scan_batch(
            manifest,
            scanner,
            pool,
            max_parallel=3,
        )

        assert len(results) == 3
        # Should have acquired at least 6 connections (2 per skill: needs_scan + store)
        assert len(connections_used) >= 6

    @pytest.mark.asyncio
    async def test_batch_keeps_skill_id_and_path_separate(self):
        """Manifest entries have distinct skill_id and path; both are used correctly."""
        scanned_pairs: list[tuple[str | None, str]] = []

        class TrackingScanner(FakeScanner):
            async def scan(self, skill_path, *, skill_id=None):
                scanned_pairs.append((skill_id, str(skill_path)))
                return await super().scan(skill_path, skill_id=skill_id)

        @asynccontextmanager
        async def mock_acquire():
            conn = AsyncMock()
            conn.fetchval.return_value = None
            conn.fetchval.side_effect = [None, 1]
            yield conn

        pool = AsyncMock()
        pool.acquire = mock_acquire

        manifest = [
            ("clawhub:my-tool@1.0", Path("/data/skills/my-tool")),
        ]
        results = await scan_batch(manifest, TrackingScanner(), pool, max_parallel=1)

        assert len(results) == 1
        assert results[0].skill_id == "clawhub:my-tool@1.0"
        # The scanner received the path, not the skill_id as a path
        assert scanned_pairs[0] == ("clawhub:my-tool@1.0", "/data/skills/my-tool")

    @pytest.mark.asyncio
    async def test_batch_passes_skill_id_to_scanner(self):
        """scan_batch should pass skill_id to each scanner.scan() call."""
        scanned_ids: list[str] = []

        class TrackingScanner(FakeScanner):
            async def scan(self, skill_path, *, skill_id=None):
                scanned_ids.append(skill_id)
                return await super().scan(skill_path, skill_id=skill_id)

        @asynccontextmanager
        async def mock_acquire():
            conn = AsyncMock()
            conn.fetchval.return_value = None  # needs_scan -> True, then store -> 1
            conn.fetchval.side_effect = [None, 1]
            yield conn

        pool = AsyncMock()
        pool.acquire = mock_acquire

        manifest = [
            ("clawhub:a@1", Path("/tmp/a")),
            ("clawhub:b@2", Path("/tmp/b")),
        ]
        await scan_batch(
            manifest,
            TrackingScanner(),
            pool,
            max_parallel=2,
        )

        assert set(scanned_ids) == {"clawhub:a@1", "clawhub:b@2"}

    @pytest.mark.asyncio
    async def test_batch_skips_recently_scanned(self):
        """Skills with recent scans should be skipped."""
        call_count = 0

        @asynccontextmanager
        async def mock_acquire():
            nonlocal call_count
            conn = AsyncMock()
            # needs_scan returns a timestamp (not None) -> skip
            conn.fetchval.return_value = datetime(2026, 3, 12)
            call_count += 1
            yield conn

        pool = AsyncMock()
        pool.acquire = mock_acquire

        scanner = FakeScanner()
        manifest = [
            ("clawhub:a@1", Path("/tmp/a")),
            ("clawhub:b@1", Path("/tmp/b")),
        ]
        results = await scan_batch(
            manifest,
            scanner,
            pool,
        )

        assert len(results) == 0  # all skipped

    @pytest.mark.asyncio
    async def test_batch_respects_custom_max_age_days(self):
        """scan_batch should pass max_age_days through to needs_scan."""
        seen_args: list[tuple[str, str, int]] = []

        @asynccontextmanager
        async def mock_acquire():
            conn = AsyncMock()

            async def _fetchval_side_effect(query, *args):
                if len(args) == 3:
                    skill_id, scanner_name, max_age_days = args
                    seen_args.append((skill_id, scanner_name, max_age_days))
                    return None
                return 1

            conn.fetchval.side_effect = _fetchval_side_effect
            yield conn

        pool = AsyncMock()
        pool.acquire = mock_acquire

        scanner = FakeScanner()
        manifest = [("clawhub:a@1", Path("/tmp/a"))]
        await scan_batch(
            manifest,
            scanner,
            pool,
            max_age_days=0,
        )

        assert seen_args
        assert seen_args[0] == ("clawhub:a@1", scanner.scanner_name, 0)


class TestScanStoreCheckRoundTrip:
    """Test the conceptual round-trip: scan produces data that check can display."""

    @pytest.mark.asyncio
    async def test_scan_result_matches_check_query_shape(self):
        """A stored ScanResult should be queryable by the check command's SQL shape."""
        scanner = FakeScanner(json.dumps({
            "results": [
                {"category": "prompt_injection", "severity": "HIGH", "description": "injected"},
            ]
        }))
        result = await scanner.scan(
            Path("/tmp/skill"),
            skill_id="clawhub:evil-tool@1.0",
        )

        # Verify the result has all fields the check command expects
        assert result.skill_id == "clawhub:evil-tool@1.0"
        assert result.scanner_name == "fake-scanner"
        assert result.risk_layer == RiskLayer.L3_ORCHESTRATION
        assert result.risk_level == Severity.HIGH
        assert result.findings_count == 1
        assert result.scan_timestamp is not None

        # Verify findings serialize to the JSONB shape evidence_chains expects
        findings_json = [f.model_dump() for f in result.findings]
        assert findings_json[0]["category"] == "prompt_injection"
        assert findings_json[0]["severity"] == "HIGH"

    @pytest.mark.asyncio
    async def test_evidence_chain_from_scan_result(self):
        """Evidence chain should render correctly from scan result data."""
        from agent_rep.report.evidence_chains import build_evidence_chain

        conn = AsyncMock()
        conn.fetchrow.return_value = {
            "id": "clawhub:evil-tool@1.0",
            "dev_github_account_age_days": 3,
            "dev_github_public_repos": 0,
            "dev_skills_published": 1,
            "ground_truth_label": None,
            "ground_truth_source": None,
            "ground_truth_detail": None,
        }
        conn.fetch.return_value = [
            {
                "scanner_name": "fake-scanner",
                "risk_layer": "L3_orchestration",
                "risk_level": "HIGH",
                "findings_count": 1,
                "findings": json.dumps([
                    {"category": "prompt_injection", "severity": "HIGH"},
                ]),
                "scan_timestamp": datetime(2026, 3, 12),
            },
        ]

        chain = await build_evidence_chain(conn, "clawhub:evil-tool@1.0")

        assert chain is not None
        assert chain.risk_level == "HIGH"
        assert chain.skill_id == "clawhub:evil-tool@1.0"
        # Should mention the scanner finding AND developer signals
        rendered = chain.render()
        assert "fake-scanner" in rendered
        assert "prompt_injection" in rendered
        assert "3 days old" in rendered
