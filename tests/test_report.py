"""Tests for report modules — export, stats, evidence chains."""

import json
from datetime import datetime
from pathlib import Path
from unittest.mock import AsyncMock

import pytest

from agent_rep.report.dataset_export import _build_query, _row_to_dict
from agent_rep.report.blog_stats import DatasetStats, format_stats_markdown
from agent_rep.report.evidence_chains import EvidenceChain, build_evidence_chain


class TestDatasetExport:
    def test_build_query_no_filters(self):
        query, params = _build_query()
        assert "WHERE 1=1" in query
        assert len(params) == 0

    def test_build_query_with_registry(self):
        query, params = _build_query(registry="clawhub")
        assert "$1" in query
        assert params == ["clawhub"]

    def test_build_query_all_filters(self):
        query, params = _build_query(
            registry="clawhub", risk_level="HIGH", ground_truth="MALICIOUS"
        )
        assert "$1" in query
        assert "$2" in query
        assert "$3" in query
        assert len(params) == 3

    def test_row_to_dict_datetime(self):
        """Mock record as dict to test serialization."""

        class FakeRecord(dict):
            pass

        row = FakeRecord(
            skill_id="test",
            scan_timestamp=datetime(2026, 3, 1, 12, 0, 0),
            findings='[{"category": "test"}]',
        )
        d = _row_to_dict(row)
        assert d["scan_timestamp"] == "2026-03-01T12:00:00"
        assert isinstance(d["findings"], list)


class TestBlogStats:
    def test_format_stats_basic(self):
        stats = DatasetStats(
            total_skills=100,
            skills_by_registry={"clawhub": 60, "skills_sh": 40},
            skills_with_ground_truth=25,
            ground_truth_breakdown={"MALICIOUS": 10, "SAFE": 15},
            total_scans=500,
            scanners_used=["aguara", "cisco-skill-scanner"],
            scanner_coverage={"aguara": 80, "cisco-skill-scanner": 70},
        )
        md = format_stats_markdown(stats)
        assert "100" in md
        assert "clawhub" in md
        assert "MALICIOUS" in md

    def test_format_stats_with_recall(self):
        stats = DatasetStats(
            total_skills=50,
            skills_by_registry={},
            skills_with_ground_truth=10,
            ground_truth_breakdown={},
            total_scans=100,
            scanners_used=["aguara"],
            scanner_coverage={"aguara": 50},
            per_scanner_recall={"aguara": 0.85},
            agreement_rate=0.9,
            disagreement_rate=0.1,
        )
        md = format_stats_markdown(stats)
        assert "85.0%" in md
        assert "90.0%" in md


class TestEvidenceChains:
    def test_render(self):
        chain = EvidenceChain(
            skill_id="clawhub:evil-tool@1.0",
            risk_level="HIGH",
            signals=[
                "Flagged by aguara for prompt_injection at L3_orchestration (2 findings)",
                "Developer account is 5 days old (very new)",
            ],
            summary="Assessed by 1 scanner, flagged by 1; developer account 5d old.",
        )
        rendered = chain.render()
        assert "evil-tool" in rendered
        assert "HIGH" in rendered
        assert "prompt_injection" in rendered

    @pytest.mark.asyncio
    async def test_build_evidence_chain_no_skill(self):
        conn = AsyncMock()
        conn.fetchrow.return_value = None
        result = await build_evidence_chain(conn, "nonexistent")
        assert result is None

    @pytest.mark.asyncio
    async def test_build_evidence_chain_with_data(self):
        conn = AsyncMock()

        # Mock skill row
        conn.fetchrow.return_value = {
            "id": "test:skill@1.0",
            "dev_github_account_age_days": 5,
            "dev_github_public_repos": 1,
            "dev_skills_published": 1,
            "ground_truth_label": "MALICIOUS",
            "ground_truth_source": "manual_audit",
            "ground_truth_detail": "credential exfiltration",
        }

        # Mock scan results
        conn.fetch.return_value = [
            {
                "scanner_name": "aguara",
                "risk_layer": "L3_orchestration",
                "risk_level": "HIGH",
                "findings_count": 2,
                "findings": json.dumps([
                    {"category": "prompt_injection"},
                    {"category": "credential_access"},
                ]),
                "scan_timestamp": datetime(2026, 3, 1),
            }
        ]

        chain = await build_evidence_chain(conn, "test:skill@1.0")
        assert chain is not None
        assert chain.risk_level == "HIGH"
        assert len(chain.signals) >= 3  # scanner + dev age + ground truth
        assert any("prompt_injection" in s for s in chain.signals)
        assert any("5 days old" in s for s in chain.signals)
        assert any("MALICIOUS" in s for s in chain.signals)
