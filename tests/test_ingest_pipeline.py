from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest

from agent_rep.analysis.experiment import run_week2_experiment_from_db
from agent_rep.analysis.metrics import BinaryMetrics
from agent_rep.ingest.api_clients import (
    PublicApiConfig,
    build_public_api_clients,
    fetch_public_api_batches,
    fetch_public_api_outcomes,
    probe_public_api_sources,
)
from agent_rep.ingest.base import DataSourceStatus
from agent_rep.ingest.fetch import (
    PublicIngestLocations,
    load_json_document,
    load_public_batches,
)
from agent_rep.ingest.pipeline import (
    build_clawsecure_batch,
    build_github_profile_batch,
    build_koi_batch,
    build_skills_sh_batch,
    merge_batches,
)
from agent_rep.ingest.repository import (
    load_holdout_review_package,
    load_holdout_status,
    load_labeled_skill_dataset,
    persist_public_batch,
)
from agent_rep.ingest.service import ingest_public_api_sources, ingest_public_sources, probe_sources
from agent_rep.models import RiskLayer


class FakeConnection:
    def __init__(
        self,
        rows: list[dict] | None = None,
        row: dict | None = None,
    ) -> None:
        self.executed: list[tuple[str, tuple[object, ...]]] = []
        self.rows = rows or []
        self.row = row

    async def execute(self, sql: str, *args: object) -> None:
        self.executed.append((sql, args))

    async def fetch(self, sql: str, *args: object) -> list[dict]:
        self.executed.append((sql, args))
        return self.rows

    async def fetchrow(self, sql: str, *args: object) -> dict | None:
        self.executed.append((sql, args))
        return self.row


def test_public_source_batch_builders_cover_skills_scans_and_profiles() -> None:
    koi_batch = build_koi_batch(
        {
            "results": [
                {
                    "registry": "clawhub",
                    "name": "Banking Helper",
                    "version": "1.0.0",
                    "url": "https://example.com/banking",
                    "attack_category": "credential_access",
                }
            ]
        }
    )
    assert koi_batch.skills[0].ground_truth_source == "koi_security"

    skills_batch = build_skills_sh_batch(
        [
            {
                "registry": "skills_sh",
                "name": "Weather",
                "version": "1.0.0",
                "url": "https://example.com/weather",
                "findings": [{"category": "prompt_injection", "severity": "HIGH"}],
            }
        ],
        scanner_name="skills_sh_snyk",
    )
    assert skills_batch.scans[0].scanner_name == "skills_sh_snyk"
    assert skills_batch.skills[0].id == "skills_sh:weather@1.0.0"

    clawsecure_batch = build_clawsecure_batch(
        [
            {
                "registry": "clawhub",
                "name": "Banking Helper",
                "version": "1.0.0",
                "url": "https://example.com/banking",
                "findings": [{"category": "exfiltration", "severity": "CRITICAL"}],
            }
        ]
    )
    assert clawsecure_batch.scans[0].risk_layer == RiskLayer.L3_ORCHESTRATION

    github_batch = build_github_profile_batch(
        {
            "octocat": {
                "data": {
                    "user": {
                        "createdAt": "2020-01-01T00:00:00Z",
                        "repositories": {"totalCount": 12},
                        "contributionsCollection": {
                            "contributionCalendar": {"totalContributions": 52}
                        },
                    }
                }
            }
        }
    )
    assert github_batch.github_profiles["octocat"]["github_public_repos"] == 12

    merged = merge_batches(koi_batch, skills_batch, clawsecure_batch, github_batch)
    assert len(merged.skills) == 2
    assert len(merged.scans) == 2
    assert set(merged.github_profiles) == {"octocat"}


@pytest.mark.asyncio
async def test_persist_public_batch_writes_source_skills_profiles_and_scans() -> None:
    conn = FakeConnection()
    batch = merge_batches(
        build_koi_batch(
            {
                "results": [
                    {
                        "registry": "clawhub",
                        "name": "Banking Helper",
                        "version": "1.0.0",
                        "url": "https://example.com/banking",
                        "attack_category": "credential_access",
                        "developer_github": "octocat",
                    }
                ]
            }
        ),
        build_skills_sh_batch(
            [
                {
                    "registry": "clawhub",
                    "name": "Banking Helper",
                    "version": "1.0.0",
                    "url": "https://example.com/banking",
                    "findings": [{"category": "prompt_injection", "severity": "HIGH"}],
                }
            ],
            scanner_name="skills_sh_snyk",
        ),
        build_github_profile_batch(
            {
                "octocat": {
                    "data": {
                        "user": {
                            "createdAt": "2020-01-01T00:00:00Z",
                            "repositories": {"totalCount": 12},
                            "contributionsCollection": {
                                "contributionCalendar": {"totalContributions": 52}
                            },
                        }
                    }
                }
            }
        ),
    )

    counts = await persist_public_batch(conn, batch)

    assert counts.skills_upserted == 1
    assert counts.scans_inserted == 1
    assert counts.github_profiles_applied == 1
    assert len(conn.executed) == 4


@pytest.mark.asyncio
async def test_load_labeled_skill_dataset_rehydrates_scan_rows() -> None:
    conn = FakeConnection(
        rows=[
            {
                "skill_id": "clawhub:banking-helper@1.0.0",
                "content_hash": "abc",
                "scanner_name": "clawsecure",
                "scanner_version": "1.0.0",
                "risk_layer": "L3_orchestration",
                "scan_timestamp": datetime(2026, 3, 12, tzinfo=UTC),
                "risk_score": 0.9,
                "risk_level": "CRITICAL",
                "findings_count": 1,
                "findings": [
                    {
                        "category": "exfiltration",
                        "severity": "CRITICAL",
                        "description": "Undocumented outbound request",
                    }
                ],
                "raw_output": {"source": "test"},
                "ground_truth_label": "MALICIOUS",
                "ground_truth_derived_from": [],
            }
        ]
    )

    dataset, truth = await load_labeled_skill_dataset(conn, holdout_only=True)

    assert truth == {"clawhub:banking-helper@1.0.0": True}
    assert dataset["clawhub:banking-helper@1.0.0"][0].scanner_name == "clawsecure"
    assert "in_holdout_set = TRUE" in conn.executed[0][0]


@pytest.mark.asyncio
async def test_load_json_document_supports_http() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"results": [{"name": "Weather"}]})
    )
    async with httpx.AsyncClient(transport=transport) as client:
        payload = await load_json_document("https://example.test/koi.json", client=client)

    assert payload["results"][0]["name"] == "Weather"


@pytest.mark.asyncio
async def test_load_public_batches_from_files(tmp_path) -> None:
    koi_path = tmp_path / "koi.json"
    koi_path.write_text(json.dumps({
        "results": [
            {
                "registry": "clawhub",
                "name": "Banking Helper",
                "version": "1.0.0",
            }
        ]
    }))
    github_payload = {
        "profiles": {
            "octocat": {
                "data": {
                    "user": {
                        "createdAt": "2020-01-01T00:00:00Z",
                        "repositories": {"totalCount": 4},
                        "contributionsCollection": {
                            "contributionCalendar": {"totalContributions": 8}
                        },
                    }
                }
            }
        }
    }
    github_path = tmp_path / "github.json"
    github_path.write_text(json.dumps(github_payload))

    batches = await load_public_batches(
        PublicIngestLocations(
            koi=str(koi_path),
            github_profiles=str(github_path),
        )
    )

    assert [batch.source_check.source_id for batch in batches] == [
        "koi_security_clawdex",
        "github_profiles",
    ]
    assert batches[0].skills[0].id == "clawhub:banking-helper@1.0.0"
    assert batches[1].github_profiles["octocat"]["github_public_repos"] == 4


@pytest.mark.asyncio
async def test_ingest_public_sources_aggregates_batch_counts(tmp_path) -> None:
    conn = FakeConnection()
    koi_path = tmp_path / "koi.json"
    koi_path.write_text(json.dumps({
        "results": [
            {
                "registry": "clawhub",
                "name": "Banking Helper",
                "version": "1.0.0",
                "developer_github": "octocat",
            }
        ]
    }))
    github_payload = {
        "octocat": {
            "data": {
                "user": {
                    "createdAt": "2020-01-01T00:00:00Z",
                    "repositories": {"totalCount": 12},
                    "contributionsCollection": {
                        "contributionCalendar": {"totalContributions": 52}
                    },
                }
            }
        }
    }
    github_path = tmp_path / "github.json"
    github_path.write_text(json.dumps(github_payload))

    result = await ingest_public_sources(
        conn,
        PublicIngestLocations(
            koi=str(koi_path),
            github_profiles=str(github_path),
        ),
    )

    assert result.sources_loaded == 2
    assert result.skills_upserted == 1
    assert result.github_profiles_applied == 1
    assert result.source_ids == ["koi_security_clawdex", "github_profiles"]


@pytest.mark.asyncio
async def test_run_week2_experiment_from_db_uses_loaded_dataset() -> None:
    conn = FakeConnection(
        rows=[
            {
                "skill_id": "clawhub:banking-helper@1.0.0",
                "content_hash": "abc",
                "scanner_name": "clawsecure",
                "scanner_version": "1.0.0",
                "risk_layer": "L3_orchestration",
                "scan_timestamp": datetime(2026, 3, 12, tzinfo=UTC),
                "risk_score": 0.95,
                "risk_level": "CRITICAL",
                "findings_count": 1,
                "findings": [
                    {
                        "category": "exfiltration",
                        "severity": "CRITICAL",
                        "description": "Undocumented outbound request",
                    }
                ],
                "raw_output": {"source": "test"},
                "ground_truth_label": "MALICIOUS",
                "ground_truth_derived_from": [],
            },
            {
                "skill_id": "clawhub:safe-weather@1.0.0",
                "content_hash": "def",
                "scanner_name": "clawsecure",
                "scanner_version": "1.0.0",
                "risk_layer": "L3_orchestration",
                "scan_timestamp": datetime(2026, 3, 12, tzinfo=UTC),
                "risk_score": 0.05,
                "risk_level": "LOW",
                "findings_count": 0,
                "findings": [],
                "raw_output": {"source": "test"},
                "ground_truth_label": "SAFE",
                "ground_truth_derived_from": [],
            },
        ]
    )

    report = await run_week2_experiment_from_db(conn, holdout_only=False)

    assert isinstance(report.aggregated_metrics, BinaryMetrics)
    assert report.skill_count == 2


@pytest.mark.asyncio
async def test_load_labeled_skill_dataset_excludes_scanners_used_to_derive_labels() -> None:
    conn = FakeConnection(
        rows=[
            {
                "skill_id": "clawhub:banking-helper@1.0.0",
                "content_hash": "abc",
                "scanner_name": "clawsecure",
                "scanner_version": "1.0.0",
                "risk_layer": "L3_orchestration",
                "scan_timestamp": datetime(2026, 3, 12, tzinfo=UTC),
                "risk_score": 0.95,
                "risk_level": "CRITICAL",
                "findings_count": 1,
                "findings": [],
                "raw_output": {"source": "test"},
                "ground_truth_label": "MALICIOUS",
                "ground_truth_derived_from": ["clawsecure"],
            },
            {
                "skill_id": "clawhub:banking-helper@1.0.0",
                "content_hash": "abc",
                "scanner_name": "skills_sh_snyk",
                "scanner_version": "1.0.0",
                "risk_layer": "L3_orchestration",
                "scan_timestamp": datetime(2026, 3, 12, tzinfo=UTC),
                "risk_score": 0.8,
                "risk_level": "HIGH",
                "findings_count": 1,
                "findings": [],
                "raw_output": {"source": "test"},
                "ground_truth_label": "MALICIOUS",
                "ground_truth_derived_from": ["clawsecure"],
            },
            {
                "skill_id": "clawhub:safe-weather@1.0.0",
                "content_hash": None,
                "scanner_name": None,
                "scanner_version": None,
                "risk_layer": None,
                "scan_timestamp": None,
                "risk_score": None,
                "risk_level": None,
                "findings_count": None,
                "findings": None,
                "raw_output": None,
                "ground_truth_label": "SAFE",
                "ground_truth_derived_from": [],
            },
        ]
    )

    dataset, truth = await load_labeled_skill_dataset(
        conn,
        holdout_only=False,
        exclude_ground_truth_derived=True,
    )

    assert truth == {
        "clawhub:banking-helper@1.0.0": True,
        "clawhub:safe-weather@1.0.0": False,
    }
    assert [scan.scanner_name for scan in dataset["clawhub:banking-helper@1.0.0"]] == [
        "skills_sh_snyk"
    ]
    assert "clawhub:safe-weather@1.0.0" not in dataset


@pytest.mark.asyncio
async def test_load_holdout_status_summarizes_progress() -> None:
    conn = FakeConnection(
        row={
            "holdout_malicious": 4,
            "holdout_safe": 6,
            "holdout_total": 10,
            "reviewed_suspicious": 2,
            "pending_malicious_candidates": 11,
            "pending_safe_candidates": 23,
        }
    )

    status = await load_holdout_status(conn)

    assert status.holdout_total == 10
    assert status.holdout_malicious == 4
    assert status.reviewed_suspicious == 2
    assert status.pending_safe_candidates == 23


@pytest.mark.asyncio
async def test_load_holdout_review_package_includes_skill_and_scan_context() -> None:
    conn = FakeConnection(
        rows=[
            {
                "scanner_name": "clawsecure",
                "risk_layer": "L3_orchestration",
                "risk_level": "HIGH",
                "risk_score": 0.9,
                "findings_count": 2,
                "scan_timestamp": datetime(2026, 3, 12, tzinfo=UTC),
                "findings": [],
            }
        ],
        row={
            "id": "clawhub:bad@1.0.0",
            "registry": "clawhub",
            "name": "bad",
            "version": "1.0.0",
            "source_url": "https://example.test/bad",
            "description": "bad skill",
            "developer_github": "octocat",
            "dev_github_account_age_days": 5,
            "dev_github_public_repos": 1,
            "dev_github_contributions_last_year": 3,
            "ground_truth_label": "MALICIOUS",
            "ground_truth_source": "koi_security",
            "ground_truth_detail": "prompt injection",
            "ground_truth_derived_from": ["clawsecure"],
        },
    )

    review = await load_holdout_review_package(conn, "clawhub:bad@1.0.0")

    assert review.skill_id == "clawhub:bad@1.0.0"
    assert review.current_ground_truth_label == "MALICIOUS"
    assert review.scans[0]["scanner_name"] == "clawsecure"


def test_build_public_api_clients_includes_github_when_token_and_logins_present() -> None:
    config = PublicApiConfig(
        koi_url="https://example.test/koi",
        github_token="secret",
        github_logins=("octocat",),
    )

    clients = build_public_api_clients(config)

    assert len(clients) == 2


@pytest.mark.asyncio
async def test_fetch_public_api_batches_uses_source_specific_clients() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/koi":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "registry": "clawhub",
                            "name": "Banking Helper",
                            "version": "1.0.0",
                        }
                    ]
                },
            )
        if request.url.path == "/graphql":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "user_0": {
                            "login": "octocat",
                            "createdAt": "2020-01-01T00:00:00Z",
                            "repositories": {"totalCount": 4},
                            "contributionsCollection": {
                                "contributionCalendar": {"totalContributions": 8}
                            },
                        }
                    }
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(
        koi_url="https://example.test/koi",
        github_graphql_url="https://example.test/graphql",
        github_token="secret",
        github_logins=("octocat",),
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        batches = await fetch_public_api_batches(config, client=client)

    assert [batch.source_check.source_id for batch in batches] == [
        "koi_security_clawdex",
        "github_profiles",
    ]
    assert batches[1].github_profiles["octocat"]["github_public_repos"] == 4


@pytest.mark.asyncio
async def test_fetch_public_api_outcomes_isolates_source_failures() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/koi":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "registry": "clawhub",
                            "name": "Banking Helper",
                            "version": "1.0.0",
                        }
                    ]
                },
            )
        if request.url.path == "/clawsecure":
            return httpx.Response(500, json={"error": "boom"})
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(
        koi_url="https://example.test/koi",
        clawsecure_url="https://example.test/clawsecure",
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        outcomes = await fetch_public_api_outcomes(config, client=client)

    assert len(outcomes) == 2
    assert outcomes[0].batch is not None
    assert outcomes[1].error is not None
    assert outcomes[1].error.status == DataSourceStatus.UNAVAILABLE


@pytest.mark.asyncio
async def test_probe_public_api_sources_maps_status_and_coverage() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/koi":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "registry": "clawhub",
                            "name": "Banking Helper",
                            "version": "1.0.0",
                        }
                    ]
                },
            )
        if request.url.path == "/graphql":
            return httpx.Response(
                200,
                json={"data": {"viewer": {"login": "octocat"}, "rateLimit": {"remaining": 4999}}},
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(
        koi_url="https://example.test/koi",
        github_graphql_url="https://example.test/graphql",
        github_token="secret",
        github_logins=("octocat",),
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        checks = await probe_public_api_sources(config, client=client)

    assert [check.status for check in checks] == [
        DataSourceStatus.AVAILABLE,
        DataSourceStatus.AVAILABLE,
    ]
    assert checks[0].skills_covered == 1
    assert "remaining=4999" in (checks[1].notes or "")


@pytest.mark.asyncio
async def test_probe_public_api_sources_isolates_source_failures() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/koi":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "registry": "clawhub",
                            "name": "Banking Helper",
                            "version": "1.0.0",
                        }
                    ]
                },
            )
        if request.url.path == "/graphql":
            raise httpx.ConnectError("dns failed", request=request)
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(
        koi_url="https://example.test/koi",
        github_graphql_url="https://example.test/graphql",
        github_token="secret",
        github_logins=("octocat",),
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        checks = await probe_public_api_sources(config, client=client)

    assert [check.source_id for check in checks] == [
        "koi_security_clawdex",
        "github_profiles",
    ]
    assert checks[0].status == DataSourceStatus.AVAILABLE
    assert checks[1].status == DataSourceStatus.UNAVAILABLE
    assert "dns failed" in (checks[1].notes or "")


@pytest.mark.asyncio
async def test_ingest_public_api_sources_persists_batches_from_clients() -> None:
    conn = FakeConnection()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/koi":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "registry": "clawhub",
                            "name": "Banking Helper",
                            "version": "1.0.0",
                        }
                    ]
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(koi_url="https://example.test/koi")
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        result = await ingest_public_api_sources(conn, config, client=client)

    assert result.sources_loaded == 1
    assert result.source_ids == ["koi_security_clawdex"]
    assert result.skills_upserted == 1
    assert result.failed_source_ids == []


@pytest.mark.asyncio
async def test_ingest_public_api_sources_records_failures_but_keeps_successes() -> None:
    conn = FakeConnection()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/koi":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "registry": "clawhub",
                            "name": "Banking Helper",
                            "version": "1.0.0",
                        }
                    ]
                },
            )
        if request.url.path == "/clawsecure":
            return httpx.Response(500, json={"error": "boom"})
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(
        koi_url="https://example.test/koi",
        clawsecure_url="https://example.test/clawsecure",
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        result = await ingest_public_api_sources(conn, config, client=client)

    assert result.sources_loaded == 1
    assert result.source_ids == ["koi_security_clawdex"]
    assert result.failed_source_ids == ["clawsecure_api"]
    assert any("INSERT INTO data_sources" in sql for sql, _ in conn.executed)


@pytest.mark.asyncio
async def test_probe_sources_records_day0_checks() -> None:
    conn = FakeConnection()

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/koi":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "registry": "clawhub",
                            "name": "Banking Helper",
                            "version": "1.0.0",
                        }
                    ]
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(koi_url="https://example.test/koi")
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        result = await probe_sources(conn, config, client=client)

    assert result.available == 1
    assert conn.executed[0][0].strip().startswith("INSERT INTO data_sources")
