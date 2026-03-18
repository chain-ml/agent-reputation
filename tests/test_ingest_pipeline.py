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
from agent_rep.ingest.hosted_pages import (
    HostedScanTarget,
    build_aguara_watch_url,
    build_clawsecure_match_key,
    build_clawsecure_match_key_from_registry_row,
    build_clawsecure_registry_scan,
    build_skills_sh_partner_url,
    parse_aguara_watch_page,
    parse_skills_sh_partner_page,
)
from agent_rep.ingest.pipeline import (
    build_clawhub_batch,
    build_clawsecure_batch,
    build_github_profile_batch,
    build_koi_batch,
    build_skills_sh_audits_batch,
    build_skills_sh_batch,
    merge_batches,
)
from agent_rep.ingest.repository import (
    build_skills_sh_signal_report,
    load_clawhub_owner_cache,
    load_clawhub_owner_enrichment_candidates,
    load_github_logins_for_skills,
    load_github_repositories_for_skills,
    load_holdout_review_package,
    load_holdout_status,
    load_labeled_skill_dataset,
    load_recent_clawhub_detail_cache,
    load_suspicious_clawhub_candidates,
    load_suspicious_skills_sh_candidates,
    persist_public_batch,
)
from agent_rep.ingest.service import (
    enhance_clawhub_owners,
    ingest_github_profiles_for_skills,
    ingest_github_repositories_for_skills,
    ingest_public_api_sources,
    ingest_public_sources,
    probe_sources,
)
from agent_rep.models import RiskLayer


def _skills_sh_audits_html(snapshot: dict) -> str:
    encoded = json.dumps(snapshot).replace("\\", "\\\\").replace('"', '\\"')
    return f"<html><body><script>{encoded}</script></body></html>"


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


class SequencedFetchConnection(FakeConnection):
    def __init__(self, responses: list[list[dict]]) -> None:
        super().__init__()
        self._responses = responses

    async def fetch(self, sql: str, *args: object) -> list[dict]:
        self.executed.append((sql, args))
        if not self._responses:
            return []
        return self._responses.pop(0)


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

    audits_batch = build_skills_sh_audits_batch(
        _skills_sh_audits_html(
            {
                "initialRows": [
                    {
                        "rank": 1,
                        "source": "vercel-labs/skills",
                        "skillId": "find-skills",
                        "name": "find-skills",
                        "agentTrustHub": {
                            "skillFolderHash": "abc123",
                            "result": {
                                "overall_risk_level": "HIGH",
                                "gemini_analysis": {
                                    "summary": "Prompt injection plus command execution.",
                                    "categories": [
                                        "PROMPT_INJECTION",
                                        "COMMAND_EXECUTION",
                                    ],
                                },
                            },
                        },
                        "socket": {
                            "skillFolderHash": "abc123",
                            "result": {
                                "alertCount": 1,
                                "alerts": [
                                    {
                                        "type": "obfuscatedFile",
                                        "severity": "high",
                                        "category": "supplyChainRisk",
                                        "file": "SKILL.md",
                                        "props": {"notes": "Obfuscated file content"},
                                    }
                                ],
                            },
                        },
                        "snyk": {
                            "skillFolderHash": "abc123",
                            "result": {
                                "overall_risk_level": "CRITICAL",
                                "issues": [
                                    {
                                        "severity": "CRITICAL",
                                        "category": "prompt_injection",
                                        "description": "Prompt injection detected",
                                    }
                                ],
                            },
                        },
                    }
                ],
                "totalRows": 1000,
            }
        )
    )
    assert audits_batch.skills[0].id == "skills_sh:vercel-labs/skills/find-skills"
    assert [scan.scanner_name for scan in audits_batch.scans] == [
        "skills_sh_gen",
        "skills_sh_socket",
        "skills_sh_snyk",
    ]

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

    clawhub_batch = build_clawhub_batch(
        {
            "items": [
                {
                    "slug": "find-skills",
                    "displayName": "Find Skills",
                    "summary": "Find skills quickly",
                    "stats": {
                        "downloads": 198656,
                        "installsAllTime": 2925,
                        "installsCurrent": 2875,
                        "stars": 814,
                        "comments": 4,
                        "versions": 1,
                    },
                    "latestVersion": {"version": "0.1.0"},
                }
            ]
        }
    )
    assert clawhub_batch.skill_popularity[0].downloads == 198656

    github_batch = build_github_profile_batch(
        {
            "octocat": {
                "data": {
                    "user": {
                        "__typename": "User",
                        "createdAt": "2020-01-01T00:00:00Z",
                        "repositories": {"totalCount": 12},
                        "contributionsCollection": {
                            "contributionCalendar": {"totalContributions": 52}
                        },
                    }
                }
            },
            "microsoft": {
                "data": {
                    "organization": {
                        "__typename": "Organization",
                        "createdAt": "2008-01-01T00:00:00Z",
                        "repositories": {"totalCount": 999},
                        "membersWithRole": {"totalCount": 5000},
                    }
                }
            }
        }
    )
    assert github_batch.github_profiles["octocat"]["github_public_repos"] == 12
    assert (
        github_batch.github_profiles["microsoft"]["profile_raw"]["github_owner_type"]
        == "Organization"
    )

    merged = merge_batches(
        koi_batch,
        skills_batch,
        audits_batch,
        clawsecure_batch,
        github_batch,
    )
    assert len(merged.skills) == 3
    assert len(merged.scans) == 5
    assert set(merged.github_profiles) == {"octocat", "microsoft"}


def test_parse_skills_sh_partner_page_from_real_markup() -> None:
    target = HostedScanTarget(
        skill_id="skills_sh:openai/skills/security-ownership-map",
        registry="skills_sh",
        name="openai/skills/security-ownership-map",
        version=None,
        source_url="https://skills.sh/openai/skills/security-ownership-map",
        content_hash="abc123",
    )
    document = """
    <div class="text-xs font-mono px-2 py-1 rounded">Risk Level: MEDIUM</div>
    <div><dt>Analyzed</dt><dd>Feb 15, 2026, 08:21 PM</dd></div>
    <script>self.__next_f.push([1,"..."
    "\\"dangerouslySetInnerHTML\\":{\\"__html\\":\\""
    "<p><span>MEDIUM</span> W011: Third-party content exposure detected.</p>"
    "<ul><li>Runs git on a user-specified repository.</li></ul>"
    "\\"}..."])</script>
    """
    scan = parse_skills_sh_partner_page(
        target=target,
        provider="snyk",
        page_url="https://skills.sh/openai/skills/security-ownership-map/security/snyk",
        document=document,
    )
    assert scan.scanner_name == "skills_sh_snyk"
    assert scan.risk_score == pytest.approx(0.6)
    assert scan.findings_count == 2
    assert scan.findings[0].category == "w011"


def test_parse_aguara_watch_page_from_real_markup() -> None:
    target = HostedScanTarget(
        skill_id="skills_sh:sickn33/antigravity-awesome-skills/cloud-penetration-testing",
        registry="skills_sh",
        name="sickn33/antigravity-awesome-skills/cloud-penetration-testing",
        version=None,
        source_url="https://skills.sh/sickn33/antigravity-awesome-skills/cloud-penetration-testing",
        content_hash="deadbeef",
    )
    document = """
    <meta
      name="description"
      content="Security scan report for cloud-penetration-testing from Skills.sh.
      Score: 0/100 (Grade F). 17 finding(s) detected."
    >
    <p class="text-xs text-gray-500 mb-1">Last Scanned</p>
    <p class="text-sm text-gray-300 font-mono">Feb 20, 2026</p>
    <div
      class="border border-gray-800/50 rounded-xl overflow-hidden
      hover:border-gray-700/50 transition-colors"
    >
      <div class="flex items-center gap-3 px-4 py-2.5 bg-gray-800/20">
        <span
          class="inline-flex items-center gap-1 px-2 py-0.5 text-xs font-medium
          rounded-full border shrink-0 bg-red-500/20 text-red-400 border-red-500/30"
        >CRITICAL</span>
        <div class="flex-1 min-w-0">
          <span class="text-sm text-gray-200 font-medium">Cloud metadata URL</span>
          <span class="text-xs text-gray-600 ml-2 hidden sm:inline">SSRF_001</span>
        </div>
        <span class="text-xs text-gray-600 shrink-0 hidden sm:inline">
          <a
            href="/categories/ssrf-cloud/"
            class="hover:text-aguara-400 transition-colors"
          >ssrf-cloud</a>
        </span>
      </div>
      <div class="px-4 py-2 border-t border-gray-800/30">
        <p class="text-xs text-gray-400">Detects cloud metadata service access</p>
      </div>
      <div class="px-4 py-2.5 bg-gray-950/30 border-t border-gray-800/30"><pre><code>curl http://169.254.169.254</code></pre></div>
    </div>
    """
    scan = parse_aguara_watch_page(
        target=target,
        page_url="https://watch.aguarascan.com/skills/skills-sh/sickn33_antigravity-awesome-skills__cloud-penetration-testing/",
        document=document,
    )
    assert scan.scanner_name == "aguara_watch"
    assert scan.risk_score == pytest.approx(1.0)
    assert scan.findings_count == 1
    assert scan.findings[0].cwe_id == "SSRF_001"


def test_clawsecure_registry_matching_and_scan_builder() -> None:
    skills_target = HostedScanTarget(
        skill_id="skills_sh:sickn33/antigravity-awesome-skills/cloud-penetration-testing",
        registry="skills_sh",
        name="sickn33/antigravity-awesome-skills/cloud-penetration-testing",
        version=None,
        source_url="https://skills.sh/sickn33/antigravity-awesome-skills/cloud-penetration-testing",
        content_hash="deadbeef",
    )
    clawhub_target = HostedScanTarget(
        skill_id="clawhub:peekaboo@1.0.0",
        registry="clawhub",
        name="peekaboo",
        version="1.0.0",
        source_url="https://clawhub.ai/skills/peekaboo",
        content_hash="beadfeed",
    )
    assert build_skills_sh_partner_url(skills_target.source_url, "snyk") == (
        "https://skills.sh/sickn33/antigravity-awesome-skills/cloud-penetration-testing/security/snyk"
    )
    assert build_aguara_watch_url(
        registry="skills_sh",
        name=skills_target.name,
        source_url=skills_target.source_url,
    ) == (
        "https://watch.aguarascan.com/skills/skills-sh/"
        "sickn33_antigravity-awesome-skills__cloud-penetration-testing/"
    )
    assert build_clawsecure_match_key(skills_target) == "github:sickn33/antigravity-awesome-skills"
    assert build_clawsecure_match_key(clawhub_target) == "clawhub:peekaboo"
    payload = {
        "scanId": "2ec8c43f9afdc3da",
        "agentName": "af8f76622324c148",
        "creator": "sickn33",
        "score": 0,
        "riskLevel": "High Risk",
        "sourceUrl": "https://github.com/sickn33/antigravity-awesome-skills",
        "scannedAt": "2026-03-17T17:08:21.647+00:00",
    }
    assert (
        build_clawsecure_match_key_from_registry_row(payload)
        == "github:sickn33/antigravity-awesome-skills"
    )
    scan = build_clawsecure_registry_scan(target=skills_target, payload=payload)
    assert scan.scanner_name == "clawsecure"
    assert scan.findings_count == 1
    assert scan.risk_score == pytest.approx(1.0)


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
    skills_sh_audits_path = tmp_path / "skills-sh-audits.html"
    skills_sh_audits_path.write_text(
        _skills_sh_audits_html(
            {
                "initialRows": [
                    {
                        "rank": 1,
                        "source": "vercel-labs/skills",
                        "skillId": "find-skills",
                        "name": "find-skills",
                        "agentTrustHub": {
                            "skillFolderHash": "abc123",
                            "result": {
                                "overall_risk_level": "SAFE",
                                "gemini_analysis": {
                                    "summary": "safe",
                                    "categories": ["SAFE"],
                                },
                            },
                        },
                        "socket": {
                            "skillFolderHash": "abc123",
                            "result": {"alertCount": 0, "alerts": []},
                        },
                        "snyk": {
                            "skillFolderHash": "abc123",
                            "result": {"overall_risk_level": "LOW", "issues": []},
                        },
                    }
                ],
                "totalRows": 1,
            }
        )
    )

    batches = await load_public_batches(
        PublicIngestLocations(
            koi=str(koi_path),
            skills_sh_audits=str(skills_sh_audits_path),
            github_profiles=str(github_path),
        )
    )

    assert [batch.source_check.source_id for batch in batches] == [
        "koi_security_clawdex",
        "skills_sh_audits",
        "github_profiles",
    ]
    assert batches[0].skills[0].id == "clawhub:banking-helper@1.0.0"
    assert batches[1].skills[0].id == "skills_sh:vercel-labs/skills/find-skills"
    assert batches[2].github_profiles["octocat"]["github_public_repos"] == 4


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
    skills_sh_audits_path = tmp_path / "skills-sh-audits.html"
    skills_sh_audits_path.write_text(
        _skills_sh_audits_html(
            {
                "initialRows": [
                    {
                        "rank": 1,
                        "source": "vercel-labs/skills",
                        "skillId": "find-skills",
                        "name": "find-skills",
                        "agentTrustHub": {
                            "skillFolderHash": "abc123",
                            "result": {
                                "overall_risk_level": "SAFE",
                                "gemini_analysis": {
                                    "summary": "safe",
                                    "categories": ["SAFE"],
                                },
                            },
                        },
                        "socket": {
                            "skillFolderHash": "abc123",
                            "result": {"alertCount": 0, "alerts": []},
                        },
                        "snyk": {
                            "skillFolderHash": "abc123",
                            "result": {"overall_risk_level": "LOW", "issues": []},
                        },
                    }
                ],
                "totalRows": 1,
            }
        )
    )

    result = await ingest_public_sources(
        conn,
        PublicIngestLocations(
            koi=str(koi_path),
            skills_sh_audits=str(skills_sh_audits_path),
            github_profiles=str(github_path),
        ),
    )

    assert result.sources_loaded == 3
    assert result.skills_upserted == 2
    assert result.scans_inserted == 3
    assert result.github_profiles_applied == 1
    assert result.source_ids == [
        "koi_security_clawdex",
        "skills_sh_audits",
        "github_profiles",
    ]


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
async def test_load_github_logins_for_skills_uses_registry_and_missing_filter() -> None:
    conn = FakeConnection(
        rows=[
            {"developer_github": "octocat"},
            {"developer_github": "hubot"},
        ]
    )

    logins = await load_github_logins_for_skills(
        conn,
        registry="clawhub",
        only_missing=True,
        limit=25,
    )

    assert logins == ["octocat", "hubot"]
    sql, args = conn.executed[0]
    assert "registry = $1" in sql
    assert "dev_profile_raw = 'null'::jsonb" in sql
    assert "dev_profile_raw ->> 'github_owner_type' IS NULL" in sql
    assert "dev_profile_raw ->> 'github_org_members' IS NULL" in sql
    assert args == ("clawhub", 25)


@pytest.mark.asyncio
async def test_load_github_repositories_for_skills_derives_repo_names_and_filters_existing(
) -> None:
    conn = SequencedFetchConnection(
        responses=[
            [
                {"source_url": "https://skills.sh/vercel-labs/agent-browser/agent-browser"},
                {"source_url": "https://skills.sh/vercel-labs/agent-browser/dogfood"},
                {"source_url": "https://github.com/github/awesome-copilot"},
            ],
            [
                {"repo_full_name": "vercel-labs/agent-browser"},
            ],
        ]
    )

    repos = await load_github_repositories_for_skills(
        conn,
        registry="skills_sh",
        only_missing=True,
        limit=10,
    )

    assert repos == ["github/awesome-copilot"]
    assert "registry = $1" in conn.executed[0][0]
    assert conn.executed[0][1] == ("skills_sh",)


@pytest.mark.asyncio
async def test_load_suspicious_clawhub_candidates_orders_young_accounts() -> None:
    conn = FakeConnection(
        rows=[
            {
                "id": "clawhub:bad@1.0.0",
                "source_url": "https://clawhub.ai/skills/bad",
                "developer_github": "newdev",
                "dev_github_account_age_days": 3,
                "dev_github_public_repos": 1,
                "dev_github_contributions_last_year": 2,
                "installs_current": 120,
                "installs_all_time": 140,
                "downloads": 5000,
                "popularity_stars": 55,
                "scan_count": 2,
                "scanners": ["skills_sh_snyk"],
                "max_risk_level": "HIGH",
                "max_risk_score": 0.9,
            }
        ]
    )

    candidates = await load_suspicious_clawhub_candidates(
        conn,
        max_account_age_days=30,
        limit=10,
        require_scans=True,
    )

    assert candidates[0].skill_id == "clawhub:bad@1.0.0"
    sql, args = conn.executed[0]
    assert "skills.registry = 'clawhub'" in sql
    assert "WITH latest_scans AS (" in sql
    assert "skill_popularity_metrics AS popularity" in sql
    assert "popularity.installs_current" in sql
    assert "HAVING COUNT(latest_scans.id) > 0" in sql
    assert "MAX(latest_scans.risk_score) DESC NULLS LAST" in sql
    assert "AND skills.dev_profile_raw IS NOT NULL" not in sql
    assert sql.index("COALESCE(popularity.installs_current, 0) DESC") < sql.index(
        "COALESCE(skills.dev_github_account_age_days, 999999) ASC"
    )
    assert args == (30, 10)


@pytest.mark.asyncio
async def test_load_suspicious_clawhub_candidates_default_allows_no_scans() -> None:
    conn = FakeConnection(
        rows=[
            {
                "id": "clawhub:young@1.0.0",
                "source_url": "https://clawhub.ai/skills/young",
                "developer_github": "youngdev",
                "dev_github_account_age_days": 12,
                "dev_github_public_repos": 1,
                "dev_github_contributions_last_year": 0,
                "installs_current": 42,
                "installs_all_time": 44,
                "downloads": 1234,
                "popularity_stars": 12,
                "scan_count": 0,
                "scanners": [],
                "max_risk_level": None,
                "max_risk_score": None,
            }
        ]
    )

    candidates = await load_suspicious_clawhub_candidates(conn)

    assert candidates[0].skill_id == "clawhub:young@1.0.0"
    sql, _ = conn.executed[0]
    assert "HAVING COUNT(latest_scans.id) > 0" not in sql


@pytest.mark.asyncio
async def test_load_suspicious_clawhub_candidates_can_require_known_github() -> None:
    conn = FakeConnection(
        rows=[
            {
                "id": "clawhub:known@1.0.0",
                "source_url": "https://clawhub.ai/skills/known",
                "developer_github": "knowndev",
                "dev_github_account_age_days": 20,
                "dev_github_public_repos": 2,
                "dev_github_contributions_last_year": 1,
                "installs_current": 500,
                "installs_all_time": 550,
                "downloads": 10000,
                "popularity_stars": 33,
                "scan_count": 0,
                "scanners": [],
                "max_risk_level": None,
                "max_risk_score": None,
            }
        ]
    )

    candidates = await load_suspicious_clawhub_candidates(
        conn,
        max_account_age_days=180,
        limit=10,
        known_github_only=True,
    )

    assert candidates[0].skill_id == "clawhub:known@1.0.0"
    sql, args = conn.executed[0]
    assert "skills.dev_profile_raw IS NOT NULL" in sql
    assert "skills.dev_profile_raw != 'null'::jsonb" in sql
    assert args == (180, 10)


@pytest.mark.asyncio
async def test_load_suspicious_skills_sh_candidates_orders_by_risk_then_maintainer() -> None:
    conn = FakeConnection(
        rows=[
            {
                "id": "skills_sh:vercel-labs/skills/find-skills",
                "source_url": "https://github.com/vercel-labs/skills",
                "developer_github": "newdev",
                "github_owner_type": "User",
                "dev_github_account_age_days": 7,
                "dev_github_public_repos": 2,
                "dev_github_contributions_last_year": 3,
                "dev_github_org_members": None,
                "repo_stars": 123,
                "repo_forks": 4,
                "repo_archived": False,
                "scan_count": 3,
                "scanner_count": 3,
                "scanners": ["skills_sh_gen", "skills_sh_socket", "skills_sh_snyk"],
                "max_risk_level": "CRITICAL",
                "max_risk_score": 0.98,
            }
        ]
    )

    candidates = await load_suspicious_skills_sh_candidates(
        conn,
        limit=10,
        max_account_age_days=30,
    )

    assert candidates[0].skill_id == "skills_sh:vercel-labs/skills/find-skills"
    sql, args = conn.executed[0]
    assert "WITH latest_scans AS (" in sql
    assert "skills.registry = 'skills_sh'" in sql
    assert "HAVING COUNT(latest_scans.id) > 0" in sql
    assert "github_owner_type" in sql
    assert "dev_github_org_members" in sql
    assert "github_repos.stars AS repo_stars" in sql
    assert "COUNT(DISTINCT latest_scans.scanner_name) AS scanner_count" in sql
    assert "CASE MAX(" in sql and "latest_scans.risk_level" in sql
    assert "ORDER BY skills.id" in sql
    assert args == (30, 10)


@pytest.mark.asyncio
async def test_build_skills_sh_signal_report_marks_combined_only_items() -> None:
    conn = FakeConnection(
        rows=[
            {
                "id": "skills_sh:weak/consensus/skill",
                "source_url": "https://github.com/weak/consensus",
                "developer_github": "weak",
                "github_owner_type": "User",
                "dev_github_account_age_days": 10,
                "dev_github_public_repos": 2,
                "dev_github_contributions_last_year": 1,
                "dev_github_org_members": None,
                "repo_stars": 5,
                "repo_forks": 1,
                "repo_archived": False,
                "scan_count": 3,
                "scanner_count": 3,
                "scanners": ["skills_sh_gen", "skills_sh_socket", "skills_sh_snyk"],
                "scanner_scores": {
                    "skills_sh_gen": 0.8,
                    "skills_sh_socket": 0.82,
                    "skills_sh_snyk": 0.85,
                },
                "scanner_risk_levels": {
                    "skills_sh_gen": "HIGH",
                    "skills_sh_socket": "HIGH",
                    "skills_sh_snyk": "HIGH",
                },
                "max_risk_level": "HIGH",
                "max_risk_score": 0.85,
            },
            {
                "id": "skills_sh:credible/org/skill",
                "source_url": "https://github.com/credible/org",
                "developer_github": "credible",
                "github_owner_type": "Organization",
                "dev_github_account_age_days": 4000,
                "dev_github_public_repos": 500,
                "dev_github_contributions_last_year": 500,
                "dev_github_org_members": 200,
                "repo_stars": 5000,
                "repo_forks": 400,
                "repo_archived": False,
                "scan_count": 3,
                "scanner_count": 3,
                "scanners": ["skills_sh_gen", "skills_sh_socket", "skills_sh_snyk"],
                "scanner_scores": {
                    "skills_sh_gen": 1.0,
                    "skills_sh_socket": 1.0,
                    "skills_sh_snyk": 1.0,
                },
                "scanner_risk_levels": {
                    "skills_sh_gen": "CRITICAL",
                    "skills_sh_socket": "CRITICAL",
                    "skills_sh_snyk": "CRITICAL",
                },
                "max_risk_level": "CRITICAL",
                "max_risk_score": 1.0,
            },
            {
                "id": "skills_sh:weak/single-signal/skill",
                "source_url": "https://github.com/weak/single",
                "developer_github": "weak2",
                "github_owner_type": "User",
                "dev_github_account_age_days": 5,
                "dev_github_public_repos": 1,
                "dev_github_contributions_last_year": 0,
                "dev_github_org_members": None,
                "repo_stars": 0,
                "repo_forks": 0,
                "repo_archived": False,
                "scan_count": 1,
                "scanner_count": 1,
                "scanners": ["skills_sh_snyk"],
                "scanner_scores": {"skills_sh_snyk": 0.2},
                "scanner_risk_levels": {"skills_sh_snyk": "LOW"},
                "max_risk_level": "LOW",
                "max_risk_score": 0.2,
            },
        ]
    )

    report = await build_skills_sh_signal_report(conn, top_n=1)

    assert report.combined_only_count == 1
    assert report.aggregated_unique_count == 1
    assert report.disagreement_count == 0
    assert report.rows[0].skill_id == "skills_sh:weak/consensus/skill"
    assert report.rows[0].requires_combined_signals is True
    assert report.rows[0].single_source_hits == []
    assert report.rows[0].could_single_source_find is False
    assert report.rows[0].scanner_disagreement is False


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


@pytest.mark.asyncio
async def test_ingest_github_profiles_for_skills_fetches_profiles_from_db_logins() -> None:
    conn = FakeConnection(
        rows=[{"developer_github": "octocat"}]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/graphql":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "user_0": {
                            "login": "octocat",
                            "createdAt": "2020-01-01T00:00:00Z",
                            "repositories": {"totalCount": 12},
                            "contributionsCollection": {
                                "contributionCalendar": {"totalContributions": 52}
                            },
                        }
                    }
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        result = await ingest_github_profiles_for_skills(
            conn,
            graphql_url="https://example.test/graphql",
            token="secret",
            registry="clawhub",
            only_missing=True,
            limit=20,
            client=client,
        )

    assert result.source_ids == ["github_profiles"]
    assert result.github_profiles_applied == 1


@pytest.mark.asyncio
async def test_ingest_github_repositories_for_skills_fetches_and_persists_repo_metadata() -> None:
    conn = SequencedFetchConnection(
        responses=[
            [{"source_url": "https://skills.sh/vercel-labs/agent-browser/agent-browser"}],
            [],
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/vercel-labs/agent-browser":
            return httpx.Response(
                200,
                json={
                    "full_name": "vercel-labs/agent-browser",
                    "stargazers_count": 321,
                    "forks_count": 12,
                    "subscribers_count": 7,
                    "archived": False,
                    "created_at": "2024-01-01T00:00:00Z",
                    "updated_at": "2026-03-01T00:00:00Z",
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        result = await ingest_github_repositories_for_skills(
            conn,
            token="secret",
            registry="skills_sh",
            only_missing=True,
            limit=20,
            client=client,
        )

    assert result.repos_requested == 1
    assert result.repos_updated == 1
    assert any("INSERT INTO github_repos" in sql for sql, _ in conn.executed)


@pytest.mark.asyncio
async def test_ingest_github_repositories_for_skills_follows_repo_redirects() -> None:
    conn = SequencedFetchConnection(
        responses=[
            [{"source_url": "https://skills.sh/old-owner/old-repo/skill-a"}],
            [],
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/repos/old-owner/old-repo":
            return httpx.Response(
                301,
                headers={"Location": "https://api.github.com/repos/new-owner/new-repo"},
            )
        if request.url.path == "/repos/new-owner/new-repo":
            return httpx.Response(
                200,
                json={
                    "full_name": "new-owner/new-repo",
                    "stargazers_count": 10,
                    "forks_count": 2,
                    "subscribers_count": 1,
                    "archived": False,
                    "created_at": "2024-01-01T00:00:00Z",
                    "updated_at": "2026-03-01T00:00:00Z",
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport, follow_redirects=False) as client:
        result = await ingest_github_repositories_for_skills(
            conn,
            token="secret",
            registry="skills_sh",
            only_missing=True,
            limit=20,
            client=client,
        )

    assert result.repos_requested == 1
    assert result.repos_updated == 1
    assert any(
        args[0] == "new-owner/new-repo"
        for sql, args in conn.executed
        if "INSERT INTO github_repos" in sql
    )


@pytest.mark.asyncio
async def test_github_profiles_client_batches_large_login_sets(monkeypatch) -> None:
    monkeypatch.setattr("agent_rep.ingest.api_clients.GitHubProfilesClient.batch_size", 2)
    seen_queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/graphql":
            query = json.loads(request.content.decode())["query"]
            seen_queries.append(query)
            if 'user(login: "octocat")' in query:
                return httpx.Response(
                    200,
                    json={
                        "data": {
                            "user_0": {
                                "__typename": "User",
                                "login": "octocat",
                                "createdAt": "2020-01-01T00:00:00Z",
                                "repositories": {"totalCount": 4},
                                "contributionsCollection": {
                                    "contributionCalendar": {"totalContributions": 8}
                                },
                            },
                            "user_1": {
                                "__typename": "User",
                                "login": "hubot",
                                "createdAt": "2021-01-01T00:00:00Z",
                                "repositories": {"totalCount": 2},
                                "contributionsCollection": {
                                    "contributionCalendar": {"totalContributions": 5}
                                },
                            },
                        }
                    },
                )
            return httpx.Response(
                200,
                json={
                    "data": {
                        "org_0": {
                            "__typename": "Organization",
                            "login": "otherdev",
                            "createdAt": "2022-01-01T00:00:00Z",
                            "repositories": {"totalCount": 1},
                            "membersWithRole": {"totalCount": 4},
                        }
                    }
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    from agent_rep.ingest.api_clients import GitHubProfilesClient

    client = GitHubProfilesClient(
        graphql_url="https://example.test/graphql",
        token="secret",
        logins=("octocat", "hubot", "otherdev"),
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        batch = await client.fetch_batch(http_client)

    assert len(seen_queries) == 2
    assert set(batch.github_profiles) == {"octocat", "hubot", "otherdev"}


@pytest.mark.asyncio
async def test_github_profiles_client_retries_transient_server_errors(monkeypatch) -> None:
    monkeypatch.setattr("agent_rep.ingest.api_clients.GitHubProfilesClient.retries", 2)
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if request.url.path == "/graphql" and attempts == 1:
            return httpx.Response(502, json={"error": "bad gateway"})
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

    from agent_rep.ingest.api_clients import GitHubProfilesClient

    client = GitHubProfilesClient(
        graphql_url="https://example.test/graphql",
        token="secret",
        logins=("octocat",),
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        batch = await client.fetch_batch(http_client)

    assert attempts == 2
    assert set(batch.github_profiles) == {"octocat"}


@pytest.mark.asyncio
async def test_github_profiles_client_surfaces_graphql_scope_errors() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/graphql":
            return httpx.Response(
                200,
                json={
                    "errors": [
                        {
                            "message": (
                                "The 'createdAt' field requires one of the "
                                "following scopes: ['read:org']"
                            ),
                        }
                    ]
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    from agent_rep.ingest.api_clients import GitHubProfilesClient

    client = GitHubProfilesClient(
        graphql_url="https://example.test/graphql",
        token="secret",
        logins=("microsoft",),
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        with pytest.raises(ValueError, match="read:org"):
            await client.fetch_batch(http_client)


@pytest.mark.asyncio
async def test_github_profiles_client_ignores_expected_user_org_counterpart_misses() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/graphql":
            return httpx.Response(
                200,
                json={
                    "data": {
                        "org_0": {
                            "__typename": "Organization",
                            "login": "microsoft",
                            "createdAt": "2013-12-10T19:06:48Z",
                            "repositories": {"totalCount": 7656},
                            "membersWithRole": {"totalCount": 1000},
                        }
                    },
                    "errors": [
                        {
                            "message": (
                                "Could not resolve to a User with the login of "
                                "'microsoft'."
                            )
                        }
                    ],
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    from agent_rep.ingest.api_clients import GitHubProfilesClient

    client = GitHubProfilesClient(
        graphql_url="https://example.test/graphql",
        token="secret",
        logins=("microsoft",),
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        batch = await client.fetch_batch(http_client)

    assert set(batch.github_profiles) == {"microsoft"}


@pytest.mark.asyncio
async def test_github_profiles_client_keeps_successful_batches_when_one_batch_fails(
    monkeypatch,
) -> None:
    monkeypatch.setattr("agent_rep.ingest.api_clients.GitHubProfilesClient.batch_size", 2)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path != "/graphql":
            raise AssertionError(f"Unexpected request: {request.method} {request.url}")
        query = json.loads(request.content.decode())["query"]
        if 'user(login: "octocat")' in query:
            return httpx.Response(
                200,
                json={
                    "data": {
                        "user_0": {
                            "__typename": "User",
                            "login": "octocat",
                            "createdAt": "2020-01-01T00:00:00Z",
                            "repositories": {"totalCount": 4},
                            "contributionsCollection": {
                                "contributionCalendar": {"totalContributions": 8}
                            },
                        },
                        "user_1": {
                            "__typename": "User",
                            "login": "hubot",
                            "createdAt": "2021-01-01T00:00:00Z",
                            "repositories": {"totalCount": 2},
                            "contributionsCollection": {
                                "contributionCalendar": {"totalContributions": 5}
                            },
                        },
                    }
                },
            )
        return httpx.Response(502, json={"error": "bad gateway"})

    from agent_rep.ingest.api_clients import GitHubProfilesClient

    client = GitHubProfilesClient(
        graphql_url="https://example.test/graphql",
        token="secret",
        logins=("octocat", "hubot", "otherdev"),
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as http_client:
        batch = await client.fetch_batch(http_client)

    assert set(batch.github_profiles) == {"octocat", "hubot"}


def test_build_public_api_clients_includes_github_when_token_and_logins_present() -> None:
    config = PublicApiConfig(
        koi_url="https://example.test/koi",
        skills_sh_audits_url="https://example.test/audits",
        github_token="secret",
        github_logins=("octocat",),
    )

    clients = build_public_api_clients(config)

    assert len(clients) == 3


def test_build_public_api_clients_skips_github_without_logins() -> None:
    config = PublicApiConfig(
        github_token="secret",
        github_graphql_url="https://example.test/graphql",
    )

    clients = build_public_api_clients(config)

    assert clients == []


def test_build_public_api_clients_passes_pagination_caps() -> None:
    config = PublicApiConfig(
        clawhub_url="https://example.test/clawhub?limit=200&sort=downloads",
        clawhub_max_pages=5,
        clawhub_max_skills=1000,
        clawhub_detail_freshness_hours=24,
        clawhub_detail_max_skills=100,
        clawhub_detail_concurrency=2,
        skills_sh_audits_url="https://example.test/audits",
        skills_sh_max_pages=4,
    )

    clients = build_public_api_clients(
        config,
        clawhub_detail_cache={"safe-skill": "octocat"},
    )

    clawhub_client = next(client for client in clients if client.source_id == "clawhub_metadata")
    skills_client = next(client for client in clients if client.source_id == "skills_sh_audits")
    assert clawhub_client.max_pages == 5
    assert clawhub_client.max_skills == 1000
    assert clawhub_client.detail_cache == {"safe-skill": "octocat"}
    assert clawhub_client.detail_max_skills == 100
    assert clawhub_client.detail_concurrency == 2
    assert skills_client.max_pages == 4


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
        if request.url.path == "/clawhub" and request.url.params.get("cursor") == "cursor-2":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "slug": "second-skill",
                            "displayName": "Second Skill",
                            "summary": "Another skill",
                            "latestVersion": {"version": "1.0.0"},
                        }
                    ]
                },
            )
        if request.url.path == "/clawhub":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "slug": "safe-skill",
                            "displayName": "Safe Skill",
                            "summary": "A documented skill",
                            "latestVersion": {"version": "2.0.0"},
                        }
                    ],
                    "nextCursor": "cursor-2",
                },
            )
        if request.url.path == "/api/v1/skills/safe-skill":
            return httpx.Response(
                200,
                json={
                    "skill": {
                        "slug": "safe-skill",
                        "displayName": "Safe Skill",
                        "summary": "A documented skill",
                    },
                    "latestVersion": {"version": "2.0.0"},
                    "owner": {"handle": "octocat"},
                },
            )
        if request.url.path == "/api/v1/skills/second-skill":
            return httpx.Response(
                200,
                json={
                    "skill": {
                        "slug": "second-skill",
                        "displayName": "Second Skill",
                        "summary": "Another skill",
                    },
                    "latestVersion": {"version": "1.0.0"},
                    "owner": {"handle": "hubot"},
                },
            )
        if request.url.path == "/audits":
            return httpx.Response(
                200,
                text=_skills_sh_audits_html(
                    {
                        "initialRows": [
                            {
                                "rank": 1,
                                "source": "vercel-labs/skills",
                                "skillId": "find-skills",
                                "name": "find-skills",
                                "agentTrustHub": {
                                    "skillFolderHash": "abc123",
                                    "result": {
                                        "overall_risk_level": "SAFE",
                                        "gemini_analysis": {
                                            "summary": "safe",
                                            "categories": ["SAFE"],
                                        },
                                    },
                                },
                                "socket": {
                                    "skillFolderHash": "abc123",
                                    "result": {"alertCount": 0, "alerts": []},
                                },
                                "snyk": {
                                    "skillFolderHash": "abc123",
                                    "result": {
                                        "overall_risk_level": "LOW",
                                        "issues": [],
                                    },
                                },
                            }
                        ],
                        "totalRows": 2,
                    }
                ),
            )
        if request.url.path == "/api/audits/1":
            return httpx.Response(
                200,
                json={
                    "skills": [
                        {
                            "rank": 51,
                            "source": "vercel-labs/agent-skills",
                            "skillId": "vercel-react-best-practices",
                            "name": "vercel-react-best-practices",
                            "agentTrustHub": {
                                "skillFolderHash": "def456",
                                "result": {
                                    "overall_risk_level": "SAFE",
                                    "gemini_analysis": {
                                        "summary": "safe",
                                        "categories": ["SAFE"],
                                    },
                                },
                            },
                            "socket": {
                                "skillFolderHash": "def456",
                                "result": {"alertCount": 0, "alerts": []},
                            },
                            "snyk": {
                                "skillFolderHash": "def456",
                                "result": {"overall_risk_level": "LOW", "issues": []},
                            },
                        }
                    ],
                    "total": 2,
                    "hasMore": False,
                    "page": 1,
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
        clawhub_url="https://example.test/clawhub",
        skills_sh_audits_url="https://example.test/audits",
        github_graphql_url="https://example.test/graphql",
        github_token="secret",
        github_logins=("octocat",),
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        batches = await fetch_public_api_batches(config, client=client)

    assert [batch.source_check.source_id for batch in batches] == [
        "koi_security_clawdex",
        "clawhub_metadata",
        "skills_sh_audits",
        "github_profiles",
    ]
    assert len(batches[1].skills) == 2
    assert {skill.developer_github for skill in batches[1].skills} == {"octocat", "hubot"}
    assert len(batches[2].skills) == 2
    assert [scan.scanner_name for scan in batches[2].scans[:3]] == [
        "skills_sh_gen",
        "skills_sh_socket",
        "skills_sh_snyk",
    ]
    assert batches[3].github_profiles["octocat"]["github_public_repos"] == 4


@pytest.mark.asyncio
async def test_fetch_public_api_batches_tolerates_clawhub_detail_rate_limits(
    monkeypatch,
) -> None:
    monkeypatch.setattr("agent_rep.ingest.api_clients.ClawHubClient.detail_retries", 1)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/clawhub":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "slug": "rate-limited-skill",
                            "displayName": "Rate Limited Skill",
                            "summary": "Listing metadata only",
                            "latestVersion": {"version": "1.0.0"},
                        }
                    ]
                },
            )
        if request.url.path == "/api/v1/skills/rate-limited-skill":
            return httpx.Response(429, json={"error": "slow down"})
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(clawhub_url="https://example.test/clawhub")
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        batches = await fetch_public_api_batches(config, client=client)

    assert [batch.source_check.source_id for batch in batches] == ["clawhub_metadata"]
    assert batches[0].skills[0].id == "clawhub:rate-limited-skill@1.0.0"
    assert batches[0].skills[0].developer_github is None


@pytest.mark.asyncio
async def test_fetch_public_api_batches_uses_convex_listing_for_live_clawhub_urls() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "wry-manatee-359.convex.cloud" and request.url.path == "/api/query":
            assert request.method == "POST"
            payload = json.loads(request.content.decode("utf-8"))
            assert payload["path"] == "skills:listPublicPageV4"
            assert payload["args"] == [
                {
                    "numItems": 2,
                    "sort": "downloads",
                    "dir": "desc",
                    "highlightedOnly": False,
                    "nonSuspiciousOnly": False,
                }
            ]
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "value": {
                        "page": [
                            {
                                "skill": {
                                    "slug": "self-improving-agent",
                                    "displayName": "Self Improving Agent",
                                    "summary": "Learns things",
                                    "stats": {"downloads": 123, "stars": 5},
                                },
                                "latestVersion": {"version": "1.2.3"},
                                "ownerHandle": "octocat",
                            },
                            {
                                "skill": {
                                    "slug": "find-skills",
                                    "displayName": "Find Skills",
                                    "summary": "Discovers skills",
                                },
                                "latestVersion": {"version": "0.1.0"},
                            },
                        ],
                        "hasMore": False,
                        "nextCursor": None,
                    },
                },
            )
        if (
            request.url.host == "clawhub.ai"
            and request.url.path == "/api/v1/skills/self-improving-agent"
        ):
            return httpx.Response(
                200,
                json={"skill": {"slug": "self-improving-agent"}, "owner": {"handle": "octocat"}},
            )
        if request.url.host == "clawhub.ai" and request.url.path == "/api/v1/skills/find-skills":
            return httpx.Response(
                200,
                json={"skill": {"slug": "find-skills"}, "owner": {"handle": "hubot"}},
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(clawhub_url="https://clawhub.ai/skills?limit=2&sort=downloads")
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        batches = await fetch_public_api_batches(config, client=client)

    assert [batch.source_check.source_id for batch in batches] == ["clawhub_metadata"]
    assert [skill.id for skill in batches[0].skills] == [
        "clawhub:self-improving-agent@1.2.3",
        "clawhub:find-skills@0.1.0",
    ]
    assert [skill.developer_github for skill in batches[0].skills] == ["octocat", "hubot"]


@pytest.mark.asyncio
async def test_fetch_public_api_batches_honors_clawhub_max_skills() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/clawhub":
            cursor = request.url.params.get("cursor")
            if cursor == "cursor-2":
                return httpx.Response(
                    200,
                    json={
                        "items": [
                            {
                                "slug": "third-skill",
                                "displayName": "Third Skill",
                                "summary": "Third",
                                "latestVersion": {"version": "1.0.0"},
                            }
                        ]
                    },
                )
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "slug": "first-skill",
                            "displayName": "First Skill",
                            "summary": "First",
                            "latestVersion": {"version": "1.0.0"},
                        },
                        {
                            "slug": "second-skill",
                            "displayName": "Second Skill",
                            "summary": "Second",
                            "latestVersion": {"version": "1.0.0"},
                        },
                    ],
                    "nextCursor": "cursor-2",
                },
            )
        if request.url.path == "/api/v1/skills/first-skill":
            return httpx.Response(200, json={"skill": {"slug": "first-skill"}})
        if request.url.path == "/api/v1/skills/second-skill":
            return httpx.Response(200, json={"skill": {"slug": "second-skill"}})
        if request.url.path == "/api/v1/skills/third-skill":
            return httpx.Response(200, json={"skill": {"slug": "third-skill"}})
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(
        clawhub_url="https://example.test/clawhub",
        clawhub_max_skills=2,
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        batches = await fetch_public_api_batches(config, client=client)

    assert len(batches[0].skills) == 2
    assert [skill.name for skill in batches[0].skills] == ["first-skill", "second-skill"]


@pytest.mark.asyncio
async def test_fetch_public_api_batches_reuses_fresh_clawhub_detail_cache() -> None:
    detail_requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/clawhub":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "slug": "cached-skill",
                            "displayName": "Cached Skill",
                            "summary": "Cached",
                            "latestVersion": {"version": "1.0.0"},
                        },
                        {
                            "slug": "uncached-skill",
                            "displayName": "Uncached Skill",
                            "summary": "Needs detail",
                            "latestVersion": {"version": "1.0.0"},
                        },
                    ]
                },
            )
        if request.url.path == "/api/v1/skills/cached-skill":
            detail_requests.append("cached-skill")
            raise AssertionError("cached-skill detail should not be fetched")
        if request.url.path == "/api/v1/skills/uncached-skill":
            detail_requests.append("uncached-skill")
            return httpx.Response(
                200,
                json={
                    "skill": {"slug": "uncached-skill"},
                    "owner": {"handle": "hubot"},
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(clawhub_url="https://example.test/clawhub")
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        batches = await fetch_public_api_batches(
            config,
            client=client,
            clawhub_detail_cache={"cached-skill": "octocat"},
        )

    assert detail_requests == ["uncached-skill"]
    assert [skill.developer_github for skill in batches[0].skills] == ["octocat", "hubot"]


@pytest.mark.asyncio
async def test_fetch_public_api_batches_limits_uncached_clawhub_detail_fetches() -> None:
    detail_requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/clawhub":
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "slug": "first-skill",
                            "displayName": "First Skill",
                            "summary": "First",
                            "latestVersion": {"version": "1.0.0"},
                        },
                        {
                            "slug": "second-skill",
                            "displayName": "Second Skill",
                            "summary": "Second",
                            "latestVersion": {"version": "1.0.0"},
                        },
                    ]
                },
            )
        if request.url.path == "/api/v1/skills/first-skill":
            detail_requests.append("first-skill")
            return httpx.Response(
                200,
                json={"skill": {"slug": "first-skill"}, "owner": {"handle": "octocat"}},
            )
        if request.url.path == "/api/v1/skills/second-skill":
            detail_requests.append("second-skill")
            raise AssertionError("second-skill detail should be skipped by max-skills cap")
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(
        clawhub_url="https://example.test/clawhub",
        clawhub_detail_max_skills=1,
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        batches = await fetch_public_api_batches(config, client=client)

    assert detail_requests == ["first-skill"]
    assert [skill.developer_github for skill in batches[0].skills] == ["octocat", None]


@pytest.mark.asyncio
async def test_fetch_public_api_batches_honors_skills_sh_max_pages() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/audits":
            return httpx.Response(
                200,
                text=_skills_sh_audits_html(
                    {
                        "initialRows": [
                            {
                                "rank": 1,
                                "source": "vercel-labs/skills",
                                "skillId": "find-skills",
                                "name": "find-skills",
                                "agentTrustHub": {
                                    "skillFolderHash": "abc123",
                                    "result": {
                                        "overall_risk_level": "SAFE",
                                        "gemini_analysis": {
                                            "summary": "safe",
                                            "categories": ["SAFE"],
                                        },
                                    },
                                },
                                "socket": {
                                    "skillFolderHash": "abc123",
                                    "result": {"alertCount": 0, "alerts": []},
                                },
                                "snyk": {
                                    "skillFolderHash": "abc123",
                                    "result": {"overall_risk_level": "LOW", "issues": []},
                                },
                            }
                        ],
                        "totalRows": 3,
                    }
                ),
            )
        if request.url.path == "/api/audits/1":
            return httpx.Response(
                200,
                json={
                    "skills": [
                        {
                            "rank": 51,
                            "source": "vercel-labs/skills",
                            "skillId": "second-skill",
                            "name": "second-skill",
                            "agentTrustHub": {
                                "skillFolderHash": "def456",
                                "result": {
                                    "overall_risk_level": "SAFE",
                                    "gemini_analysis": {
                                        "summary": "safe",
                                        "categories": ["SAFE"],
                                    },
                                },
                            },
                            "socket": {
                                "skillFolderHash": "def456",
                                "result": {"alertCount": 0, "alerts": []},
                            },
                            "snyk": {
                                "skillFolderHash": "def456",
                                "result": {
                                    "overall_risk_level": "LOW",
                                    "issues": [],
                                },
                            },
                        }
                    ],
                    "total": 3,
                    "hasMore": True,
                    "page": 1,
                },
            )
        if request.url.path == "/api/audits/2":
            return httpx.Response(
                200,
                json={
                    "skills": [
                        {
                            "rank": 101,
                            "source": "vercel-labs/skills",
                            "skillId": "third-skill",
                            "name": "third-skill",
                            "agentTrustHub": {
                                "skillFolderHash": "ghi789",
                                "result": {
                                    "overall_risk_level": "SAFE",
                                    "gemini_analysis": {
                                        "summary": "safe",
                                        "categories": ["SAFE"],
                                    },
                                },
                            },
                            "socket": {
                                "skillFolderHash": "ghi789",
                                "result": {"alertCount": 0, "alerts": []},
                            },
                            "snyk": {
                                "skillFolderHash": "ghi789",
                                "result": {
                                    "overall_risk_level": "LOW",
                                    "issues": [],
                                },
                            },
                        }
                    ],
                    "total": 3,
                    "hasMore": False,
                    "page": 2,
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    config = PublicApiConfig(
        skills_sh_audits_url="https://example.test/audits",
        skills_sh_max_pages=1,
    )
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        batches = await fetch_public_api_batches(config, client=client)

    assert len(batches[0].skills) == 2
    assert [skill.name for skill in batches[0].skills] == [
        "vercel-labs/skills/find-skills",
        "vercel-labs/skills/second-skill",
    ]


@pytest.mark.asyncio
async def test_load_recent_clawhub_detail_cache_returns_latest_name_mapping() -> None:
    conn = FakeConnection(
        rows=[
            {"name": "cached-skill", "developer_github": "octocat"},
            {"name": "uncached-skill", "developer_github": None},
        ]
    )

    cache = await load_recent_clawhub_detail_cache(conn, freshness_hours=24)

    assert cache == {"cached-skill": "octocat", "uncached-skill": None}
    sql, args = conn.executed[0]
    assert "registry = 'clawhub'" in sql
    assert "updated_at >= NOW() - ($1 * INTERVAL '1 hour')" in sql
    assert args == (24,)


@pytest.mark.asyncio
async def test_load_clawhub_owner_cache_returns_all_cached_mappings() -> None:
    conn = FakeConnection(
        rows=[
            {"skill_slug": "cached-skill", "developer_github": "octocat"},
            {"skill_slug": "uncached-skill", "developer_github": None},
        ]
    )

    cache = await load_clawhub_owner_cache(conn)

    assert cache == {"cached-skill": "octocat", "uncached-skill": None}
    sql, args = conn.executed[0]
    assert "FROM clawhub_skill_owners" in sql
    assert args == ()


@pytest.mark.asyncio
async def test_load_clawhub_owner_enrichment_candidates_prefers_popular_unmapped_skills() -> None:
    conn = FakeConnection(
        rows=[
            {
                "id": "clawhub:hot-skill@1.0.0",
                "skill_slug": "hot-skill",
                "developer_github": None,
                "github_owner_type": None,
                "dev_github_account_age_days": None,
                "dev_github_public_repos": None,
                "installs_current": 3200,
                "installs_all_time": 4000,
                "downloads": 200000,
                "popularity_stars": 1200,
            }
        ]
    )

    candidates = await load_clawhub_owner_enrichment_candidates(conn, limit=25)

    assert candidates[0].skill_slug == "hot-skill"
    sql, args = conn.executed[0]
    assert "JOIN skill_popularity_metrics AS popularity" in sql
    assert "LEFT JOIN clawhub_skill_owners AS owners" in sql
    assert "owners.skill_slug IS NULL" in sql
    assert args == (25,)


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
        if request.url.path == "/audits":
            return httpx.Response(
                200,
                text=_skills_sh_audits_html(
                    {
                        "initialRows": [
                            {
                                "rank": 1,
                                "source": "vercel-labs/skills",
                                "skillId": "find-skills",
                                "name": "find-skills",
                                "agentTrustHub": {
                                    "skillFolderHash": "abc123",
                                    "result": {
                                        "overall_risk_level": "SAFE",
                                        "gemini_analysis": {
                                            "summary": "safe",
                                            "categories": ["SAFE"],
                                        },
                                    },
                                },
                                "socket": {
                                    "skillFolderHash": "abc123",
                                    "result": {"alertCount": 0, "alerts": []},
                                },
                                "snyk": {
                                    "skillFolderHash": "abc123",
                                    "result": {
                                        "overall_risk_level": "LOW",
                                        "issues": [],
                                    },
                                },
                            }
                        ],
                        "totalRows": 2,
                    }
                ),
            )
        if request.url.path == "/api/audits/1":
            return httpx.Response(
                200,
                json={
                    "skills": [
                        {
                            "rank": 51,
                            "source": "vercel-labs/agent-skills",
                            "skillId": "vercel-react-best-practices",
                            "name": "vercel-react-best-practices",
                            "agentTrustHub": {
                                "skillFolderHash": "def456",
                                "result": {
                                    "overall_risk_level": "SAFE",
                                    "gemini_analysis": {
                                        "summary": "safe",
                                        "categories": ["SAFE"],
                                    },
                                },
                            },
                            "socket": {
                                "skillFolderHash": "def456",
                                "result": {"alertCount": 0, "alerts": []},
                            },
                            "snyk": {
                                "skillFolderHash": "def456",
                                "result": {"overall_risk_level": "LOW", "issues": []},
                            },
                        }
                    ],
                    "total": 2,
                    "hasMore": False,
                    "page": 1,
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
        skills_sh_audits_url="https://example.test/audits",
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
        DataSourceStatus.AVAILABLE,
    ]
    assert checks[0].skills_covered == 1
    assert checks[1].skills_covered == 2
    assert "2 total reported" in (checks[1].notes or "")
    assert "remaining=4999" in (checks[2].notes or "")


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
async def test_ingest_public_api_sources_loads_clawhub_owner_cache(monkeypatch) -> None:
    conn = FakeConnection()
    config = PublicApiConfig(
        clawhub_url="https://example.test/clawhub",
    )
    captured: dict[str, object] = {}

    async def fake_load_owner_cache(_conn) -> dict[str, str | None]:
        return {"cached-skill": "octocat"}

    async def fake_fetch_outcomes(
        _config,
        *,
        client=None,
        clawhub_detail_cache=None,
    ):
        captured["clawhub_detail_cache"] = clawhub_detail_cache
        return []

    monkeypatch.setattr(
        "agent_rep.ingest.service.load_clawhub_owner_cache",
        fake_load_owner_cache,
    )
    monkeypatch.setattr(
        "agent_rep.ingest.service.fetch_public_api_outcomes",
        fake_fetch_outcomes,
    )

    with pytest.raises(ValueError, match="at least one API source must be configured"):
        await ingest_public_api_sources(conn, config)

    assert captured == {
        "clawhub_detail_cache": {"cached-skill": "octocat"},
    }


@pytest.mark.asyncio
async def test_enhance_clawhub_owners_fetches_and_applies_owner_cache() -> None:
    conn = FakeConnection(
        rows=[
            {
                "id": "clawhub:hot-skill@1.0.0",
                "skill_slug": "hot-skill",
                "installs_current": 3200,
                "installs_all_time": 4000,
                "downloads": 200000,
                "popularity_stars": 1200,
                "developer_github": None,
                "github_owner_type": None,
                "dev_github_account_age_days": None,
                "dev_github_public_repos": None,
            }
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/v1/skills/hot-skill":
            return httpx.Response(
                200,
                json={
                    "skill": {"slug": "hot-skill"},
                    "owner": {
                        "handle": "octocat",
                        "displayName": "Octo Cat",
                        "image": "https://example.test/octo.png",
                    },
                },
            )
        raise AssertionError(f"Unexpected request: {request.method} {request.url}")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        result = await enhance_clawhub_owners(
            conn,
            clawhub_url="https://example.test/clawhub?limit=200",
            top_n=25,
            client=client,
        )

    assert result.candidates_selected == 1
    assert result.owners_cached == 1
    assert result.owners_applied == 1
    assert any("INSERT INTO clawhub_skill_owners" in sql for sql, _ in conn.executed)
    assert any(
        "UPDATE skills" in sql and "registry = 'clawhub'" in sql
        for sql, _ in conn.executed
    )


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
