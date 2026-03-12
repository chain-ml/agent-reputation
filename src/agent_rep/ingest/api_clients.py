"""Source-specific API clients and Day 0 probing helpers."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from agent_rep.ingest.base import DataSourceCheck, DataSourceStatus, DataSourceType
from agent_rep.ingest.pipeline import (
    PublicSourceBatch,
    build_aguara_batch,
    build_clawhub_batch,
    build_clawsecure_batch,
    build_github_profile_batch,
    build_koi_batch,
    build_skills_sh_batch,
)
from agent_rep.models import RiskLayer

logger = logging.getLogger(__name__)

BatchBuilder = Callable[[dict[str, Any] | list[dict[str, Any]]], PublicSourceBatch]


class SourceClient(Protocol):
    """Shared interface for API-backed source clients."""

    source_id: str

    async def fetch_batch(self, client: httpx.AsyncClient) -> PublicSourceBatch: ...

    async def probe(self, client: httpx.AsyncClient) -> DataSourceCheck: ...


@dataclass(frozen=True)
class SourceBatchOutcome:
    """Per-source fetch result used to isolate ingest failures."""

    source_id: str
    batch: PublicSourceBatch | None = None
    error: DataSourceCheck | None = None


@dataclass(frozen=True)
class PublicApiConfig:
    """API configuration for the Week 1 public data sources."""

    koi_url: str | None = None
    koi_token: str | None = None
    clawhub_url: str | None = None
    clawhub_token: str | None = None
    skills_sh_snyk_url: str | None = None
    skills_sh_socket_url: str | None = None
    skills_sh_gen_url: str | None = None
    skills_sh_token: str | None = None
    clawsecure_url: str | None = None
    clawsecure_token: str | None = None
    aguara_url: str | None = None
    aguara_token: str | None = None
    github_graphql_url: str | None = "https://api.github.com/graphql"
    github_token: str | None = None
    github_logins: tuple[str, ...] = ()

    @classmethod
    def from_env(cls) -> PublicApiConfig:
        """Build config from environment variables."""
        github_logins = tuple(
            login.strip()
            for login in os.environ.get("AGENT_REP_GITHUB_LOGINS", "").split(",")
            if login.strip()
        )
        return cls(
            koi_url=os.environ.get("KOI_SECURITY_URL"),
            koi_token=os.environ.get("KOI_SECURITY_TOKEN"),
            clawhub_url=os.environ.get("CLAWHUB_URL"),
            clawhub_token=os.environ.get("CLAWHUB_TOKEN"),
            skills_sh_snyk_url=os.environ.get("SKILLS_SH_SNYK_URL"),
            skills_sh_socket_url=os.environ.get("SKILLS_SH_SOCKET_URL"),
            skills_sh_gen_url=os.environ.get("SKILLS_SH_GEN_URL"),
            skills_sh_token=os.environ.get("SKILLS_SH_TOKEN"),
            clawsecure_url=os.environ.get("CLAWSECURE_URL"),
            clawsecure_token=os.environ.get("CLAWSECURE_TOKEN"),
            aguara_url=os.environ.get("AGUARA_URL"),
            aguara_token=os.environ.get("AGUARA_TOKEN"),
            github_graphql_url=os.environ.get(
                "GITHUB_GRAPHQL_URL",
                "https://api.github.com/graphql",
            ),
            github_token=os.environ.get("GITHUB_TOKEN"),
            github_logins=github_logins,
        )

    def configured_sources(self) -> dict[str, str]:
        """Return configured endpoint URLs."""
        return {
            source_id: url
            for source_id, url in {
                "koi_security_clawdex": self.koi_url,
                "clawhub_metadata": self.clawhub_url,
                "skills_sh_snyk": self.skills_sh_snyk_url,
                "skills_sh_socket": self.skills_sh_socket_url,
                "skills_sh_gen": self.skills_sh_gen_url,
                "clawsecure_api": self.clawsecure_url,
                "aguara_watch": self.aguara_url,
                "github_profiles": self.github_graphql_url
                if self.github_token and self.github_logins
                else None,
            }.items()
            if url
        }

    def configured(self) -> dict[str, str]:
        """Backward-compatible alias for configured_sources()."""
        return self.configured_sources()


def _status_from_response(response: httpx.Response) -> DataSourceStatus:
    if response.status_code == 401:
        return DataSourceStatus.AUTH_REQUIRED
    if response.status_code == 429:
        return DataSourceStatus.RATE_LIMITED
    if response.is_success:
        return DataSourceStatus.AVAILABLE
    return DataSourceStatus.UNAVAILABLE


def _auth_headers(token: str | None) -> dict[str, str]:
    if not token:
        return {}
    return {"Authorization": f"Bearer {token}"}


def _status_from_exception(exc: Exception) -> DataSourceStatus:
    if isinstance(exc, httpx.HTTPStatusError):
        return _status_from_response(exc.response)
    return DataSourceStatus.UNAVAILABLE


def _failure_check(
    *,
    source_id: str,
    source_type: DataSourceType,
    exc: Exception,
) -> DataSourceCheck:
    notes = str(exc)
    if isinstance(exc, httpx.HTTPStatusError):
        notes = f"HTTP {exc.response.status_code}"
    return DataSourceCheck(
        source_id=source_id,
        source_type=source_type,
        status=_status_from_exception(exc),
        notes=notes,
    )


class JsonApiSourceClient:
    """Simple GET-based client for sources that return JSON documents."""

    def __init__(
        self,
        *,
        source_id: str,
        url: str,
        batch_builder: BatchBuilder,
        token: str | None = None,
        source_type: DataSourceType = DataSourceType.PUBLIC_API,
    ) -> None:
        self.source_id = source_id
        self.url = url
        self.batch_builder = batch_builder
        self.token = token
        self.source_type = source_type

    async def fetch_batch(self, client: httpx.AsyncClient) -> PublicSourceBatch:
        response = await client.get(self.url, headers=_auth_headers(self.token))
        response.raise_for_status()
        return self.batch_builder(response.json())

    async def probe(self, client: httpx.AsyncClient) -> DataSourceCheck:
        try:
            response = await client.get(self.url, headers=_auth_headers(self.token))
        except httpx.HTTPError as exc:
            return DataSourceCheck(
                source_id=self.source_id,
                source_type=self.source_type,
                status=DataSourceStatus.UNAVAILABLE,
                notes=str(exc),
            )

        status = _status_from_response(response)
        if status is not DataSourceStatus.AVAILABLE:
            return DataSourceCheck(
                source_id=self.source_id,
                source_type=self.source_type,
                status=status,
                notes=f"HTTP {response.status_code}",
            )

        batch = self.batch_builder(response.json())
        return DataSourceCheck(
            source_id=self.source_id,
            source_type=self.source_type,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(batch.skills) or len(batch.scans),
            notes=batch.source_check.notes,
        )


class GitHubProfilesClient:
    """GitHub GraphQL client for developer profile enrichment."""

    source_id = "github_profiles"

    def __init__(
        self,
        *,
        graphql_url: str,
        token: str | None,
        logins: tuple[str, ...],
    ) -> None:
        self.graphql_url = graphql_url
        self.token = token
        self.logins = logins

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        headers.update(_auth_headers(self.token))
        return headers

    def _build_profiles_query(self) -> str:
        aliases = []
        for index, login in enumerate(self.logins):
            aliases.append(
                "\n".join(
                    [
                        f'user_{index}: user(login: {json.dumps(login)}) {{',
                        "  login",
                        "  createdAt",
                        "  repositories(privacy: PUBLIC) { totalCount }",
                        "  contributionsCollection {",
                        "    contributionCalendar { totalContributions }",
                        "  }",
                        "}",
                    ]
                )
            )
        return f"query Week1Profiles {{{''.join(aliases)} }}"

    async def fetch_batch(self, client: httpx.AsyncClient) -> PublicSourceBatch:
        if not self.token:
            raise ValueError("github_token is required to fetch GitHub profiles")
        if not self.logins:
            raise ValueError("github_logins is required to fetch GitHub profiles")

        response = await client.post(
            self.graphql_url,
            headers=self._headers(),
            json={"query": self._build_profiles_query()},
        )
        response.raise_for_status()
        payload = response.json()
        data = payload.get("data", {})
        profile_payloads = {
            login: {"data": {"user": data.get(f"user_{index}")}}
            for index, login in enumerate(self.logins)
            if data.get(f"user_{index}") is not None
        }
        return build_github_profile_batch(profile_payloads)

    async def probe(self, client: httpx.AsyncClient) -> DataSourceCheck:
        if not self.token:
            return DataSourceCheck(
                source_id=self.source_id,
                source_type=DataSourceType.PUBLIC_API,
                status=DataSourceStatus.AUTH_REQUIRED,
                notes="Set GITHUB_TOKEN or pass --github-token",
            )

        response = await client.post(
            self.graphql_url,
            headers=self._headers(),
            json={
                "query": """
                query Day0Probe {
                  viewer { login }
                  rateLimit { remaining resetAt }
                }
                """
            },
        )
        status = _status_from_response(response)
        if status is not DataSourceStatus.AVAILABLE:
            return DataSourceCheck(
                source_id=self.source_id,
                source_type=DataSourceType.PUBLIC_API,
                status=status,
                notes=f"HTTP {response.status_code}",
            )

        payload = response.json().get("data", {})
        rate_limit = payload.get("rateLimit", {})
        notes = f"remaining={rate_limit.get('remaining', 'unknown')}"
        if self.logins:
            notes += f"; logins={len(self.logins)} configured"
        return DataSourceCheck(
            source_id=self.source_id,
            source_type=DataSourceType.PUBLIC_API,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(self.logins),
            notes=notes,
        )


def build_public_api_clients(config: PublicApiConfig) -> list[SourceClient]:
    """Build source clients for all configured URLs."""
    clients: list[SourceClient] = []
    if config.koi_url:
        clients.append(
            JsonApiSourceClient(
                source_id="koi_security_clawdex",
                url=config.koi_url,
                token=config.koi_token,
                batch_builder=build_koi_batch,
            )
        )
    if config.clawhub_url:
        clients.append(
            JsonApiSourceClient(
                source_id="clawhub_metadata",
                url=config.clawhub_url,
                token=config.clawhub_token,
                batch_builder=build_clawhub_batch,
                source_type=DataSourceType.SCRAPE,
            )
        )
    if config.skills_sh_snyk_url:
        clients.append(
            JsonApiSourceClient(
                source_id="skills_sh_snyk",
                url=config.skills_sh_snyk_url,
                token=config.skills_sh_token,
                batch_builder=lambda payload: build_skills_sh_batch(
                    payload,
                    scanner_name="skills_sh_snyk",
                    layer=RiskLayer.L3_ORCHESTRATION,
                ),
            )
        )
    if config.skills_sh_socket_url:
        clients.append(
            JsonApiSourceClient(
                source_id="skills_sh_socket",
                url=config.skills_sh_socket_url,
                token=config.skills_sh_token,
                batch_builder=lambda payload: build_skills_sh_batch(
                    payload,
                    scanner_name="skills_sh_socket",
                    layer=RiskLayer.L2_METADATA,
                ),
            )
        )
    if config.skills_sh_gen_url:
        clients.append(
            JsonApiSourceClient(
                source_id="skills_sh_gen",
                url=config.skills_sh_gen_url,
                token=config.skills_sh_token,
                batch_builder=lambda payload: build_skills_sh_batch(
                    payload,
                    scanner_name="skills_sh_gen",
                    layer=RiskLayer.L3_ORCHESTRATION,
                ),
            )
        )
    if config.clawsecure_url:
        clients.append(
            JsonApiSourceClient(
                source_id="clawsecure_api",
                url=config.clawsecure_url,
                token=config.clawsecure_token,
                batch_builder=build_clawsecure_batch,
            )
        )
    if config.aguara_url:
        clients.append(
            JsonApiSourceClient(
                source_id="aguara_watch",
                url=config.aguara_url,
                token=config.aguara_token,
                batch_builder=build_aguara_batch,
            )
        )
    if config.github_graphql_url and (config.github_token or config.github_logins):
        clients.append(
            GitHubProfilesClient(
                graphql_url=config.github_graphql_url,
                token=config.github_token,
                logins=config.github_logins,
            )
        )
    return clients


async def _fetch_source_batch(
    source_client: SourceClient,
    client: httpx.AsyncClient,
) -> SourceBatchOutcome:
    try:
        return SourceBatchOutcome(
            source_id=source_client.source_id,
            batch=await source_client.fetch_batch(client),
        )
    except Exception as exc:
        logger.warning("Failed to fetch %s: %s", source_client.source_id, exc)
        source_type = getattr(source_client, "source_type", DataSourceType.PUBLIC_API)
        return SourceBatchOutcome(
            source_id=source_client.source_id,
            error=_failure_check(
                source_id=source_client.source_id,
                source_type=source_type,
                exc=exc,
            ),
        )


async def _probe_source(
    source_client: SourceClient,
    client: httpx.AsyncClient,
) -> DataSourceCheck:
    try:
        return await source_client.probe(client)
    except Exception as exc:
        logger.warning("Failed to probe %s: %s", source_client.source_id, exc)
        source_type = getattr(source_client, "source_type", DataSourceType.PUBLIC_API)
        return _failure_check(
            source_id=source_client.source_id,
            source_type=source_type,
            exc=exc,
        )


async def fetch_public_api_outcomes(
    config: PublicApiConfig,
    *,
    client: httpx.AsyncClient | None = None,
) -> list[SourceBatchOutcome]:
    """Fetch source batches concurrently while isolating per-source failures."""
    source_clients = build_public_api_clients(config)
    if not source_clients:
        return []

    async def _run(active_client: httpx.AsyncClient) -> list[SourceBatchOutcome]:
        return await asyncio.gather(
            *[
                _fetch_source_batch(source_client, active_client)
                for source_client in source_clients
            ]
        )

    if client is not None:
        return await _run(client)

    async with httpx.AsyncClient(timeout=30.0) as transient_client:
        return await _run(transient_client)


async def fetch_public_api_batches(
    config: PublicApiConfig,
    *,
    client: httpx.AsyncClient | None = None,
) -> list[PublicSourceBatch]:
    """Fetch normalized batches from configured public APIs."""
    outcomes = await fetch_public_api_outcomes(config, client=client)
    return [outcome.batch for outcome in outcomes if outcome.batch is not None]


async def probe_public_api_sources(
    config: PublicApiConfig,
    *,
    client: httpx.AsyncClient | None = None,
) -> list[DataSourceCheck]:
    """Probe the configured source endpoints and return Day 0 availability records."""
    source_clients = build_public_api_clients(config)
    if not source_clients:
        return []

    async def _run(active_client: httpx.AsyncClient) -> list[DataSourceCheck]:
        return await asyncio.gather(
            *[_probe_source(source_client, active_client) for source_client in source_clients]
        )

    if client is not None:
        return await _run(client)

    async with httpx.AsyncClient(timeout=30.0) as transient_client:
        return await _run(transient_client)
