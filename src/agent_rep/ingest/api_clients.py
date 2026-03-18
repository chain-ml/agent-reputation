"""Source-specific API clients and Day 0 probing helpers."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from itertools import islice
from typing import Any, Protocol
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import httpx

from agent_rep.ingest.base import DataSourceCheck, DataSourceStatus, DataSourceType
from agent_rep.ingest.clawhub import parse_clawhub_owner
from agent_rep.ingest.github_repos import GitHubRepoMetadata, parse_github_repo
from agent_rep.ingest.pipeline import (
    PublicSourceBatch,
    build_aguara_batch,
    build_clawhub_batch,
    build_clawsecure_batch,
    build_github_profile_batch,
    build_koi_batch,
    build_skills_sh_audits_batch,
    build_skills_sh_batch,
)
from agent_rep.ingest.skills_sh import extract_skills_sh_audits_payload
from agent_rep.models import RiskLayer

logger = logging.getLogger(__name__)

BatchBuilder = Callable[[dict[str, Any] | list[dict[str, Any]]], PublicSourceBatch]
TextBatchBuilder = Callable[[str], PublicSourceBatch]


def _env_int(name: str) -> int | None:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except ValueError as exc:
        raise ValueError(f"Environment variable {name} must be an integer, got {raw!r}") from exc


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
    clawhub_max_pages: int | None = None
    clawhub_max_skills: int | None = None
    clawhub_detail_freshness_hours: int | None = None
    clawhub_detail_max_skills: int | None = None
    clawhub_detail_concurrency: int | None = None
    skills_sh_audits_url: str | None = None
    skills_sh_max_pages: int | None = None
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
            clawhub_max_pages=_env_int("CLAWHUB_MAX_PAGES"),
            clawhub_max_skills=_env_int("CLAWHUB_MAX_SKILLS"),
            clawhub_detail_freshness_hours=_env_int("CLAWHUB_DETAIL_FRESHNESS_HOURS"),
            clawhub_detail_max_skills=_env_int("CLAWHUB_DETAIL_MAX_SKILLS"),
            clawhub_detail_concurrency=_env_int("CLAWHUB_DETAIL_CONCURRENCY"),
            skills_sh_audits_url=os.environ.get("SKILLS_SH_AUDITS_URL"),
            skills_sh_max_pages=_env_int("SKILLS_SH_MAX_PAGES"),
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
                "skills_sh_audits": self.skills_sh_audits_url,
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


class TextApiSourceClient:
    """Simple GET-based client for sources that return HTML or text documents."""

    def __init__(
        self,
        *,
        source_id: str,
        url: str,
        batch_builder: TextBatchBuilder,
        token: str | None = None,
        source_type: DataSourceType = DataSourceType.SCRAPE,
    ) -> None:
        self.source_id = source_id
        self.url = url
        self.batch_builder = batch_builder
        self.token = token
        self.source_type = source_type

    async def fetch_batch(self, client: httpx.AsyncClient) -> PublicSourceBatch:
        response = await client.get(self.url, headers=_auth_headers(self.token))
        response.raise_for_status()
        return self.batch_builder(response.text)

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

        batch = self.batch_builder(response.text)
        return DataSourceCheck(
            source_id=self.source_id,
            source_type=self.source_type,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(batch.skills) or len(batch.scans),
            notes=batch.source_check.notes,
        )


class SkillsShAuditsClient:
    """Client for the public skills.sh audits page plus its pagination API."""

    source_id = "skills_sh_audits"
    source_type = DataSourceType.SCRAPE
    page_size = 50

    def __init__(
        self,
        *,
        url: str,
        token: str | None = None,
        max_pages: int | None = None,
    ) -> None:
        self.url = url
        self.token = token
        self.max_pages = max_pages

    def _page_api_url(self, page: int) -> str:
        return urljoin(self.url, f"/api/audits/{page}")

    async def _fetch_snapshot(self, client: httpx.AsyncClient) -> dict[str, Any]:
        response = await client.get(self.url, headers=_auth_headers(self.token))
        response.raise_for_status()
        return extract_skills_sh_audits_payload(response.text)

    async def fetch_batch(self, client: httpx.AsyncClient) -> PublicSourceBatch:
        snapshot = await self._fetch_snapshot(client)
        rows = list(snapshot.get("initialRows", []))
        total_rows = int(snapshot.get("totalRows", len(rows)))
        page = 1
        has_more = len(rows) < total_rows
        logger.info(
            "skills.sh audits: loaded %s/%s rows from initial page",
            len(rows),
            total_rows,
        )

        while has_more:
            if self.max_pages is not None and page > self.max_pages:
                logger.info(
                    "skills.sh audits: stopping early at configured max pages=%s",
                    self.max_pages,
                )
                break
            response = await client.get(
                self._page_api_url(page),
                headers=_auth_headers(self.token),
            )
            response.raise_for_status()
            payload = response.json()
            rows.extend(payload.get("skills", []))
            total_rows = int(payload.get("total", total_rows))
            has_more = bool(payload.get("hasMore"))
            logger.info(
                "skills.sh audits: loaded page %s, %s/%s rows accumulated",
                page,
                len(rows),
                total_rows,
            )
            page += 1

        return build_skills_sh_audits_batch(
            {"initialRows": rows, "totalRows": total_rows},
            source_id=self.source_id,
        )

    async def probe(self, client: httpx.AsyncClient) -> DataSourceCheck:
        try:
            snapshot = await self._fetch_snapshot(client)
        except httpx.HTTPError as exc:
            return DataSourceCheck(
                source_id=self.source_id,
                source_type=self.source_type,
                status=DataSourceStatus.UNAVAILABLE,
                notes=str(exc),
            )

        initial_rows = snapshot.get("initialRows", [])
        total_rows = int(snapshot.get("totalRows", len(initial_rows)))
        return DataSourceCheck(
            source_id=self.source_id,
            source_type=self.source_type,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=total_rows,
            notes=(
                "skills.sh audits page "
                f"({len(initial_rows)} initial rows, {total_rows} total reported)"
            ),
        )


class ClawHubClient:
    """Client for ClawHub listing plus per-skill detail enrichment."""

    source_id = "clawhub_metadata"
    source_type = DataSourceType.SCRAPE
    convex_listing_url = "https://wry-manatee-359.convex.cloud/api/query"
    convex_listing_path = "skills:listPublicPageV4"
    detail_concurrency = 2
    detail_retries = 3
    detail_retry_backoff_seconds = 1.0

    def __init__(
        self,
        *,
        url: str,
        token: str | None = None,
        max_pages: int | None = None,
        max_skills: int | None = None,
        detail_cache: dict[str, str | None] | None = None,
        detail_max_skills: int | None = None,
        detail_concurrency: int | None = None,
    ) -> None:
        self.url = url
        self.token = token
        self.max_pages = max_pages
        self.max_skills = max_skills
        self.detail_cache = detail_cache or {}
        self.detail_max_skills = detail_max_skills
        if detail_concurrency is not None:
            self.detail_concurrency = detail_concurrency
        parsed = urlparse(url)
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        self._base_parsed_url = parsed
        self._use_convex_listing = parsed.netloc == "clawhub.ai"

    def _detail_url(self, slug: str) -> str:
        return urljoin(self.origin, f"/api/v1/skills/{slug}")

    def _listing_url(self, cursor: str | None = None) -> str:
        query = dict(parse_qsl(self._base_parsed_url.query, keep_blank_values=True))
        if cursor:
            query["cursor"] = cursor
        else:
            query.pop("cursor", None)
        return urlunparse(
            self._base_parsed_url._replace(query=urlencode(query))
        )

    def _convex_listing_payload(self, cursor: str | None = None) -> dict[str, Any]:
        query = dict(parse_qsl(self._base_parsed_url.query, keep_blank_values=True))
        limit = int(query.get("limit", "200"))
        sort = query.get("sort", "downloads")
        direction = query.get("dir", "desc")
        args: dict[str, Any] = {
            "numItems": limit,
            "sort": sort,
            "dir": direction,
            "highlightedOnly": False,
            "nonSuspiciousOnly": False,
        }
        if cursor:
            args["cursor"] = cursor
        return {
            "path": self.convex_listing_path,
            "format": "convex_encoded_json",
            "args": [args],
        }

    @staticmethod
    def _normalize_convex_listing_item(item: dict[str, Any]) -> dict[str, Any]:
        skill = dict(item.get("skill") or {})
        latest_version = item.get("latestVersion")
        if latest_version is not None:
            skill["latestVersion"] = latest_version
        owner_handle = item.get("ownerHandle")
        if owner_handle:
            skill["owner"] = {"handle": owner_handle}
        return skill

    async def _fetch_listing_page(
        self,
        client: httpx.AsyncClient,
        *,
        cursor: str | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        if self._use_convex_listing:
            response = await client.post(
                self.convex_listing_url,
                headers={"Content-Type": "application/json"},
                json=self._convex_listing_payload(cursor),
            )
            response.raise_for_status()
            payload = response.json()
            value = payload.get("value") if isinstance(payload, dict) else None
            if not isinstance(value, dict):
                raise ValueError("Unsupported ClawHub Convex listing payload")
            page = value.get("page") or []
            if not isinstance(page, list):
                raise ValueError("Unsupported ClawHub Convex listing page payload")
            items = [
                self._normalize_convex_listing_item(item)
                for item in page
                if isinstance(item, dict)
            ]
            next_cursor = value.get("nextCursor")
            has_more = bool(value.get("hasMore"))
            return items, str(next_cursor) if has_more and next_cursor else None

        response = await client.get(
            self._listing_url(cursor),
            headers=_auth_headers(self.token),
        )
        response.raise_for_status()
        payload = response.json()
        if isinstance(payload, dict):
            items = list(
                payload.get("items")
                or payload.get("skills")
                or payload.get("results")
                or []
            )
            next_cursor = payload.get("nextCursor")
            return items, str(next_cursor) if next_cursor else None
        if isinstance(payload, list):
            return payload, None
        raise ValueError("Unsupported ClawHub listing payload")

    async def _fetch_listing(self, client: httpx.AsyncClient) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        cursor: str | None = None
        page = 1
        while True:
            if self.max_pages is not None and page > self.max_pages:
                logger.info(
                    "ClawHub listing: stopping early at configured max pages=%s",
                    self.max_pages,
                )
                break
            page_items, cursor = await self._fetch_listing_page(client, cursor=cursor)
            if self.max_skills is not None:
                remaining = self.max_skills - len(items)
                if remaining <= 0:
                    break
                page_items = page_items[:remaining]
            items.extend(page_items)
            logger.info(
                "ClawHub listing: loaded page %s, %s skills accumulated",
                page,
                len(items),
            )
            if not cursor or (
                self.max_skills is not None and len(items) >= self.max_skills
            ):
                break
            page += 1
        return items

    async def _fetch_detail(
        self,
        client: httpx.AsyncClient,
        item: dict[str, Any],
    ) -> dict[str, Any]:
        slug = item.get("slug") or item.get("name")
        if not slug:
            return item
        detail_url = self._detail_url(str(slug))
        for attempt in range(1, self.detail_retries + 1):
            try:
                response = await client.get(
                    detail_url,
                    headers=_auth_headers(self.token),
                )
                response.raise_for_status()
                detail = response.json()
                if isinstance(detail, dict):
                    merged = dict(item)
                    merged.update(detail)
                    return merged
                return item
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 429 or attempt == self.detail_retries:
                    logger.warning(
                        "ClawHub detail failed for %s after %s attempt(s): %s",
                        slug,
                        attempt,
                        exc,
                    )
                    return item
                retry_after = exc.response.headers.get("Retry-After")
                if retry_after:
                    try:
                        delay = float(retry_after)
                    except ValueError:
                        delay = self.detail_retry_backoff_seconds * attempt
                else:
                    delay = self.detail_retry_backoff_seconds * attempt
                logger.info(
                    "ClawHub detail rate limited for %s; retry %s/%s in %.1fs",
                    slug,
                    attempt,
                    self.detail_retries,
                    delay,
                )
                await asyncio.sleep(delay)
            except httpx.HTTPError as exc:
                logger.warning("ClawHub detail failed for %s: %s", slug, exc)
                return item
        return item

    def _apply_cached_detail(self, item: dict[str, Any]) -> dict[str, Any] | None:
        slug = item.get("slug") or item.get("name")
        if not slug:
            return None
        slug = str(slug)
        if slug not in self.detail_cache:
            return None

        cached_handle = self.detail_cache[slug]
        merged = dict(item)
        if cached_handle:
            owner = dict(merged.get("owner") or {})
            owner["handle"] = cached_handle
            merged["owner"] = owner
        return merged

    async def _fetch_enriched_listing(
        self,
        client: httpx.AsyncClient,
    ) -> list[dict[str, Any]]:
        items = await self._fetch_listing(client)
        if not items:
            return []
        cached_count = sum(
            1
            for item in items
            if (item.get("slug") or item.get("name"))
            and str(item.get("slug") or item.get("name")) in self.detail_cache
        )
        if cached_count:
            logger.info(
                "ClawHub detail enrichment: reusing fresh cache for %s/%s skills",
                cached_count,
                len(items),
            )
        if self.detail_max_skills is not None:
            logger.info(
                "ClawHub detail enrichment: limiting uncached detail fetches to %s skills",
                self.detail_max_skills,
            )
        semaphore = asyncio.Semaphore(self.detail_concurrency)
        budget_lock = asyncio.Lock()
        uncached_detail_budget = self.detail_max_skills

        async def _fetch_with_limit(index: int, item: dict[str, Any]) -> dict[str, Any]:
            nonlocal uncached_detail_budget
            cached = self._apply_cached_detail(item)
            if cached is not None:
                enriched = cached
            else:
                should_fetch = True
                if uncached_detail_budget is not None:
                    async with budget_lock:
                        if uncached_detail_budget <= 0:
                            should_fetch = False
                        else:
                            uncached_detail_budget -= 1
                if not should_fetch:
                    enriched = item
                else:
                    async with semaphore:
                        enriched = await self._fetch_detail(client, item)
            if (index + 1) % 25 == 0 or index + 1 == len(items):
                logger.info(
                    "ClawHub detail enrichment: %s/%s skills completed",
                    index + 1,
                    len(items),
                )
            return enriched

        return await asyncio.gather(
            *[_fetch_with_limit(index, item) for index, item in enumerate(items)]
        )

    async def fetch_batch(self, client: httpx.AsyncClient) -> PublicSourceBatch:
        items = await self._fetch_enriched_listing(client)
        logger.info("ClawHub detail enrichment: finished %s skills", len(items))
        return build_clawhub_batch(items)

    async def probe(self, client: httpx.AsyncClient) -> DataSourceCheck:
        try:
            first_page_items, next_cursor = await self._fetch_listing_page(client)
        except httpx.HTTPError as exc:
            return DataSourceCheck(
                source_id=self.source_id,
                source_type=self.source_type,
                status=DataSourceStatus.UNAVAILABLE,
                notes=str(exc),
            )

        return DataSourceCheck(
            source_id=self.source_id,
            source_type=self.source_type,
            status=DataSourceStatus.AVAILABLE,
            skills_covered=len(first_page_items),
            notes=(
                "ClawHub metadata listing with detail enrichment"
                + ("; cursor pagination available" if next_cursor else "")
            ),
        )


class ClawHubOwnerClient:
    """On-demand client for cached ClawHub owner enrichment."""

    retries = 3
    retry_backoff_seconds = 1.0

    def __init__(
        self,
        *,
        base_url: str,
        token: str | None = None,
        slugs: tuple[str, ...],
        concurrency: int = 2,
    ) -> None:
        parsed = urlparse(base_url)
        self.origin = f"{parsed.scheme}://{parsed.netloc}"
        self.token = token
        self.slugs = slugs
        self.concurrency = concurrency

    def _detail_url(self, slug: str) -> str:
        return urljoin(self.origin, f"/api/v1/skills/{slug}")

    async def _fetch_one(
        self,
        client: httpx.AsyncClient,
        slug: str,
    ) -> dict[str, Any] | None:
        detail_url = self._detail_url(slug)
        for attempt in range(1, self.retries + 1):
            try:
                response = await client.get(detail_url, headers=_auth_headers(self.token))
                response.raise_for_status()
                payload = response.json()
                if isinstance(payload, dict):
                    return payload
                return None
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 429 or attempt == self.retries:
                    logger.warning(
                        "ClawHub owner fetch failed for %s after %s attempt(s): %s",
                        slug,
                        attempt,
                        exc,
                    )
                    return None
                retry_after = exc.response.headers.get("Retry-After")
                if retry_after:
                    try:
                        delay = float(retry_after)
                    except ValueError:
                        delay = self.retry_backoff_seconds * attempt
                else:
                    delay = self.retry_backoff_seconds * attempt
                logger.info(
                    "ClawHub owner fetch rate limited for %s; retry %s/%s in %.1fs",
                    slug,
                    attempt,
                    self.retries,
                    delay,
                )
                await asyncio.sleep(delay)
            except httpx.HTTPError as exc:
                logger.warning("ClawHub owner fetch failed for %s: %s", slug, exc)
                return None
        return None

    async def fetch_owner_records(self, client: httpx.AsyncClient) -> list[tuple[str, Any]]:
        semaphore = asyncio.Semaphore(self.concurrency)

        async def _fetch(index: int, slug: str) -> tuple[str, Any] | None:
            async with semaphore:
                payload = await self._fetch_one(client, slug)
            if (index + 1) % 25 == 0 or index + 1 == len(self.slugs):
                logger.info(
                    "ClawHub owner enrichment: %s/%s skills completed",
                    index + 1,
                    len(self.slugs),
                )
            if payload is None:
                return None
            return slug, parse_clawhub_owner(payload)

        results = await asyncio.gather(
            *[_fetch(index, slug) for index, slug in enumerate(self.slugs)]
        )
        return [result for result in results if result is not None]


class GitHubProfilesClient:
    """GitHub GraphQL client for developer profile enrichment."""

    source_id = "github_profiles"
    batch_size = 20
    retries = 3
    retry_backoff_seconds = 1.0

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

    def _build_profiles_query(self, logins: tuple[str, ...]) -> str:
        aliases = []
        for index, login in enumerate(logins):
            aliases.extend(
                [
                    "\n".join(
                        [
                            f'user_{index}: user(login: {json.dumps(login)}) {{',
                            "  __typename",
                            "  login",
                            "  createdAt",
                            "  repositories(privacy: PUBLIC) { totalCount }",
                            "  contributionsCollection {",
                            "    contributionCalendar { totalContributions }",
                            "  }",
                            "}",
                        ]
                    ),
                    "\n".join(
                        [
                            f'org_{index}: organization(login: {json.dumps(login)}) {{',
                            "  __typename",
                            "  login",
                            "  createdAt",
                            "  repositories(privacy: PUBLIC) { totalCount }",
                            "  membersWithRole(first: 1) { totalCount }",
                            "}",
                        ]
                    ),
                ]
            )
        return f"query Week1Profiles {{{''.join(aliases)} }}"

    def _iter_login_batches(self) -> list[tuple[str, ...]]:
        iterator = iter(self.logins)
        batches: list[tuple[str, ...]] = []
        while chunk := tuple(islice(iterator, self.batch_size)):
            batches.append(chunk)
        return batches

    @staticmethod
    def _is_benign_resolution_error(message: str) -> bool:
        return message.startswith("Could not resolve to a User") or message.startswith(
            "Could not resolve to an Organization"
        )

    async def _fetch_profiles_batch(
        self,
        client: httpx.AsyncClient,
        logins: tuple[str, ...],
    ) -> dict[str, Any]:
        for attempt in range(1, self.retries + 1):
            response = await client.post(
                self.graphql_url,
                headers=self._headers(),
                json={"query": self._build_profiles_query(logins)},
            )
            try:
                response.raise_for_status()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status not in {502, 503, 504} or attempt == self.retries:
                    raise
                retry_after = exc.response.headers.get("Retry-After")
                if retry_after:
                    try:
                        delay = float(retry_after)
                    except ValueError:
                        delay = self.retry_backoff_seconds * attempt
                else:
                    delay = self.retry_backoff_seconds * attempt
                logger.info(
                    "GitHub profiles batch failed with HTTP %s; retry %s/%s in %.1fs",
                    status,
                    attempt,
                    self.retries,
                    delay,
                )
                await asyncio.sleep(delay)
                continue
            payload = response.json()
            errors = payload.get("errors") or []
            if errors:
                messages = [
                    error.get("message", "unknown GraphQL error")
                    for error in errors
                ]
                non_benign = [
                    message
                    for message in messages
                    if not self._is_benign_resolution_error(message)
                ]
                if not payload.get("data") and non_benign:
                    raise ValueError(
                        "GitHub GraphQL returned no data: " + "; ".join(non_benign)
                    )
                if payload.get("data") and non_benign:
                    logger.warning(
                        "GitHub GraphQL returned partial errors: %s",
                        "; ".join(non_benign),
                    )
            return payload
        raise RuntimeError("unreachable")

    async def fetch_batch(self, client: httpx.AsyncClient) -> PublicSourceBatch:
        if not self.token:
            raise ValueError("github_token is required to fetch GitHub profiles")
        if not self.logins:
            raise ValueError("github_logins is required to fetch GitHub profiles")

        profile_payloads: dict[str, dict[str, Any]] = {}
        login_batches = self._iter_login_batches()
        failures: list[str] = []
        for batch_index, login_batch in enumerate(login_batches, start=1):
            try:
                payload = await self._fetch_profiles_batch(client, login_batch)
            except Exception as exc:
                failures.append(
                    f"batch {batch_index}/{len(login_batches)} ({len(login_batch)} logins): {exc}"
                )
                logger.warning("GitHub profiles batch failed: %s", failures[-1])
                continue
            data = payload.get("data", {})
            profile_payloads.update(
                {
                    login: {
                        "data": {
                            "user": data.get(f"user_{index}"),
                            "organization": data.get(f"org_{index}"),
                        }
                    }
                    for index, login in enumerate(login_batch)
                    if (
                        data.get(f"user_{index}") is not None
                        or data.get(f"org_{index}") is not None
                    )
                }
            )
            if len(login_batches) > 1:
                logger.info(
                    "GitHub profiles: fetched batch %s/%s (%s logins)",
                    batch_index,
                    len(login_batches),
                    len(login_batch),
                )
        if not profile_payloads and failures:
            raise ValueError("; ".join(failures))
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


class GitHubReposClient:
    """GitHub REST client for repository-level credibility metadata."""

    source_id = "github_repos"
    concurrency = 5
    retries = 3
    retry_backoff_seconds = 1.0

    def __init__(
        self,
        *,
        token: str | None,
        repo_full_names: tuple[str, ...],
    ) -> None:
        self.token = token
        self.repo_full_names = repo_full_names

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/vnd.github+json"}
        headers.update(_auth_headers(self.token))
        return headers

    async def _fetch_repo(
        self,
        client: httpx.AsyncClient,
        repo_full_name: str,
    ) -> GitHubRepoMetadata:
        url = f"https://api.github.com/repos/{repo_full_name}"
        for attempt in range(1, self.retries + 1):
            response = await client.get(
                url,
                headers=self._headers(),
                follow_redirects=True,
            )
            try:
                response.raise_for_status()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status not in {502, 503, 504} or attempt == self.retries:
                    raise
                delay = self.retry_backoff_seconds * attempt
                logger.info(
                    "GitHub repo %s failed with HTTP %s; retry %s/%s in %.1fs",
                    repo_full_name,
                    status,
                    attempt,
                    self.retries,
                    delay,
                )
                await asyncio.sleep(delay)
                continue
            return parse_github_repo(response.json())
        raise RuntimeError("unreachable")

    async def fetch_repos(
        self,
        client: httpx.AsyncClient,
    ) -> list[GitHubRepoMetadata]:
        if not self.token:
            raise ValueError("github_token is required to fetch GitHub repositories")
        if not self.repo_full_names:
            return []

        semaphore = asyncio.Semaphore(self.concurrency)
        repos: list[GitHubRepoMetadata] = []

        async def _fetch_one(index: int, repo_full_name: str) -> GitHubRepoMetadata | None:
            async with semaphore:
                try:
                    repo = await self._fetch_repo(client, repo_full_name)
                except Exception as exc:
                    logger.warning("GitHub repo fetch failed for %s: %s", repo_full_name, exc)
                    return None
                if (index + 1) % 25 == 0 or index + 1 == len(self.repo_full_names):
                    logger.info(
                        "GitHub repos: fetched %s/%s repositories",
                        index + 1,
                        len(self.repo_full_names),
                    )
                return repo

        results = await asyncio.gather(
            *[
                _fetch_one(index, repo_full_name)
                for index, repo_full_name in enumerate(self.repo_full_names)
            ]
        )
        for repo in results:
            if repo is not None:
                repos.append(repo)
        return repos


def build_public_api_clients(
    config: PublicApiConfig,
    *,
    clawhub_detail_cache: dict[str, str | None] | None = None,
) -> list[SourceClient]:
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
            ClawHubClient(
                url=config.clawhub_url,
                token=config.clawhub_token,
                max_pages=config.clawhub_max_pages,
                max_skills=config.clawhub_max_skills,
                detail_cache=clawhub_detail_cache,
                detail_max_skills=config.clawhub_detail_max_skills,
                detail_concurrency=config.clawhub_detail_concurrency,
            )
        )
    if config.skills_sh_audits_url:
        clients.append(
            SkillsShAuditsClient(
                url=config.skills_sh_audits_url,
                token=config.skills_sh_token,
                max_pages=config.skills_sh_max_pages,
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
    if config.github_graphql_url and config.github_token and config.github_logins:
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
    clawhub_detail_cache: dict[str, str | None] | None = None,
) -> list[SourceBatchOutcome]:
    """Fetch source batches concurrently while isolating per-source failures."""
    source_clients = build_public_api_clients(
        config,
        clawhub_detail_cache=clawhub_detail_cache,
    )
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
    clawhub_detail_cache: dict[str, str | None] | None = None,
) -> list[PublicSourceBatch]:
    """Fetch normalized batches from configured public APIs."""
    outcomes = await fetch_public_api_outcomes(
        config,
        client=client,
        clawhub_detail_cache=clawhub_detail_cache,
    )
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
