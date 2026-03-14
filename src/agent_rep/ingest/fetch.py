"""Load public-source payloads from local files or HTTP endpoints."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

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
from agent_rep.models import RiskLayer

JsonPayload = dict[str, Any] | list[dict[str, Any]]


@dataclass(frozen=True)
class PublicIngestLocations:
    """Optional JSON sources for the Week 1 public-data ingest."""

    koi: str | None = None
    clawhub: str | None = None
    skills_sh_audits: str | None = None
    skills_sh_snyk: str | None = None
    skills_sh_socket: str | None = None
    skills_sh_gen: str | None = None
    clawsecure: str | None = None
    aguara: str | None = None
    github_profiles: str | None = None

    def configured(self) -> dict[str, str]:
        """Return the non-empty source locations."""
        return {
            key: value
            for key, value in self.__dict__.items()
            if value is not None
        }


def _is_http_location(location: str) -> bool:
    return location.startswith("http://") or location.startswith("https://")


async def load_json_document(
    location: str,
    *,
    client: httpx.AsyncClient | None = None,
) -> JsonPayload:
    """Load a JSON payload from disk or an HTTP endpoint."""
    if _is_http_location(location):
        if client is not None:
            response = await client.get(location)
            response.raise_for_status()
            return response.json()

        async with httpx.AsyncClient(timeout=30.0) as transient_client:
            response = await transient_client.get(location)
            response.raise_for_status()
            return response.json()

    return json.loads(Path(location).read_text())


async def load_text_document(
    location: str,
    *,
    client: httpx.AsyncClient | None = None,
) -> str:
    """Load a text document from disk or an HTTP endpoint."""
    if _is_http_location(location):
        if client is not None:
            response = await client.get(location)
            response.raise_for_status()
            return response.text

        async with httpx.AsyncClient(timeout=30.0) as transient_client:
            response = await transient_client.get(location)
            response.raise_for_status()
            return response.text

    return Path(location).read_text()


def _normalize_github_profiles(payload: JsonPayload) -> dict[str, dict[str, Any]]:
    if isinstance(payload, dict) and "profiles" in payload:
        profiles = payload["profiles"]
        if isinstance(profiles, dict):
            return profiles

    if isinstance(payload, dict):
        return payload

    raise ValueError("GitHub profile payload must be an object keyed by login")


async def load_public_batches(
    locations: PublicIngestLocations,
    *,
    client: httpx.AsyncClient | None = None,
) -> list[PublicSourceBatch]:
    """Fetch configured payloads and convert them into normalized batches."""
    configured = locations.configured()
    if not configured:
        return []

    async def _load_batch(source_name: str, location: str) -> PublicSourceBatch:
        if source_name == "skills_sh_audits":
            payload = await load_text_document(location, client=client)
            return build_skills_sh_audits_batch(payload)

        payload = await load_json_document(location, client=client)
        if source_name == "koi":
            return build_koi_batch(payload)
        if source_name == "clawhub":
            return build_clawhub_batch(payload)
        if source_name == "skills_sh_snyk":
            return build_skills_sh_batch(
                payload,
                scanner_name="skills_sh_snyk",
                layer=RiskLayer.L3_ORCHESTRATION,
            )
        if source_name == "skills_sh_socket":
            return build_skills_sh_batch(
                payload,
                scanner_name="skills_sh_socket",
                layer=RiskLayer.L2_METADATA,
            )
        if source_name == "skills_sh_gen":
            return build_skills_sh_batch(
                payload,
                scanner_name="skills_sh_gen",
                layer=RiskLayer.L3_ORCHESTRATION,
            )
        if source_name == "clawsecure":
            return build_clawsecure_batch(payload)
        if source_name == "aguara":
            return build_aguara_batch(payload)
        if source_name == "github_profiles":
            return build_github_profile_batch(_normalize_github_profiles(payload))
        raise ValueError(f"Unsupported source: {source_name}")

    return await asyncio.gather(
        *[
            _load_batch(source_name, location)
            for source_name, location in configured.items()
        ]
    )
