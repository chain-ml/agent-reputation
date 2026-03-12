"""Normalization helpers for npm advisory metadata."""

from __future__ import annotations


def parse_npm_package_metadata(payload: dict) -> dict[str, int | bool | list[str]]:
    """Extract a small set of package metadata features for analysis."""
    maintainers = payload.get("maintainers", [])
    return {
        "maintainer_count": len(maintainers),
        "deprecated": bool(payload.get("deprecated")),
        "versions_published": len(payload.get("versions", {})),
        "dist_tags": sorted(payload.get("dist-tags", {}).keys()),
    }
