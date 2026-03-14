"""Parse SKILL.md YAML frontmatter to extract metadata."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

import yaml

logger = logging.getLogger(__name__)


@dataclass
class SkillMetadata:
    name: str | None = None
    version: str | None = None
    description: str | None = None
    author: str | None = None
    mcp_servers: list[str] = field(default_factory=list)
    raw_frontmatter: dict = field(default_factory=dict)


def _parse_frontmatter(text: str) -> dict | None:
    """Extract YAML frontmatter from text between first --- and second ---."""
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        return None

    end_idx = None
    for i, line in enumerate(lines[1:], start=1):
        if line.strip() == "---":
            end_idx = i
            break

    if end_idx is None:
        return None

    yaml_text = "\n".join(lines[1:end_idx])
    try:
        return yaml.safe_load(yaml_text) or {}
    except yaml.YAMLError:
        logger.warning("Failed to parse YAML frontmatter")
        return None


def parse_skill_md(skill_dir: Path) -> SkillMetadata | None:
    """Parse SKILL.md in the given directory and return metadata.

    Returns None if SKILL.md doesn't exist or can't be parsed.
    """
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        return None

    text = skill_md.read_text(encoding="utf-8", errors="replace")
    fm = _parse_frontmatter(text)
    if fm is None:
        return SkillMetadata()

    mcp_servers_raw = fm.get("mcp_servers", [])
    if isinstance(mcp_servers_raw, str):
        mcp_servers_raw = [mcp_servers_raw]
    mcp_servers = [str(s) for s in mcp_servers_raw] if mcp_servers_raw else []

    return SkillMetadata(
        name=fm.get("name"),
        version=str(fm.get("version")) if fm.get("version") is not None else None,
        description=fm.get("description"),
        author=fm.get("author"),
        mcp_servers=mcp_servers,
        raw_frontmatter=fm,
    )


def extract_mcp_servers(skill_dir: Path) -> list[str]:
    """Convenience: extract just the mcp_servers list from SKILL.md."""
    meta = parse_skill_md(skill_dir)
    return meta.mcp_servers if meta else []
