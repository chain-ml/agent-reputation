"""Prepare scanner-specific input files in a staging directory."""

from __future__ import annotations

import json
import logging
import re
import shutil
import tempfile
from pathlib import Path

from agent_rep.scanners.skill_parser import parse_skill_md

logger = logging.getLogger(__name__)

# Scanners that need the source directory as-is
_PASSTHROUGH_SCANNERS = {"aguara"}
_SNYK_TARGET_FILES = (
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "package.json",
    "pyproject.toml",
    "poetry.lock",
    "Pipfile",
    "requirements.txt",
    "go.mod",
    "Cargo.toml",
    "pom.xml",
)


def _normalize_skill_token(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", value.lower()).strip("-")


def _skill_slug_from_id(skill_id: str) -> str | None:
    if not skill_id.startswith("skills_sh:"):
        return None
    parts = skill_id.split(":", 1)[1].split("/")
    if len(parts) < 3:
        return None
    return parts[-1]


def _resolve_skills_sh_skill_dir(skill_dir: Path, skill_id: str) -> Path:
    """Resolve a skills.sh monorepo root to the specific skill subdirectory."""
    skill_slug = _skill_slug_from_id(skill_id)
    if not skill_slug:
        return skill_dir

    normalized_slug = _normalize_skill_token(skill_slug)
    root_skill_md = skill_dir / "SKILL.md"
    if root_skill_md.exists():
        metadata = parse_skill_md(skill_dir)
        if metadata and metadata.name and _normalize_skill_token(metadata.name) == normalized_slug:
            return skill_dir
        if skill_dir.name == skill_slug:
            return skill_dir

    best_match: tuple[int, Path] | None = None
    for candidate in skill_dir.rglob("SKILL.md"):
        parent = candidate.parent
        relative_parts = parent.relative_to(skill_dir).parts
        normalized_parent = _normalize_skill_token(parent.name)
        metadata = None
        parent_name_matches = normalized_parent == normalized_slug
        metadata_name_matches = False

        if not parent_name_matches:
            relative_token = _normalize_skill_token("/".join(relative_parts))
            if normalized_slug not in relative_token:
                continue
            metadata = parse_skill_md(parent)
            metadata_name_matches = bool(
                metadata
                and metadata.name
                and _normalize_skill_token(metadata.name) == normalized_slug
            )
            if not metadata_name_matches:
                continue
        if parent_name_matches and metadata is None:
            metadata = parse_skill_md(parent)
            metadata_name_matches = bool(
                metadata
                and metadata.name
                and _normalize_skill_token(metadata.name) == normalized_slug
            )

        score = 0
        if parent_name_matches:
            score += 100
        if metadata_name_matches:
            score += 80
        if len(relative_parts) >= 2 and relative_parts[-2] == "skills":
            score += 20
        if relative_parts and relative_parts[0] == "skills":
            score += 20
        if any(part == "docs" for part in relative_parts):
            score -= 15
        if any(part.startswith(".") for part in relative_parts):
            score -= 5
        score -= len(relative_parts)

        if score <= 0:
            continue
        if (
            best_match is None
            or score > best_match[0]
            or (score == best_match[0] and str(parent) < str(best_match[1]))
        ):
            best_match = (score, parent)

    if best_match is not None:
        logger.info(
            "Resolved %s to skills.sh subdir %s",
            skill_id,
            best_match[1],
        )
        return best_match[1]

    return skill_dir


async def prepare_for_scanner(
    scanner_name: str,
    skill_dir: Path,
    skill_id: str,
    *,
    mcp_servers: list[str] | None = None,
) -> Path | None:
    """Prepare input for a specific scanner.

    For passthrough scanners, returns skill_dir unchanged.
    For cisco-mcp and mcphound, creates a staging directory with required files.

    Args:
        scanner_name: Name of the scanner.
        skill_dir: Path to the fetched skill source.
        skill_id: Skill identifier (for logging).
        mcp_servers: MCP server names from SKILL.md metadata.

    Returns:
        Path to use as scanner input (may be skill_dir or a staging dir),
        or None if the required input files cannot be prepared.
    """
    skill_dir = _resolve_skills_sh_skill_dir(skill_dir, skill_id)

    if scanner_name == "cisco-skill":
        if not (skill_dir / "SKILL.md").exists():
            logger.warning(
                "No SKILL.md found for %s — skipping cisco-skill",
                skill_id,
            )
            return None
        return skill_dir

    if scanner_name == "snyk":
        return _prepare_snyk(skill_dir, skill_id)

    if scanner_name in _PASSTHROUGH_SCANNERS:
        return skill_dir

    if scanner_name == "cisco-mcp":
        return _prepare_cisco_mcp(skill_dir, skill_id)

    if scanner_name == "mcphound":
        return _prepare_mcphound(skill_dir, skill_id, mcp_servers=mcp_servers)

    logger.warning("Unknown scanner %s, passing through skill_dir", scanner_name)
    return skill_dir


def _prepare_snyk(skill_dir: Path, skill_id: str) -> Path | None:
    """Select the best Snyk-supported target directory, if any."""
    if any((skill_dir / name).exists() for name in _SNYK_TARGET_FILES):
        return skill_dir

    best_match: tuple[int, Path] | None = None
    for target_name in _SNYK_TARGET_FILES:
        for candidate in skill_dir.rglob(target_name):
            parent = candidate.parent
            relative_parts = parent.relative_to(skill_dir).parts
            score = 0
            if target_name != "package.json":
                score += 40
            if relative_parts and relative_parts[0] in {"src", "app", "packages", "skills"}:
                score += 10
            if any(part in {"node_modules", ".venv", "venv"} for part in relative_parts):
                score -= 100
            score -= len(relative_parts)
            if (
                best_match is None
                or score > best_match[0]
                or (score == best_match[0] and str(parent) < str(best_match[1]))
            ):
                best_match = (score, parent)

    if best_match is not None and best_match[0] > 0:
        logger.info("Resolved %s to Snyk target dir %s", skill_id, best_match[1])
        return best_match[1]

    logger.warning(
        "No Snyk-supported target files found for %s — skipping snyk",
        skill_id,
    )
    return None


def _prepare_cisco_mcp(skill_dir: Path, skill_id: str) -> Path:
    """Generate tools.json for cisco-mcp scanner.

    Strategy:
    1. Use existing tools.json if present in source.
    2. Extract from Python @mcp.tool() decorators.
    3. Parse SKILL.md tool descriptions.
    """
    # 1. Check for existing tools.json
    existing = skill_dir / "tools.json"
    if existing.exists():
        staging = Path(tempfile.mkdtemp(prefix="scanner-cisco-mcp-"))
        shutil.copy2(existing, staging / "tools.json")
        return staging

    # 2. Try extracting from Python source
    tools = _extract_mcp_tools_from_python(skill_dir)
    if tools:
        staging = Path(tempfile.mkdtemp(prefix="scanner-cisco-mcp-"))
        (staging / "tools.json").write_text(json.dumps({"tools": tools}, indent=2))
        return staging

    # 3. Try parsing SKILL.md for tool descriptions
    tools = _extract_tools_from_skill_md(skill_dir)
    if tools:
        staging = Path(tempfile.mkdtemp(prefix="scanner-cisco-mcp-"))
        (staging / "tools.json").write_text(json.dumps({"tools": tools}, indent=2))
        return staging

    logger.warning(
        "Could not generate tools.json for %s — skipping cisco-mcp "
        "(no tools.json, @mcp.tool() decorators, or SKILL.md tool headers found)",
        skill_id,
    )
    return None


def _prepare_mcphound(
    skill_dir: Path, skill_id: str, *, mcp_servers: list[str] | None = None
) -> Path:
    """Generate mcp-config.json for mcphound scanner (Claude Desktop config format)."""
    servers = mcp_servers or []
    if not servers:
        # Check if the source dir already contains an mcp-config.json
        if (skill_dir / "mcp-config.json").exists():
            return skill_dir
        logger.info("No MCP servers for %s, skipping mcphound", skill_id)
        return None

    config = {
        "mcpServers": {
            name: {"command": "npx", "args": ["-y", name]}
            for name in servers
        }
    }

    staging = Path(tempfile.mkdtemp(prefix="scanner-mcphound-"))
    (staging / "mcp-config.json").write_text(json.dumps(config, indent=2))
    return staging


# Pattern: @mcp.tool() or @server.tool() decorator followed by def/async def
_MCP_TOOL_PATTERN = re.compile(
    r'@\w+\.tool\(\)\s*\n'
    r'\s*(?:async\s+)?def\s+(\w+)\s*\(([^)]*)\)'
    r'(?:\s*(?:->.*?)?:\s*\n\s*"""(.*?)""")?',
    re.DOTALL,
)


def _extract_mcp_tools_from_python(skill_dir: Path) -> list[dict] | None:
    """Best-effort extraction of MCP tools from Python source files."""
    tools = []
    for py_file in skill_dir.rglob("*.py"):
        try:
            content = py_file.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        for match in _MCP_TOOL_PATTERN.finditer(content):
            name = match.group(1)
            params_str = match.group(2)
            description = match.group(3)

            # Build simple input schema from params
            params = _parse_python_params(params_str)

            tool = {
                "name": name,
                "description": (description or "").strip().split("\n")[0],
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        p: {"type": "string"} for p in params if p != "self"
                    },
                },
            }
            tools.append(tool)

    return tools if tools else None


def _parse_python_params(params_str: str) -> list[str]:
    """Extract parameter names from a Python function signature string."""
    params = []
    for part in params_str.split(","):
        part = part.strip()
        if not part:
            continue
        # Remove type annotations and defaults
        name = part.split(":")[0].split("=")[0].strip()
        if name and name != "self":
            params.append(name)
    return params


def _extract_tools_from_skill_md(skill_dir: Path) -> list[dict] | None:
    """Extract tool descriptions from SKILL.md markdown headers."""
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.exists():
        return None

    content = skill_md.read_text(encoding="utf-8", errors="replace")
    # Look for ## Tool: <name> or ## <name> patterns under a Tools section
    tool_pattern = re.compile(r'^##\s+(?:Tool:\s*)?(\w[\w\-]*)', re.MULTILINE)
    matches = tool_pattern.findall(content)

    # Filter out common non-tool headers
    skip = {"installation", "usage", "configuration", "setup", "requirements", "description"}
    tools = []
    for name in matches:
        if name.lower() not in skip:
            tools.append({
                "name": name,
                "description": f"Tool: {name}",
                "inputSchema": {"type": "object", "properties": {}},
            })

    return tools if tools else None
