"""Prepare scanner-specific input files in a staging directory."""

from __future__ import annotations

import json
import logging
import re
import shutil
import tempfile
from pathlib import Path

logger = logging.getLogger(__name__)

# Scanners that need the source directory as-is
_PASSTHROUGH_SCANNERS = {"aguara", "snyk"}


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
    if scanner_name == "cisco-skill":
        # cisco-skill requires SKILL.md in the scan directory.
        # For skills.sh monorepos, we clone the repo root but the skill lives
        # in a subdirectory — so SKILL.md won't be at the root. This is a
        # known limitation; proper fix requires threading subdir paths through
        # the fetch pipeline.
        if not (skill_dir / "SKILL.md").exists():
            logger.warning(
                "No SKILL.md at repo root for %s — skipping cisco-skill "
                "(skills.sh monorepo skills require subdir-aware fetching)",
                skill_id,
            )
            return None
        return skill_dir

    if scanner_name in _PASSTHROUGH_SCANNERS:
        return skill_dir

    if scanner_name == "cisco-mcp":
        return _prepare_cisco_mcp(skill_dir, skill_id)

    if scanner_name == "mcphound":
        return _prepare_mcphound(skill_dir, skill_id, mcp_servers=mcp_servers)

    logger.warning("Unknown scanner %s, passing through skill_dir", scanner_name)
    return skill_dir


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
        "(no tools.json, @mcp.tool() decorators, or SKILL.md tool headers found at repo root)",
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
