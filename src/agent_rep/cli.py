"""CLI entry point: agent-rep

Commands:
  check <skill-name>     — query scan results + risk level
  scan <skill-path>      — run a scanner on a local skill
  scan-batch <file>      — batch scan from file of skill paths
  sources                — show data source availability
  export <output-path>   — export dataset as CSV/JSON
  stats                  — summary statistics for blog post

Ownership: Claude Code (ccode-spike branch)
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import click
from rich.console import Console
from rich.table import Table

from agent_rep import load_environment
from agent_rep.db import get_pool

logger = logging.getLogger(__name__)

console = Console()

load_environment()


def _display_value(value: int | str | None, *, unknown: str = "?") -> str:
    return unknown if value is None else str(value)


def _configure_logging() -> None:
    """Configure root logging from environment for long-running ingest/debug flows."""
    level_name = os.environ.get("AGENT_REP_LOG_LEVEL") or os.environ.get(
        "PYTHONLOGLEVEL",
    )
    if not level_name:
        return

    level = getattr(logging, level_name.upper(), None)
    if not isinstance(level, int):
        return

    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        force=True,
    )


def _run_async(coro):
    """Run an async function from sync Click commands."""
    return asyncio.run(coro)


def _get_scanner(name: str):
    """Look up a scanner adapter by name."""
    from agent_rep.scanners.aguara_local import AguaraLocalScanner
    from agent_rep.scanners.cisco_mcp import CiscoMcpScanner
    from agent_rep.scanners.cisco_skill import CiscoSkillScanner
    from agent_rep.scanners.mcphound import McpHoundScanner
    from agent_rep.scanners.snyk_agent import SnykAgentScanner

    scanners = {
        "aguara": AguaraLocalScanner,
        "cisco-skill": CiscoSkillScanner,
        "cisco-mcp": CiscoMcpScanner,
        "mcphound": McpHoundScanner,
        "snyk": SnykAgentScanner,
    }
    cls = scanners.get(name)
    if cls is None:
        raise click.BadParameter(
            f"Unknown scanner: {name}. Available: {', '.join(scanners)}"
        )
    return cls()


# Scanners that can run from metadata alone (no source code clone needed)
_METADATA_ONLY_SCANNERS = {"mcphound"}


def _infer_mcp_servers(entry) -> list[str] | None:
    """Infer MCP server names for skills without mcp_server_refs.

    For ClawHub skills, the skill name IS the MCP server package name.
    Only infers when mcp_servers is None (never checked). An explicit
    empty list [] means "checked, no servers found" and is respected.
    """
    if entry.mcp_servers:
        return entry.mcp_servers
    # [] means explicitly no servers — don't infer
    if entry.mcp_servers is not None:
        return None
    # ClawHub is an MCP registry — skill name maps to npm package (best-effort)
    if entry.skill_id.startswith("clawhub:"):
        # Extract name from "clawhub:name@version"
        name_part = entry.skill_id.split(":", 1)[1]
        name = name_part.split("@")[0] if "@" in name_part else name_part
        if name:
            logger.info(
                "Inferring MCP server name '%s' from ClawHub skill ID %s",
                name, entry.skill_id,
            )
            return [name]
    # skills.sh skills: use the skill slug as the MCP server name
    # Format: skills_sh:owner/repo/skill-name → skill-name
    if entry.skill_id.startswith("skills_sh:"):
        parts = entry.skill_id.split(":", 1)[1].split("/")
        if len(parts) >= 3:
            skill_name = parts[-1]
            if skill_name:
                logger.info(
                    "Inferring MCP server name '%s' from skills.sh skill ID %s",
                    skill_name, entry.skill_id,
                )
                return [skill_name]
    return None


def _is_git_url(url: str) -> bool:
    """Heuristic: return True if the URL looks like a cloneable git repo."""
    return _normalize_git_source_url(url) is not None


def _normalize_git_source_url(url: str | None) -> str | None:
    """Normalize cloneable source URLs to repo roots.

    Supports repo-root normalization for GitHub/GitLab/Bitbucket URLs and
    translating skills.sh skill pages back to the underlying GitHub repo.
    """
    if not url:
        return None
    parsed = urlparse(url)
    host = parsed.netloc.lower()
    path_parts = [part for part in parsed.path.split("/") if part]

    if host == "skills.sh":
        if len(path_parts) < 2:
            return None
        return f"https://github.com/{path_parts[0]}/{path_parts[1]}"

    if host in {"github.com", "www.github.com", "gitlab.com", "www.gitlab.com", "bitbucket.org"}:
        if len(path_parts) < 2:
            return None
        normalized_host = host.removeprefix("www.")
        repo = path_parts[1].removesuffix(".git")
        return f"{parsed.scheme or 'https'}://{normalized_host}/{path_parts[0]}/{repo}"

    if url.endswith(".git"):
        return url

    return None


def _is_fetchable_source_url(url: str | None) -> bool:
    from agent_rep.scanners.source_fetcher import _is_clawhub_skill_url

    return bool(url) and _is_clawhub_skill_url(url)


def _split_logins(raw: tuple[str, ...]) -> tuple[str, ...]:
    if raw:
        return tuple(login for item in raw for login in item.split(",") if login.strip())
    env_value = os.environ.get("AGENT_REP_GITHUB_LOGINS", "")
    return tuple(login.strip() for login in env_value.split(",") if login.strip())


def _coalesce_option(value, fallback):
    return fallback if value is None else value


async def _run_scan_for_entries(
    *,
    pool,
    scanner_names: list[str],
    scanner_manifests: dict[str, list[object]],
    parallel: int,
    cache_dir: Path,
    dry_run: bool,
    max_scan_age_days: int = 7,
) -> None:
    from rich.progress import Progress

    from agent_rep.db import update_mcp_server_refs
    from agent_rep.scanners.base import scan_batch as run_batch
    from agent_rep.scanners.input_prep import prepare_for_scanner
    from agent_rep.scanners.skill_parser import parse_skill_md
    from agent_rep.scanners.source_fetcher import fetch_batch

    all_entries: dict[str, object] = {}
    for entries in scanner_manifests.values():
        for entry in entries:
            if entry.skill_id not in all_entries:
                all_entries[entry.skill_id] = entry

    if not all_entries:
        console.print("[yellow]No skills need scanning.[/yellow]")
        return

    manifest_list = list(all_entries.values())
    console.print(
        f"Found [bold]{len(manifest_list)}[/bold] skill(s) needing scans "
        f"across {len(scanner_names)} scanner(s)"
    )

    if dry_run:
        table = Table(title="Dry Run — Skills to Scan")
        table.add_column("Skill ID", style="cyan")
        table.add_column("Source URL")
        table.add_column("MCP Servers")
        for entry in manifest_list[:50]:
            table.add_row(
                entry.skill_id,
                entry.source_url,
                ", ".join(entry.mcp_servers or []) or "—",
            )
        if len(manifest_list) > 50:
            table.add_row("...", f"({len(manifest_list) - 50} more)", "")
        console.print(table)
        return

    skills_to_fetch: list[tuple[str, str]] = []
    non_git_entries = []
    for entry in manifest_list:
        normalized_url = _normalize_git_source_url(entry.source_url)
        if normalized_url is not None:
            skills_to_fetch.append((entry.skill_id, normalized_url))
            continue
        if _is_fetchable_source_url(entry.source_url):
            skills_to_fetch.append((entry.skill_id, entry.source_url))
            continue
        non_git_entries.append(entry)

    has_metadata_scanners = any(s in _METADATA_ONLY_SCANNERS for s in scanner_names)

    # Try to resolve non-git URLs (e.g. ClawHub → npm → GitHub)
    if non_git_entries:
        from agent_rep.scanners.url_resolver import resolve_source_urls

        console.print(
            f"Resolving {len(non_git_entries)} non-git URL(s) via npm registry..."
        )
        resolved = await resolve_source_urls(
            non_git_entries,
            max_parallel=parallel,
            github_token=os.environ.get("GITHUB_TOKEN"),
        )
        if resolved:
            console.print(
                f"Resolved [green]{len(resolved)}[/green] / "
                f"{len(non_git_entries)} to git URLs"
            )
            for entry in non_git_entries:
                if entry.skill_id in resolved:
                    skills_to_fetch.append(
                        (entry.skill_id, resolved[entry.skill_id])
                    )

        still_unresolved = len(non_git_entries) - len(resolved)
        if still_unresolved:
            if has_metadata_scanners:
                console.print(
                    f"[yellow]{still_unresolved} skill(s) still have non-git "
                    f"URLs — metadata-only scanners will process them[/yellow]"
                )
            else:
                console.print(
                    f"[yellow]Skipping {still_unresolved} skill(s) with "
                    f"unresolvable source URLs[/yellow]"
                )

    fetched_map: dict[str, object] = {}
    fetched_list: list = []
    if skills_to_fetch:
        console.print(f"Fetching {len(skills_to_fetch)} source repos...")
        fetched_list = await fetch_batch(
            skills_to_fetch,
            cache_dir=cache_dir,
            max_parallel=parallel,
        )
        console.print(
            f"Fetched [green]{len(fetched_list)}[/green] / {len(skills_to_fetch)} repos"
        )
        fetched_map = {fs.skill_id: fs for fs in fetched_list}

    if not fetched_map and not has_metadata_scanners:
        console.print("[red]No sources fetched successfully.[/red]")
        return

    for fetched_skill in fetched_list:
        meta = parse_skill_md(fetched_skill.local_path)
        if meta and meta.mcp_servers:
            async with pool.acquire() as conn:
                await update_mcp_server_refs(
                    conn,
                    fetched_skill.skill_id,
                    meta.mcp_servers,
                )
            if fetched_skill.skill_id in all_entries:
                all_entries[fetched_skill.skill_id].mcp_servers = meta.mcp_servers

    total_scanned = 0
    total_skipped = 0
    total_findings = 0
    total_failed = 0

    for scanner_name in scanner_names:
        scanner_instance = _get_scanner(scanner_name)
        per_scanner_entries = scanner_manifests.get(scanner_name, [])

        scanner_manifest: list[tuple[str, Path]] = []
        staging_dirs: list[Path] = []
        prep_skipped: int = 0

        for entry in per_scanner_entries:
            if entry.skill_id in fetched_map:
                # Source-code path: use fetched repo
                fetched_skill = fetched_map[entry.skill_id]
                # For metadata scanners (mcphound), infer servers if not set
                effective_servers = entry.mcp_servers
                if not effective_servers and scanner_name in _METADATA_ONLY_SCANNERS:
                    effective_servers = _infer_mcp_servers(entry)
                input_path = await prepare_for_scanner(
                    scanner_name,
                    fetched_skill.local_path,
                    entry.skill_id,
                    mcp_servers=effective_servers,
                )
                if input_path is None:
                    prep_skipped += 1
                    continue
                scanner_manifest.append((entry.skill_id, input_path))
                if input_path != fetched_skill.local_path:
                    staging_dirs.append(input_path)
            elif scanner_name in _METADATA_ONLY_SCANNERS:
                # Metadata-only path: no source clone needed
                servers = _infer_mcp_servers(entry)
                if not servers:
                    continue
                placeholder = Path(tempfile.mkdtemp(prefix="scanner-metadata-"))
                input_path = await prepare_for_scanner(
                    scanner_name,
                    placeholder,
                    entry.skill_id,
                    mcp_servers=servers,
                )
                if input_path is None:
                    import shutil as _shutil
                    _shutil.rmtree(placeholder, ignore_errors=True)
                    continue
                scanner_manifest.append((entry.skill_id, input_path))
                staging_dirs.append(placeholder)
                if input_path != placeholder:
                    staging_dirs.append(input_path)

        if prep_skipped:
            console.print(
                f"[yellow]  ⚠ {scanner_name}: skipped {prep_skipped} skill(s) "
                f"during input prep (missing scanner-specific files after "
                f"best-effort skills.sh subdir resolution)[/yellow]"
            )

        if not scanner_manifest:
            continue

        console.print(
            f"\nRunning [bold]{scanner_name}[/bold] on "
            f"{len(scanner_manifest)} skill(s)..."
        )

        status_counts = {"stored": 0, "skipped": 0, "failed": 0}
        with Progress(console=console) as progress:
            task = progress.add_task(
                f"[cyan]{scanner_name}[/cyan]",
                total=len(scanner_manifest),
            )

            def _on_progress(
                skill_id: str,
                status: str,
                done: int,
                total: int,
                _task=task,
                _progress=progress,
            ) -> None:
                if status in status_counts:
                    status_counts[status] += 1
                _progress.update(_task, completed=done)

            # mcphound calls an external API with strict rate limits; serialize requests
            scanner_parallel = 1 if scanner_name == "mcphound" else parallel
            results = await run_batch(
                scanner_manifest,
                scanner_instance,
                pool,
                max_parallel=scanner_parallel,
                max_age_days=max_scan_age_days,
                on_progress=_on_progress,
            )

        flagged = sum(1 for result in results if result.findings_count > 0)
        findings = sum(result.findings_count for result in results)
        stored_count = status_counts["stored"]
        skipped_count = status_counts["skipped"]
        failed_count = status_counts["failed"]

        total_scanned += stored_count
        total_skipped += skipped_count
        total_findings += findings
        total_failed += failed_count

        console.print(
            f"  {scanner_name}: {stored_count} scanned, "
            f"{flagged} flagged ({findings} findings), "
            f"{skipped_count} skipped, {failed_count} failed"
        )

        import shutil

        for staging_dir in staging_dirs:
            shutil.rmtree(staging_dir, ignore_errors=True)

    console.print()
    console.print(
        f"[bold]Summary:[/bold] {total_scanned} scans completed, "
        f"{total_findings} findings, {total_skipped} skipped, {total_failed} failures"
    )


def _build_public_api_config(
    *,
    koi_url: str | None,
    clawhub_url: str | None,
    clawhub_max_pages: int | None,
    clawhub_max_skills: int | None,
    clawhub_detail_freshness_hours: int | None,
    clawhub_detail_max_skills: int | None,
    clawhub_detail_concurrency: int | None,
    skills_sh_audits_url: str | None,
    skills_sh_max_pages: int | None,
    skills_sh_snyk_url: str | None,
    skills_sh_socket_url: str | None,
    skills_sh_gen_url: str | None,
    clawsecure_url: str | None,
    aguara_url: str | None,
    github_graphql_url: str | None,
    github_token: str | None,
    github_logins: tuple[str, ...],
):
    from agent_rep.ingest.api_clients import PublicApiConfig

    env_config = PublicApiConfig.from_env()
    return PublicApiConfig(
        koi_url=koi_url or env_config.koi_url,
        koi_token=env_config.koi_token,
        clawhub_url=clawhub_url or env_config.clawhub_url,
        clawhub_token=env_config.clawhub_token,
        clawhub_max_pages=_coalesce_option(
            clawhub_max_pages,
            env_config.clawhub_max_pages,
        ),
        clawhub_max_skills=_coalesce_option(
            clawhub_max_skills,
            env_config.clawhub_max_skills,
        ),
        clawhub_detail_freshness_hours=_coalesce_option(
            clawhub_detail_freshness_hours,
            env_config.clawhub_detail_freshness_hours,
        ),
        clawhub_detail_max_skills=_coalesce_option(
            clawhub_detail_max_skills,
            env_config.clawhub_detail_max_skills,
        ),
        clawhub_detail_concurrency=_coalesce_option(
            clawhub_detail_concurrency,
            env_config.clawhub_detail_concurrency,
        ),
        skills_sh_audits_url=skills_sh_audits_url or env_config.skills_sh_audits_url,
        skills_sh_max_pages=_coalesce_option(
            skills_sh_max_pages,
            env_config.skills_sh_max_pages,
        ),
        skills_sh_snyk_url=skills_sh_snyk_url or env_config.skills_sh_snyk_url,
        skills_sh_socket_url=skills_sh_socket_url or env_config.skills_sh_socket_url,
        skills_sh_gen_url=skills_sh_gen_url or env_config.skills_sh_gen_url,
        skills_sh_token=env_config.skills_sh_token,
        clawsecure_url=clawsecure_url or env_config.clawsecure_url,
        clawsecure_token=env_config.clawsecure_token,
        aguara_url=aguara_url or env_config.aguara_url,
        aguara_token=env_config.aguara_token,
        github_graphql_url=github_graphql_url or env_config.github_graphql_url,
        github_token=github_token or env_config.github_token,
        github_logins=_split_logins(github_logins) or env_config.github_logins,
    )


HOLDOUT_RUBRIC = {
    "MALICIOUS": (
        "credential access without disclosure, undocumented network calls, "
        "prompt injection in instructions, hidden logic contradicting stated purpose, "
        "or known CVE exploitation"
    ),
    "SAFE": (
        "functionality matches documentation, no undisclosed network calls, "
        "no credential access beyond stated scope, credible maintainer with public history"
    ),
    "SUSPICIOUS": "ambiguous cases do not go into the holdout set",
}


@click.group()
def main() -> None:
    """Agent Reputation System - skill safety checker."""
    _configure_logging()


@main.command()
@click.argument("skill_name")
def check(skill_name: str) -> None:
    """Check reputation/safety of a skill by querying Postgres."""

    async def _check():
        pool = await get_pool()
        async with pool.acquire() as conn:
            # Fetch scan results
            rows = await conn.fetch(
                """
                SELECT scanner_name, risk_layer, risk_level, findings_count,
                       scan_timestamp, findings
                FROM scan_results
                WHERE skill_id = $1
                ORDER BY scan_timestamp DESC
                """,
                skill_name,
            )

            if not rows:
                console.print(f"[yellow]No scan results found for {skill_name}[/yellow]")
                # Check if skill exists
                skill = await conn.fetchrow(
                    "SELECT id, ground_truth_label FROM skills WHERE id = $1",
                    skill_name,
                )
                if skill and skill["ground_truth_label"]:
                    console.print(
                        f"Ground truth: [bold]{skill['ground_truth_label']}[/bold]"
                    )
                return

            # Scan results table
            table = Table(title=f"Scan Results: {skill_name}")
            table.add_column("Scanner", style="cyan")
            table.add_column("Layer")
            table.add_column("Risk Level")
            table.add_column("Findings", justify="right")
            table.add_column("Scanned")

            for row in rows:
                level = row["risk_level"] or "CLEAN"
                level_style = {
                    "CRITICAL": "bold red",
                    "HIGH": "red",
                    "MEDIUM": "yellow",
                    "LOW": "green",
                    "CLEAN": "dim green",
                }.get(level, "")

                table.add_row(
                    row["scanner_name"],
                    row["risk_layer"],
                    f"[{level_style}]{level}[/{level_style}]",
                    str(row["findings_count"]),
                    row["scan_timestamp"].strftime("%Y-%m-%d %H:%M"),
                )
            console.print(table)

            # Evidence chain
            from agent_rep.report.evidence_chains import build_evidence_chain

            chain = await build_evidence_chain(conn, skill_name)
            if chain:
                console.print()
                console.print(chain.render())

        await pool.close()

    _run_async(_check())


@main.command()
@click.argument("skill_path", type=click.Path(exists=True))
@click.option("--scanner", "-s", required=True, help="Scanner name to use")
@click.option(
    "--skill-id", default=None,
    help="Registry-scoped skill ID (registry:name@version). Required for DB storage.",
)
def scan(skill_path: str, scanner: str, skill_id: str | None) -> None:
    """Run a specific scanner on a local skill directory."""

    async def _scan():
        scanner_instance = _get_scanner(scanner)
        path = Path(skill_path).resolve()
        console.print(f"Scanning [cyan]{path}[/cyan] with [bold]{scanner}[/bold]...")

        result = await scanner_instance.scan(path, skill_id=skill_id)

        # Display results
        if result.findings:
            table = Table(title=f"Findings ({result.findings_count})")
            table.add_column("Category", style="cyan")
            table.add_column("Severity")
            table.add_column("Description")

            for finding in result.findings:
                sev_style = {
                    "CRITICAL": "bold red",
                    "HIGH": "red",
                    "MEDIUM": "yellow",
                    "LOW": "green",
                }.get(finding.severity.value, "")
                table.add_row(
                    finding.category,
                    f"[{sev_style}]{finding.severity.value}[/{sev_style}]",
                    finding.description,
                )
            console.print(table)
        else:
            console.print("[green]No findings - skill appears clean.[/green]")

        # Store in DB only if skill_id is provided (FK requires a valid skills row)
        if not skill_id:
            console.print(
                "[dim]DB store skipped: --skill-id not provided. "
                "Use --skill-id to store results.[/dim]"
            )
            return

        try:
            pool = await get_pool()
            async with pool.acquire() as conn:
                from agent_rep.scanners.base import store_result

                row_id = await store_result(conn, result)
                console.print(f"[dim]Stored as scan_results.id={row_id}[/dim]")
            await pool.close()
        except Exception as e:
            console.print(f"[dim]DB store failed: {e}[/dim]")

    _run_async(_scan())


@main.command("scan-batch")
@click.argument("manifest_file", type=click.Path(exists=True))
@click.option("--scanner", "-s", required=True, help="Scanner name to use")
@click.option("--parallel", "-p", default=20, help="Max parallel scans")
def scan_batch(manifest_file: str, scanner: str, parallel: int) -> None:
    """Batch scan from a manifest file (tab-separated: skill_id<TAB>path per line)."""

    async def _batch():
        manifest: list[tuple[str, Path]] = []
        for line in Path(manifest_file).read_text().strip().splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) != 2:
                console.print(
                    f"[red]Invalid manifest line (expected skill_id<TAB>path): "
                    f"{line!r}[/red]"
                )
                raise click.Abort()
            skill_id, skill_path = parts[0].strip(), parts[1].strip()
            manifest.append((skill_id, Path(skill_path)))

        console.print(
            f"Batch scanning {len(manifest)} skills with [bold]{scanner}[/bold] "
            f"(max {parallel} parallel)..."
        )

        scanner_instance = _get_scanner(scanner)

        pool = await get_pool()
        from agent_rep.scanners.base import scan_batch as run_batch

        results = await run_batch(
            manifest, scanner_instance, pool, max_parallel=parallel
        )

        await pool.close()

        # Summary
        flagged = sum(1 for r in results if r.findings_count > 0)
        console.print(
            f"[bold]Done:[/bold] {len(results)} scanned, {flagged} flagged, "
            f"{len(manifest) - len(results)} skipped"
        )

    _run_async(_batch())


@main.command()
def sources() -> None:
    """Show data source availability table."""

    async def _sources():
        pool = await get_pool()
        async with pool.acquire() as conn:
            rows = await conn.fetch(
                "SELECT * FROM data_sources ORDER BY source_type, id"
            )

        await pool.close()

        if not rows:
            console.print("[yellow]No data sources recorded yet.[/yellow]")
            return

        table = Table(title="Data Sources")
        table.add_column("ID", style="cyan")
        table.add_column("Type")
        table.add_column("Status")
        table.add_column("Skills Covered", justify="right")
        table.add_column("Last Checked")
        table.add_column("Notes")

        status_styles = {
            "available": "green",
            "unavailable": "red",
            "rate_limited": "yellow",
            "auth_required": "yellow",
            "untested": "dim",
        }

        for row in rows:
            status = row["status"]
            style = status_styles.get(status, "")
            checked = (
                row["last_checked"].strftime("%Y-%m-%d %H:%M")
                if row["last_checked"]
                else "never"
            )
            table.add_row(
                row["id"],
                row["source_type"],
                f"[{style}]{status}[/{style}]",
                str(row["skills_covered"]),
                checked,
                row["notes"] or "",
            )
        console.print(table)

    _run_async(_sources())


@main.command("probe-sources")
@click.option("--koi-url", type=str, help="Koi API URL")
@click.option("--clawhub-url", type=str, help="ClawHub metadata URL")
@click.option("--clawhub-max-pages", type=int, help="Max ClawHub listing pages to fetch")
@click.option("--clawhub-max-skills", type=int, help="Max ClawHub skills to ingest")
@click.option(
    "--clawhub-detail-freshness-hours",
    type=int,
    help="Legacy compatibility option for older ClawHub detail caching flows",
)
@click.option(
    "--clawhub-detail-max-skills",
    type=int,
    help="Max uncached ClawHub skills to detail-enrich in this run",
)
@click.option(
    "--clawhub-detail-concurrency",
    type=int,
    help="Concurrent ClawHub detail requests",
)
@click.option("--skills-sh-audits-url", type=str, help="skills.sh audits page URL")
@click.option("--skills-sh-max-pages", type=int, help="Max skills.sh audit pages to fetch")
@click.option("--skills-sh-snyk-url", type=str, help="skills.sh Snyk URL")
@click.option("--skills-sh-socket-url", type=str, help="skills.sh Socket URL")
@click.option("--skills-sh-gen-url", type=str, help="skills.sh Gen URL")
@click.option("--clawsecure-url", type=str, help="ClawSecure URL")
@click.option("--aguara-url", type=str, help="Aguara Watch URL")
@click.option(
    "--github-graphql-url",
    type=str,
    help="GitHub GraphQL URL",
)
@click.option(
    "--github-token",
    type=str,
    help="GitHub token override (otherwise use GITHUB_TOKEN)",
)
@click.option(
    "--github-login",
    "github_logins",
    multiple=True,
    help="GitHub login to probe/fetch; may be repeated or comma-separated",
)
def probe_sources_command(
    koi_url: str | None,
    clawhub_url: str | None,
    clawhub_max_pages: int | None,
    clawhub_max_skills: int | None,
    clawhub_detail_freshness_hours: int | None,
    clawhub_detail_max_skills: int | None,
    clawhub_detail_concurrency: int | None,
    skills_sh_audits_url: str | None,
    skills_sh_max_pages: int | None,
    skills_sh_snyk_url: str | None,
    skills_sh_socket_url: str | None,
    skills_sh_gen_url: str | None,
    clawsecure_url: str | None,
    aguara_url: str | None,
    github_graphql_url: str | None,
    github_token: str | None,
    github_logins: tuple[str, ...],
) -> None:
    """Run the Day 0 source spike and store results in Postgres."""

    async def _probe_sources():
        from agent_rep.ingest.service import probe_sources

        config = _build_public_api_config(
            koi_url=koi_url,
            clawhub_url=clawhub_url,
            clawhub_max_pages=clawhub_max_pages,
            clawhub_max_skills=clawhub_max_skills,
            clawhub_detail_freshness_hours=clawhub_detail_freshness_hours,
            clawhub_detail_max_skills=clawhub_detail_max_skills,
            clawhub_detail_concurrency=clawhub_detail_concurrency,
            skills_sh_audits_url=skills_sh_audits_url,
            skills_sh_max_pages=skills_sh_max_pages,
            skills_sh_snyk_url=skills_sh_snyk_url,
            skills_sh_socket_url=skills_sh_socket_url,
            skills_sh_gen_url=skills_sh_gen_url,
            clawsecure_url=clawsecure_url,
            aguara_url=aguara_url,
            github_graphql_url=github_graphql_url,
            github_token=github_token,
            github_logins=github_logins,
        )
        if not config.configured():
            raise click.ClickException("Configure at least one API source to probe")

        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await probe_sources(conn, config)
        await pool.close()

        table = Table(title="Day 0 Source Probe")
        table.add_column("Source", style="cyan")
        table.add_column("Status")
        table.add_column("Coverage", justify="right")
        table.add_column("Notes")
        for check in result.checks:
            table.add_row(
                check.source_id,
                check.status.value,
                str(check.skills_covered),
                check.notes or "",
            )
        console.print(table)

    _run_async(_probe_sources())


@main.command("ingest-public")
@click.option("--koi", type=str, help="Koi clawdex JSON file or URL")
@click.option("--clawhub", type=str, help="ClawHub metadata JSON file or URL")
@click.option("--skills-sh-audits", type=str, help="skills.sh audits HTML file or URL")
@click.option("--skills-sh-snyk", type=str, help="skills.sh Snyk JSON file or URL")
@click.option("--skills-sh-socket", type=str, help="skills.sh Socket JSON file or URL")
@click.option("--skills-sh-gen", type=str, help="skills.sh Gen JSON file or URL")
@click.option("--clawsecure", type=str, help="ClawSecure JSON file or URL")
@click.option("--aguara", type=str, help="Aguara Watch JSON file or URL")
@click.option(
    "--github-profiles",
    type=str,
    help="GitHub profile payload JSON file or URL",
)
def ingest_public(
    koi: str | None,
    clawhub: str | None,
    skills_sh_audits: str | None,
    skills_sh_snyk: str | None,
    skills_sh_socket: str | None,
    skills_sh_gen: str | None,
    clawsecure: str | None,
    aguara: str | None,
    github_profiles: str | None,
) -> None:
    """Ingest public-source JSON payloads into Postgres."""

    async def _ingest_public():
        from agent_rep.ingest.fetch import PublicIngestLocations
        from agent_rep.ingest.service import ingest_public_sources

        locations = PublicIngestLocations(
            koi=koi,
            clawhub=clawhub,
            skills_sh_audits=skills_sh_audits,
            skills_sh_snyk=skills_sh_snyk,
            skills_sh_socket=skills_sh_socket,
            skills_sh_gen=skills_sh_gen,
            clawsecure=clawsecure,
            aguara=aguara,
            github_profiles=github_profiles,
        )
        if not locations.configured():
            raise click.ClickException("Provide at least one source option to ingest")

        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await ingest_public_sources(conn, locations)
        await pool.close()

        console.print(
            f"[green]Loaded {result.sources_loaded} source(s)[/green]: "
            f"{', '.join(result.source_ids)}"
        )
        console.print(
            "Rows written: "
            f"{result.skills_upserted} skills, "
            f"{result.scans_inserted} scans, "
            f"{result.github_profiles_applied} GitHub profile updates"
        )

    _run_async(_ingest_public())


@main.command("ingest-public-api")
@click.option("--koi-url", type=str, help="Koi API URL")
@click.option("--clawhub-url", type=str, help="ClawHub metadata URL")
@click.option("--clawhub-max-pages", type=int, help="Max ClawHub listing pages to fetch")
@click.option("--clawhub-max-skills", type=int, help="Max ClawHub skills to ingest")
@click.option(
    "--clawhub-detail-freshness-hours",
    type=int,
    help="Legacy compatibility option for older ClawHub detail caching flows",
)
@click.option(
    "--clawhub-detail-max-skills",
    type=int,
    help="Max uncached ClawHub skills to detail-enrich in this run",
)
@click.option(
    "--clawhub-detail-concurrency",
    type=int,
    help="Concurrent ClawHub detail requests",
)
@click.option("--skills-sh-audits-url", type=str, help="skills.sh audits page URL")
@click.option("--skills-sh-max-pages", type=int, help="Max skills.sh audit pages to fetch")
@click.option("--skills-sh-snyk-url", type=str, help="skills.sh Snyk URL")
@click.option("--skills-sh-socket-url", type=str, help="skills.sh Socket URL")
@click.option("--skills-sh-gen-url", type=str, help="skills.sh Gen URL")
@click.option("--clawsecure-url", type=str, help="ClawSecure URL")
@click.option("--aguara-url", type=str, help="Aguara Watch URL")
@click.option(
    "--github-graphql-url",
    type=str,
    help="GitHub GraphQL URL",
)
@click.option(
    "--github-token",
    type=str,
    help="GitHub token override (otherwise use GITHUB_TOKEN)",
)
@click.option(
    "--github-login",
    "github_logins",
    multiple=True,
    help="GitHub login to fetch; may be repeated or comma-separated",
)
def ingest_public_api(
    koi_url: str | None,
    clawhub_url: str | None,
    clawhub_max_pages: int | None,
    clawhub_max_skills: int | None,
    clawhub_detail_freshness_hours: int | None,
    clawhub_detail_max_skills: int | None,
    clawhub_detail_concurrency: int | None,
    skills_sh_audits_url: str | None,
    skills_sh_max_pages: int | None,
    skills_sh_snyk_url: str | None,
    skills_sh_socket_url: str | None,
    skills_sh_gen_url: str | None,
    clawsecure_url: str | None,
    aguara_url: str | None,
    github_graphql_url: str | None,
    github_token: str | None,
    github_logins: tuple[str, ...],
) -> None:
    """Fetch public APIs directly and ingest them into Postgres."""

    async def _ingest_public_api():
        from agent_rep.ingest.service import ingest_public_api_sources

        config = _build_public_api_config(
            koi_url=koi_url,
            clawhub_url=clawhub_url,
            clawhub_max_pages=clawhub_max_pages,
            clawhub_max_skills=clawhub_max_skills,
            clawhub_detail_freshness_hours=clawhub_detail_freshness_hours,
            clawhub_detail_max_skills=clawhub_detail_max_skills,
            clawhub_detail_concurrency=clawhub_detail_concurrency,
            skills_sh_audits_url=skills_sh_audits_url,
            skills_sh_max_pages=skills_sh_max_pages,
            skills_sh_snyk_url=skills_sh_snyk_url,
            skills_sh_socket_url=skills_sh_socket_url,
            skills_sh_gen_url=skills_sh_gen_url,
            clawsecure_url=clawsecure_url,
            aguara_url=aguara_url,
            github_graphql_url=github_graphql_url,
            github_token=github_token,
            github_logins=github_logins,
        )
        if not config.configured():
            raise click.ClickException("Configure at least one API source to ingest")

        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await ingest_public_api_sources(conn, config)
        await pool.close()

        console.print(
            f"[green]Fetched {result.sources_loaded} API source(s)[/green]: "
            f"{', '.join(result.source_ids)}"
        )
        console.print(
            "Rows written: "
            f"{result.skills_upserted} skills, "
            f"{result.scans_inserted} scans, "
            f"{result.github_profiles_applied} GitHub profile updates"
        )

    _run_async(_ingest_public_api())


@main.command("ingest-skills-sh-pages")
@click.option(
    "--provider",
    type=click.Choice(["snyk", "socket", "gen"]),
    required=True,
    help="skills.sh provider page to fetch",
)
@click.option("--limit", type=int, default=25, show_default=True)
@click.option("--all/--missing-only", default=True, help="Refresh even if scans already exist")
def ingest_skills_sh_pages(provider: str, limit: int, all: bool) -> None:
    """Fetch real skills.sh provider audit pages for already ingested skills."""

    async def _ingest_skills_sh_pages():
        from agent_rep.ingest.service import ingest_skills_sh_partner_pages

        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await ingest_skills_sh_partner_pages(
                conn,
                provider=provider,
                limit=limit,
                only_missing=not all,
            )
        await pool.close()

        console.print(
            f"[green]Fetched real skills.sh {provider} pages[/green]: "
            f"{result.scans_inserted} scan(s) inserted"
        )
        console.print(
            f"Targets selected: {result.targets_selected}; "
            f"skipped: {result.skipped}; failed: {result.failed}"
        )

    _run_async(_ingest_skills_sh_pages())


@main.command("ingest-aguara-watch")
@click.option(
    "--registry",
    type=click.Choice(["clawhub", "skills_sh"]),
    required=True,
    help="Registry cohort to resolve public Aguara Watch pages for",
)
@click.option("--limit", type=int, default=25, show_default=True)
@click.option("--base-url", type=str, default="https://watch.aguarascan.com", show_default=True)
@click.option("--all/--missing-only", default=False, help="Refresh even if scans already exist")
def ingest_aguara_watch(
    registry: str,
    limit: int,
    base_url: str,
    all: bool,
) -> None:
    """Fetch real Aguara Watch report pages for existing skills."""

    async def _ingest_aguara_watch():
        from agent_rep.ingest.service import ingest_aguara_watch_pages

        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await ingest_aguara_watch_pages(
                conn,
                registry=registry,
                base_url=base_url,
                limit=limit,
                only_missing=not all,
            )
        await pool.close()

        console.print(
            f"[green]Fetched real Aguara Watch pages for {registry}[/green]: "
            f"{result.scans_inserted} scan(s) inserted"
        )
        console.print(
            f"Targets selected: {result.targets_selected}; "
            f"skipped: {result.skipped}; failed: {result.failed}"
        )

    _run_async(_ingest_aguara_watch())


@main.command("ingest-clawsecure-registry")
@click.option("--limit", type=int, default=25, show_default=True)
@click.option("--max-pages", type=int, default=5, show_default=True)
@click.option("--base-url", type=str, default="https://www.clawsecure.ai", show_default=True)
@click.option("--all/--missing-only", default=False, help="Refresh even if scans already exist")
def ingest_clawsecure_registry(
    limit: int,
    max_pages: int,
    base_url: str,
    all: bool,
) -> None:
    """Fetch real ClawSecure registry rows and match them onto existing skills."""

    async def _ingest_clawsecure_registry():
        from agent_rep.ingest.service import ingest_clawsecure_registry_matches

        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await ingest_clawsecure_registry_matches(
                conn,
                base_url=base_url,
                limit=limit,
                max_pages=max_pages,
                only_missing=not all,
            )
        await pool.close()

        console.print(
            "[green]Fetched real ClawSecure registry matches[/green]: "
            f"{result.scans_inserted} scan(s) inserted"
        )
        console.print(
            f"Targets selected: {result.targets_selected}; "
            f"skipped: {result.skipped}; failed: {result.failed}"
        )

    _run_async(_ingest_clawsecure_registry())


@main.command("week2-report")
@click.option(
    "--holdout-only/--all-labeled",
    default=False,
    help="Use only holdout-labeled skills instead of all MALICIOUS/SAFE rows",
)
@click.option(
    "--exclude-derived-scanners/--allow-derived-scanners",
    default=True,
    help="Exclude scanners listed in ground_truth_derived_from during evaluation",
)
@click.option("--output", type=click.Path(), help="Optional file to write the report to")
def week2_report(
    holdout_only: bool,
    exclude_derived_scanners: bool,
    output: str | None,
) -> None:
    """Run the DB-backed Week 2 report."""

    async def _week2_report():
        from agent_rep.analysis.experiment import (
            render_week2_report,
            run_week2_experiment_from_db,
        )

        pool = await get_pool()
        async with pool.acquire() as conn:
            report = await run_week2_experiment_from_db(
                conn,
                holdout_only=holdout_only,
                exclude_ground_truth_derived=exclude_derived_scanners,
            )
        await pool.close()

        rendered = render_week2_report(report)
        if output:
            Path(output).write_text(f"{rendered}\n")
            console.print(f"[green]Wrote Week 2 report to {output}[/green]")
        console.print(rendered)

    _run_async(_week2_report())


@main.command("holdout-export")
@click.option("--output", type=click.Path(), required=True, help="JSON file to write")
@click.option("--malicious-limit", default=15, show_default=True, type=int)
@click.option("--safe-limit", default=15, show_default=True, type=int)
def holdout_export(output: str, malicious_limit: int, safe_limit: int) -> None:
    """Export candidate skills for manual holdout adjudication."""

    async def _holdout_export():
        from agent_rep.ingest.repository import load_holdout_candidates

        pool = await get_pool()
        async with pool.acquire() as conn:
            candidates = await load_holdout_candidates(
                conn,
                malicious_limit=malicious_limit,
                safe_limit=safe_limit,
            )
        await pool.close()

        payload = {
            "instructions": (
                "Fill reviewed_label as MALICIOUS, SAFE, or SUSPICIOUS. "
                "Use review_detail for reasoning. Set include_in_holdout=false for "
                "SUSPICIOUS or any item that should stay out of the evaluation set."
            ),
            "rubric": HOLDOUT_RUBRIC,
            "malicious_candidates": [
                {
                    **candidate.__dict__,
                    "reviewed_label": candidate.current_ground_truth_label,
                    "review_detail": candidate.current_ground_truth_detail,
                    "ground_truth_derived_from": [],
                    "include_in_holdout": False,
                }
                for candidate in candidates["malicious"]
            ],
            "safe_candidates": [
                {
                    **candidate.__dict__,
                    "reviewed_label": None,
                    "review_detail": None,
                    "ground_truth_derived_from": [],
                    "include_in_holdout": False,
                }
                for candidate in candidates["safe"]
            ],
        }
        Path(output).write_text(json.dumps(payload, indent=2) + "\n")
        console.print(
            f"[green]Wrote holdout review template to {output}[/green] "
            f"({len(candidates['malicious'])} malicious, {len(candidates['safe'])} safe)"
        )

    _run_async(_holdout_export())


@main.command("holdout-review")
@click.argument("skill_id")
@click.option("--output", type=click.Path(), help="Optional file to write JSON review context")
def holdout_review(skill_id: str, output: str | None) -> None:
    """Show structured review context for one candidate skill."""

    async def _holdout_review():
        from agent_rep.ingest.repository import load_holdout_review_package

        pool = await get_pool()
        async with pool.acquire() as conn:
            review = await load_holdout_review_package(conn, skill_id)
        await pool.close()

        payload = {
            "skill_id": review.skill_id,
            "registry": review.registry,
            "name": review.name,
            "version": review.version,
            "source_url": review.source_url,
            "description": review.description,
            "developer_github": review.developer_github,
            "dev_github_account_age_days": review.dev_github_account_age_days,
            "dev_github_public_repos": review.dev_github_public_repos,
            "dev_github_contributions_last_year": review.dev_github_contributions_last_year,
            "current_ground_truth_label": review.current_ground_truth_label,
            "current_ground_truth_source": review.current_ground_truth_source,
            "current_ground_truth_detail": review.current_ground_truth_detail,
            "current_ground_truth_derived_from": review.current_ground_truth_derived_from,
            "scans": review.scans,
        }
        if output:
            Path(output).write_text(json.dumps(payload, indent=2) + "\n")
            console.print(f"[green]Wrote holdout review context to {output}[/green]")

        console.print(f"[bold]Holdout Review:[/bold] {review.skill_id}")
        console.print(f"Source URL: {review.source_url or 'n/a'}")
        console.print(f"Developer GitHub: {review.developer_github or 'n/a'}")
        console.print(
            "Developer signals: "
            f"age_days={review.dev_github_account_age_days or 'n/a'}, "
            f"public_repos={review.dev_github_public_repos or 'n/a'}, "
            f"contributions_last_year={review.dev_github_contributions_last_year or 'n/a'}"
        )
        console.print(
            "Current label: "
            f"{review.current_ground_truth_label or 'none'} "
            f"from {review.current_ground_truth_source or 'n/a'}"
        )
        if review.current_ground_truth_detail:
            console.print(f"Current detail: {review.current_ground_truth_detail}")

        if review.scans:
            table = Table(title="Existing Scan Results (context only)")
            table.add_column("Scanner", style="cyan")
            table.add_column("Layer")
            table.add_column("Risk")
            table.add_column("Findings", justify="right")
            for scan in review.scans:
                table.add_row(
                    scan["scanner_name"],
                    scan["risk_layer"],
                    scan["risk_level"] or "CLEAN",
                    str(scan["findings_count"]),
                )
            console.print(table)
        else:
            console.print("[dim]No existing scan results recorded.[/dim]")

    _run_async(_holdout_review())


@main.command("holdout-apply")
@click.argument("review_file", type=click.Path(exists=True))
def holdout_apply(review_file: str) -> None:
    """Apply manually reviewed holdout decisions from a JSON file."""

    async def _holdout_apply():
        from agent_rep.ingest.base import GroundTruthLabel
        from agent_rep.ingest.repository import HoldoutDecision, apply_holdout_decisions

        payload = json.loads(Path(review_file).read_text())
        items = payload.get("decisions")
        if items is None:
            items = payload.get("malicious_candidates", []) + payload.get("safe_candidates", [])

        decisions: list[HoldoutDecision] = []
        skipped = 0
        for item in items:
            reviewed_label = item.get("reviewed_label")
            if not reviewed_label:
                skipped += 1
                continue

            try:
                label = GroundTruthLabel(reviewed_label)
            except ValueError as exc:
                raise click.ClickException(
                    "Invalid reviewed_label "
                    f"{reviewed_label!r} for {item.get('skill_id', '<unknown>')}. "
                    "Expected one of: MALICIOUS, SAFE, SUSPICIOUS, UNKNOWN."
                ) from exc
            include_in_holdout = item.get("include_in_holdout")
            if include_in_holdout is None:
                include_in_holdout = label in {
                    GroundTruthLabel.MALICIOUS,
                    GroundTruthLabel.SAFE,
                }

            decisions.append(
                HoldoutDecision(
                    skill_id=item["skill_id"],
                    label=label,
                    detail=item.get("review_detail"),
                    # Manual-review labels should not inherit source-derived scanner
                    # provenance from the exported candidate state.
                    derived_from=item.get("ground_truth_derived_from") or [],
                    in_holdout_set=bool(include_in_holdout),
                )
            )

        if not decisions:
            raise click.ClickException("No reviewed_label entries found in review file")

        pool = await get_pool()
        async with pool.acquire() as conn:
            count = await apply_holdout_decisions(conn, decisions)
        await pool.close()

        console.print(
            f"[green]Applied {count} holdout review decision(s)[/green] "
            f"(skipped {skipped} unlabeled item(s))"
        )

    _run_async(_holdout_apply())


@main.command("holdout-status")
def holdout_status() -> None:
    """Show current Week 2 holdout progress."""

    async def _holdout_status():
        from agent_rep.ingest.repository import load_holdout_status

        pool = await get_pool()
        async with pool.acquire() as conn:
            status = await load_holdout_status(conn)
        await pool.close()

        target_malicious = 15
        target_safe = 15

        console.print("[bold]Holdout Status[/bold]")
        console.print(
            f"Included: {status.holdout_total}/30 "
            f"(malicious={status.holdout_malicious}/{target_malicious}, "
            f"safe={status.holdout_safe}/{target_safe})"
        )
        console.print(
            f"Reviewed but excluded as suspicious: {status.reviewed_suspicious}"
        )
        console.print(
            "Candidate backlog: "
            f"malicious={status.pending_malicious_candidates}, "
            f"safe={status.pending_safe_candidates}"
        )

        remaining_malicious = max(0, target_malicious - status.holdout_malicious)
        remaining_safe = max(0, target_safe - status.holdout_safe)
        console.print(
            "Remaining to target: "
            f"malicious={remaining_malicious}, safe={remaining_safe}"
        )

    _run_async(_holdout_status())


@main.command("scan-enrich")
@click.option(
    "--scanner", "-s", "scanners", multiple=True,
    help="Scanner(s) to run. Omit for all.",
)
@click.option("--limit", "-n", type=int, help="Max skills to scan (global cap)")
@click.option("--parallel", "-p", default=5, type=int, help="Max parallel fetches/scans")
@click.option("--registry", default=None, help="Filter by registry")
@click.option("--dry-run", is_flag=True, help="Show what would be scanned without scanning")
@click.option(
    "--cache-dir", type=click.Path(),
    help="Cache directory for cloned sources",
)
def scan_enrich(
    scanners: tuple[str, ...],
    limit: int | None,
    parallel: int,
    registry: str | None,
    dry_run: bool,
    cache_dir: str | None,
) -> None:
    """End-to-end: query DB for skills, fetch source, run scanners, store results."""

    async def _scan_enrich():
        from agent_rep.scanners.manifest import build_manifest
        from agent_rep.scanners.source_fetcher import DEFAULT_CACHE_DIR

        cache = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR

        all_scanner_names = ["aguara", "cisco-skill", "cisco-mcp", "mcphound", "snyk"]
        scanner_names = list(scanners) if scanners else all_scanner_names

        for name in scanner_names:
            _get_scanner(name)

        pool = await get_pool()

        try:
            scanner_manifests: dict[str, list] = {}
            for name in scanner_names:
                entries = await build_manifest(
                    pool, name, max_age_days=7, limit=None, registry=registry
                )
                scanner_manifests[name] = entries

            all_entries = {
                entry.skill_id: entry
                for entries in scanner_manifests.values()
                for entry in entries
            }
            if limit is not None and len(all_entries) > limit:
                kept_ids = set(list(all_entries)[:limit])
                for name in scanner_manifests:
                    scanner_manifests[name] = [
                        entry for entry in scanner_manifests[name] if entry.skill_id in kept_ids
                    ]
            await _run_scan_for_entries(
                pool=pool,
                scanner_names=scanner_names,
                scanner_manifests=scanner_manifests,
                parallel=parallel,
                cache_dir=cache,
                dry_run=dry_run,
            )
        finally:
            await pool.close()

    _run_async(_scan_enrich())


@main.command("scan-emerging")
@click.option(
    "--source",
    "candidate_source",
    type=click.Choice(["clawhub", "skills_sh"]),
    default="clawhub",
    show_default=True,
    help="Which suspicious candidate queue to scan",
)
@click.option(
    "--scanner", "-s", "scanners", multiple=True,
    help="Scanner(s) to run. Omit for all.",
)
@click.option("--limit", "-n", default=25, show_default=True, type=int)
@click.option("--parallel", "-p", default=5, show_default=True, type=int)
@click.option("--max-account-age-days", type=int, help="Optional max account age filter")
@click.option(
    "--require-scans/--allow-no-scans",
    default=False,
    help="Only relevant for ClawHub candidates",
)
@click.option(
    "--known-github-only/--include-unknown-github",
    default=False,
    help="Only relevant for ClawHub candidates",
)
@click.option("--dry-run", is_flag=True, help="Show what would be scanned without scanning")
@click.option("--output", type=click.Path(), help="Optional JSON manifest output")
@click.option(
    "--cache-dir", type=click.Path(),
    help="Cache directory for cloned sources",
)
@click.option(
    "--max-scan-age-days",
    default=7,
    show_default=True,
    type=int,
    help="Skip skills already scanned by the same scanner within this many days",
)
def scan_emerging(
    candidate_source: str,
    scanners: tuple[str, ...],
    limit: int,
    parallel: int,
    max_account_age_days: int | None,
    require_scans: bool,
    known_github_only: bool,
    dry_run: bool,
    output: str | None,
    cache_dir: str | None,
    max_scan_age_days: int,
) -> None:
    """Scan a ranked suspicious cohort directly, using resolved repo roots."""

    async def _scan_emerging():
        from agent_rep.db import needs_scan
        from agent_rep.ingest.repository import (
            load_suspicious_clawhub_candidates,
            load_suspicious_skills_sh_candidates,
        )
        from agent_rep.scanners.manifest import ManifestEntry
        from agent_rep.scanners.source_fetcher import DEFAULT_CACHE_DIR

        cache = Path(cache_dir) if cache_dir else DEFAULT_CACHE_DIR
        all_scanner_names = ["aguara", "cisco-skill", "cisco-mcp", "mcphound", "snyk"]
        scanner_names = list(scanners) if scanners else all_scanner_names
        for name in scanner_names:
            _get_scanner(name)

        pool = await get_pool()
        try:
            async with pool.acquire() as conn:
                if candidate_source == "clawhub":
                    candidates = await load_suspicious_clawhub_candidates(
                        conn,
                        max_account_age_days=max_account_age_days or 30,
                        limit=limit,
                        require_scans=require_scans,
                        known_github_only=known_github_only,
                    )
                else:
                    candidates = await load_suspicious_skills_sh_candidates(
                        conn,
                        limit=limit,
                        max_account_age_days=max_account_age_days,
                    )

            manifest_entries: list[ManifestEntry] = []
            payload: list[dict[str, object]] = []
            for candidate in candidates:
                resolved_url = _normalize_git_source_url(candidate.source_url)
                payload.append(
                    {
                        "skill_id": candidate.skill_id,
                        "selection_source": candidate_source,
                        "original_source_url": candidate.source_url,
                        "resolved_source_url": resolved_url,
                    }
                )
                # Pass all entries through — _run_scan_for_entries handles
                # npm resolution for non-git URLs and metadata-only scanning
                manifest_entries.append(
                    ManifestEntry(
                        skill_id=candidate.skill_id,
                        source_url=resolved_url or candidate.source_url,
                        mcp_servers=getattr(candidate, "mcp_servers", None),
                        developer_github=getattr(candidate, "developer_github", None),
                    )
                )

            if output:
                Path(output).write_text(json.dumps(payload, indent=2) + "\n")
                console.print(f"[green]Wrote emerging scan manifest to {output}[/green]")

            scanner_manifests: dict[str, list[ManifestEntry]] = {}
            async with pool.acquire() as conn:
                for name in scanner_names:
                    filtered_entries: list[ManifestEntry] = []
                    for entry in manifest_entries:
                        if await needs_scan(
                            conn,
                            entry.skill_id,
                            name,
                            max_age_days=max_scan_age_days,
                        ):
                            filtered_entries.append(entry)
                    scanner_manifests[name] = filtered_entries

            await _run_scan_for_entries(
                pool=pool,
                scanner_names=scanner_names,
                scanner_manifests=scanner_manifests,
                parallel=parallel,
                cache_dir=cache,
                dry_run=dry_run,
                max_scan_age_days=max_scan_age_days,
            )
        finally:
            await pool.close()

    _run_async(_scan_emerging())


@main.command("ingest-github-profiles")
@click.option("--registry", type=str, help="Only enrich skills from this registry")
@click.option("--limit", default=100, show_default=True, type=int)
@click.option(
    "--missing-only/--all",
    default=True,
    help="Only fetch profiles for skills without existing GitHub enrichment",
)
@click.option(
    "--github-graphql-url",
    type=str,
    help="GitHub GraphQL URL",
)
@click.option(
    "--github-token",
    type=str,
    help="GitHub token override (otherwise use GITHUB_TOKEN)",
)
def ingest_github_profiles(
    registry: str | None,
    limit: int,
    missing_only: bool,
    github_graphql_url: str | None,
    github_token: str | None,
) -> None:
    """Fetch GitHub profile signals for developers already seen in the skills table."""

    async def _ingest_github_profiles():
        from agent_rep.ingest.api_clients import PublicApiConfig
        from agent_rep.ingest.service import ingest_github_profiles_for_skills

        env_config = PublicApiConfig.from_env()
        token = github_token or env_config.github_token
        graphql_url = github_graphql_url or env_config.github_graphql_url
        if not token:
            raise click.ClickException("Set GITHUB_TOKEN or pass --github-token")

        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await ingest_github_profiles_for_skills(
                conn,
                graphql_url=graphql_url or "https://api.github.com/graphql",
                token=token,
                registry=registry,
                only_missing=missing_only,
                limit=limit,
            )
        await pool.close()

        if not result.source_ids:
            console.print("[yellow]No matching GitHub logins found to enrich.[/yellow]")
            return

        console.print(
            f"[green]Fetched {result.sources_loaded} GitHub source(s)[/green]: "
            f"{', '.join(result.source_ids)}"
        )
        console.print(
            "Rows written: "
            f"{result.skills_upserted} skills, "
            f"{result.scans_inserted} scans, "
            f"{result.github_profiles_applied} GitHub profile updates"
        )

    _run_async(_ingest_github_profiles())


@main.command("enhance-clawhub-owners")
@click.option("--top-n", default=100, show_default=True, type=int)
@click.option(
    "--clawhub-url",
    type=str,
    help="ClawHub API base/listing URL (otherwise use CLAWHUB_URL)",
)
@click.option(
    "--clawhub-token",
    type=str,
    help="ClawHub token override (otherwise use CLAWHUB_TOKEN)",
)
@click.option(
    "--concurrency",
    default=2,
    show_default=True,
    type=int,
    help="Concurrent ClawHub detail requests for targeted owner enrichment",
)
def enhance_clawhub_owners_command(
    top_n: int,
    clawhub_url: str | None,
    clawhub_token: str | None,
    concurrency: int,
) -> None:
    """Fetch ClawHub owner handles for the most popular weak-provenance skills."""

    async def _enhance_clawhub_owners():
        from agent_rep.ingest.api_clients import PublicApiConfig
        from agent_rep.ingest.service import enhance_clawhub_owners

        env_config = PublicApiConfig.from_env()
        url = clawhub_url or env_config.clawhub_url
        token = clawhub_token or env_config.clawhub_token
        if not url:
            raise click.ClickException("Set CLAWHUB_URL or pass --clawhub-url")

        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await enhance_clawhub_owners(
                conn,
                clawhub_url=url,
                token=token,
                top_n=top_n,
                concurrency=concurrency,
            )
        await pool.close()

        console.print(
            "[green]Enhanced ClawHub owners[/green]: "
            f"{result.owners_cached}/{result.candidates_selected} cached, "
            f"{result.owners_applied} applied to skills"
        )

    _run_async(_enhance_clawhub_owners())


@main.command("ingest-github-repos")
@click.option("--registry", type=str, help="Only enrich repos for this registry")
@click.option("--limit", default=100, show_default=True, type=int)
@click.option(
    "--missing-only/--all",
    "missing_only",
    default=True,
    help="Only fetch repos missing metadata (default) or refresh all derived repos",
)
@click.option(
    "--github-token",
    type=str,
    help="GitHub token override (otherwise use GITHUB_TOKEN)",
)
def ingest_github_repos(
    registry: str | None,
    limit: int,
    missing_only: bool,
    github_token: str | None,
) -> None:
    """Fetch GitHub repository credibility signals for skills already in the DB."""

    async def _ingest_github_repos():
        from agent_rep.ingest.api_clients import PublicApiConfig
        from agent_rep.ingest.service import ingest_github_repositories_for_skills

        env_config = PublicApiConfig.from_env()
        token = github_token or env_config.github_token
        if not token:
            raise click.ClickException("Set GITHUB_TOKEN or pass --github-token")

        pool = await get_pool()
        async with pool.acquire() as conn:
            result = await ingest_github_repositories_for_skills(
                conn,
                token=token,
                registry=registry,
                only_missing=missing_only,
                limit=limit,
            )
        await pool.close()

        if result.repos_requested == 0:
            console.print("[yellow]No matching GitHub repositories found to enrich.[/yellow]")
            return

        console.print(
            f"[green]Fetched GitHub repo metadata[/green]: "
            f"{result.repos_updated}/{result.repos_requested} repositories updated"
        )

    _run_async(_ingest_github_repos())


@main.command("sus-clawhub")
@click.option("--max-account-age-days", default=30, show_default=True, type=int)
@click.option("--limit", default=25, show_default=True, type=int)
@click.option(
    "--require-scans/--allow-no-scans",
    default=False,
    help="Only show skills with recorded scan signals",
)
@click.option(
    "--known-github-only/--include-unknown-github",
    default=False,
    help="Only include skills with known GitHub profile data",
)
@click.option("--output", type=click.Path(), help="Optional JSON file to write")
def suspicious_clawhub(
    max_account_age_days: int,
    limit: int,
    require_scans: bool,
    known_github_only: bool,
    output: str | None,
) -> None:
    """Show suspicious ClawHub skills from young maintainer accounts."""

    async def _suspicious_clawhub():
        from agent_rep.ingest.repository import load_suspicious_clawhub_candidates

        pool = await get_pool()
        async with pool.acquire() as conn:
            candidates = await load_suspicious_clawhub_candidates(
                conn,
                max_account_age_days=max_account_age_days,
                limit=limit,
                require_scans=require_scans,
                known_github_only=known_github_only,
            )
        await pool.close()

        payload = [candidate.__dict__ for candidate in candidates]
        if output:
            Path(output).write_text(json.dumps(payload, indent=2) + "\n")
            console.print(f"[green]Wrote suspicious ClawHub candidates to {output}[/green]")

        if not candidates:
            console.print("[yellow]No suspicious ClawHub candidates matched the filters.[/yellow]")
            return

        table = Table(
            title=(
                "Suspicious ClawHub Candidates "
                f"(current top-downloads cohort, account age <= {max_account_age_days} days)"
            )
        )
        table.add_column("Skill", style="cyan")
        table.add_column("GitHub")
        table.add_column("Age(d)", justify="right")
        table.add_column("Repos", justify="right")
        table.add_column("Installs", justify="right")
        table.add_column("Downloads", justify="right")
        table.add_column("Stars", justify="right")
        table.add_column("Max Risk")
        table.add_column("Scanners")

        for candidate in candidates:
            table.add_row(
                candidate.skill_id,
                candidate.developer_github or "n/a",
                _display_value(candidate.dev_github_account_age_days, unknown="n/a"),
                _display_value(candidate.dev_github_public_repos, unknown="n/a"),
                _display_value(candidate.installs_current, unknown="-"),
                _display_value(candidate.downloads, unknown="-"),
                _display_value(candidate.popularity_stars, unknown="-"),
                candidate.max_risk_level or "n/a",
                ", ".join(candidate.scanners) or "none",
            )
        console.print(table)

    _run_async(_suspicious_clawhub())


@main.command("sus-skills-sh")
@click.option("--limit", default=25, show_default=True, type=int)
@click.option(
    "--max-account-age-days",
    type=int,
    help="Optional max GitHub account age filter for maintainer triage",
)
@click.option("--output", type=click.Path(), help="Optional JSON file to write")
def suspicious_skills_sh(
    limit: int,
    max_account_age_days: int | None,
    output: str | None,
) -> None:
    """Show suspicious skills.sh skills ranked by scanner plus maintainer signals."""

    async def _suspicious_skills_sh():
        from agent_rep.ingest.repository import load_suspicious_skills_sh_candidates

        pool = await get_pool()
        async with pool.acquire() as conn:
            candidates = await load_suspicious_skills_sh_candidates(
                conn,
                limit=limit,
                max_account_age_days=max_account_age_days,
            )
        await pool.close()

        payload = [candidate.__dict__ for candidate in candidates]
        if output:
            Path(output).write_text(json.dumps(payload, indent=2) + "\n")
            console.print(f"[green]Wrote suspicious skills.sh candidates to {output}[/green]")

        if not candidates:
            console.print(
                "[yellow]No suspicious skills.sh candidates matched the filters.[/yellow]"
            )
            return

        title = "Suspicious skills.sh Candidates"
        if max_account_age_days is not None:
            title += f" (account age <= {max_account_age_days} days)"
        table = Table(title=title)
        table.add_column("Skill", style="cyan")
        table.add_column("GitHub")
        table.add_column("Owner")
        table.add_column("Age (days)", justify="right")
        table.add_column("Repos", justify="right")
        table.add_column("Members", justify="right")
        table.add_column("Stars", justify="right")
        table.add_column("Signals", justify="right")
        table.add_column("Risk")
        table.add_column("Score", justify="right")
        table.add_column("Scanners")

        for candidate in candidates:
            table.add_row(
                candidate.skill_id,
                candidate.developer_github or "-",
                candidate.github_owner_type or "?",
                _display_value(candidate.dev_github_account_age_days),
                _display_value(candidate.dev_github_public_repos),
                _display_value(candidate.dev_github_org_members, unknown="-"),
                _display_value(candidate.repo_stars, unknown="-"),
                str(candidate.scanner_count),
                candidate.max_risk_level or "-",
                f"{candidate.max_risk_score:.2f}" if candidate.max_risk_score is not None else "-",
                ", ".join(candidate.scanners) or "-",
            )
        console.print(table)

    _run_async(_suspicious_skills_sh())


@main.command("skills-sh-signal-report")
@click.option("--top-n", default=25, show_default=True, type=int)
@click.option(
    "--max-account-age-days",
    type=int,
    help="Optional max GitHub account age filter for maintainer triage",
)
@click.option("--output", type=click.Path(), help="Optional JSON file to write")
def skills_sh_signal_report(
    top_n: int,
    max_account_age_days: int | None,
    output: str | None,
) -> None:
    """Show how many top skills.sh candidates require combined scanner and provenance signals."""

    async def _skills_sh_signal_report():
        from agent_rep.ingest.repository import build_skills_sh_signal_report

        pool = await get_pool()
        async with pool.acquire() as conn:
            report = await build_skills_sh_signal_report(
                conn,
                top_n=top_n,
                max_account_age_days=max_account_age_days,
            )
        await pool.close()

        payload = {
            "top_n": report.top_n,
            "total_candidates": report.total_candidates,
            "combined_only_count": report.combined_only_count,
            "combined_only_share": report.combined_only_share,
            "aggregated_unique_count": report.aggregated_unique_count,
            "aggregated_unique_share": report.aggregated_unique_share,
            "disagreement_count": report.disagreement_count,
            "disagreement_share": report.disagreement_share,
            "single_source_top_counts": report.single_source_top_counts,
            "single_source_overlap_counts": report.single_source_overlap_counts,
            "rows": [row.__dict__ for row in report.rows],
        }
        if output:
            Path(output).write_text(json.dumps(payload, indent=2) + "\n")
            console.print(f"[green]Wrote skills.sh signal report to {output}[/green]")

        console.print("[bold]skills.sh Combined Signal Report[/bold]")
        console.print(
            f"Top {report.top_n}: {report.combined_only_count} "
            f"({report.combined_only_share:.0%}) require combined scanner + provenance signals"
        )
        console.print(
            f"Top {report.top_n}: {report.aggregated_unique_count} "
            f"({report.aggregated_unique_share:.0%}) are novel to the aggregated ranking"
        )
        console.print(
            f"Top {report.top_n}: {report.disagreement_count} "
            f"({report.disagreement_share:.0%}) show scanner disagreement"
        )
        console.print(f"Total candidate pool: {report.total_candidates}")
        console.print(
            "Single-source overlap: "
            + ", ".join(
                f"{scanner}={report.single_source_overlap_counts.get(scanner, 0)}"
                for scanner in sorted(report.single_source_overlap_counts)
            )
        )

        table = Table(title=f"Top {report.top_n} Combined Ranking")
        table.add_column("Rank", justify="right")
        table.add_column("Skill", style="cyan")
        table.add_column("Signals", justify="right")
        table.add_column("Owner")
        table.add_column("Age", justify="right")
        table.add_column("Repos", justify="right")
        table.add_column("Members", justify="right")
        table.add_column("Stars", justify="right")
        table.add_column("Risk")
        table.add_column("Scanner Rank", justify="right")
        table.add_column("Prov Rank", justify="right")
        table.add_column("Single Src")
        table.add_column("Disagree")
        table.add_column("Combined?")

        for row in report.rows:
            table.add_row(
                str(row.combined_rank),
                row.skill_id,
                str(row.scanner_count),
                row.github_owner_type or "?",
                _display_value(row.dev_github_account_age_days),
                _display_value(row.dev_github_public_repos),
                _display_value(row.dev_github_org_members, unknown="-"),
                _display_value(row.repo_stars, unknown="-"),
                row.max_risk_level or "-",
                str(row.scanner_only_rank),
                str(row.provenance_only_rank),
                ", ".join(row.single_source_hits) if row.single_source_hits else "none",
                "yes" if row.scanner_disagreement else "no",
                "yes" if row.requires_combined_signals else "no",
            )
        console.print(table)

    _run_async(_skills_sh_signal_report())


@main.command("fp-analysis-report")
@click.argument("review_file", type=click.Path(exists=True))
@click.option("--output", type=click.Path(), help="Optional JSON file to write the report to")
def fp_analysis_report(review_file: str, output: str | None) -> None:
    """Run Criterion 4 false-positive amplification analysis from reviewer impressions."""

    async def _fp_analysis_report():
        from agent_rep.analysis.fp_analysis import (
            build_false_positive_analysis_report,
            parse_reviewer_impressions,
        )
        from agent_rep.ingest.repository import load_reviewed_skill_analysis_dataset

        payload = json.loads(Path(review_file).read_text())
        impressions = parse_reviewer_impressions(payload)

        pool = await get_pool()
        async with pool.acquire() as conn:
            dataset = await load_reviewed_skill_analysis_dataset(
                conn,
                [impression.skill_id for impression in impressions],
            )
        await pool.close()

        report = build_false_positive_analysis_report(dataset, impressions)

        if output:
            serialized = {
                "reviewer_count": report.reviewer_count,
                "decisive_reviews": report.decisive_reviews,
                "concern_reviews": report.concern_reviews,
                "noise_reviews": report.noise_reviews,
                "ambiguous_reviews": report.ambiguous_reviews,
                "scanners": report.scanners,
                "per_scanner_precision": [item.__dict__ for item in report.per_scanner_precision],
                "flag_thresholds": [item.__dict__ for item in report.flag_thresholds],
                "correlation_matrix": [item.__dict__ for item in report.correlation_matrix],
                "aggregation_strategies": [
                    {
                        **item.__dict__,
                        "details": item.details,
                    }
                    for item in report.aggregation_strategies
                ],
                "best_individual_precision": (
                    report.best_individual_precision.__dict__
                    if report.best_individual_precision
                    else None
                ),
                "best_strategy": report.best_strategy.__dict__ if report.best_strategy else None,
            }
            Path(output).write_text(json.dumps(serialized, indent=2) + "\n")
            console.print(f"[green]Wrote false-positive analysis report to {output}[/green]")

        console.print("[bold]False Positive Amplification Report[/bold]")
        console.print(
            f"Reviews: {report.reviewer_count} "
            f"(decisive={report.decisive_reviews}, concern={report.concern_reviews}, "
            f"noise={report.noise_reviews}, ambiguous={report.ambiguous_reviews})"
        )
        if (
            report.best_individual_precision
            and report.best_individual_precision.precision is not None
        ):
            console.print(
                "Best individual scanner precision: "
                f"{report.best_individual_precision.scanner_name} "
                f"({report.best_individual_precision.precision:.0%})"
            )
        if report.best_strategy and report.best_strategy.concern_rate is not None:
            console.print(
                "Best aggregation strategy: "
                f"{report.best_strategy.strategy_name} "
                f"({report.best_strategy.concern_rate:.0%} confirmed-concern rate)"
            )

        scanner_table = Table(title="Per-Scanner Precision")
        scanner_table.add_column("Scanner")
        scanner_table.add_column("Flags")
        scanner_table.add_column("Concern")
        scanner_table.add_column("Noise")
        scanner_table.add_column("Ambiguous")
        scanner_table.add_column("Precision")
        for item in report.per_scanner_precision:
            scanner_table.add_row(
                item.scanner_name,
                str(item.flags_reviewed),
                str(item.concern_flags),
                str(item.noise_flags),
                str(item.ambiguous_flags),
                f"{item.precision:.0%}" if item.precision is not None else "n/a",
            )
        console.print(scanner_table)

        threshold_table = Table(title="Flag Threshold Analysis")
        threshold_table.add_column("Min Flags")
        threshold_table.add_column("Skills")
        threshold_table.add_column("Concern")
        threshold_table.add_column("Noise")
        threshold_table.add_column("Ambiguous")
        threshold_table.add_column("Concern Rate")
        for item in report.flag_thresholds:
            threshold_table.add_row(
                str(item.min_flags),
                str(item.skills_flagged),
                str(item.concern_count),
                str(item.noise_count),
                str(item.ambiguous_count),
                f"{item.concern_rate:.0%}" if item.concern_rate is not None else "n/a",
            )
        console.print(threshold_table)

        strategy_table = Table(title="Aggregation Strategy Comparison")
        strategy_table.add_column("Strategy")
        strategy_table.add_column("Skills")
        strategy_table.add_column("Concern")
        strategy_table.add_column("Noise")
        strategy_table.add_column("Ambiguous")
        strategy_table.add_column("Concern Rate")
        for item in report.aggregation_strategies:
            strategy_table.add_row(
                item.strategy_name,
                str(item.skills_flagged),
                str(item.concern_count),
                str(item.noise_count),
                str(item.ambiguous_count),
                f"{item.concern_rate:.0%}" if item.concern_rate is not None else "n/a",
            )
        console.print(strategy_table)

        correlation_table = Table(title="Scanner Correlation Matrix")
        correlation_table.add_column("Scanner A")
        correlation_table.add_column("Scanner B")
        correlation_table.add_column("Overlap")
        correlation_table.add_column("Phi")
        for item in report.correlation_matrix:
            correlation_table.add_row(
                item.scanner_a,
                item.scanner_b,
                str(item.overlap_count),
                f"{item.phi_correlation:.2f}" if item.phi_correlation is not None else "n/a",
            )
        console.print(correlation_table)

    _run_async(_fp_analysis_report())


@main.command()
@click.argument("output_path", type=click.Path())
@click.option("--format", "fmt", type=click.Choice(["csv", "json"]), default="csv")
@click.option("--registry", help="Filter by registry")
@click.option("--risk-level", help="Filter by risk level")
@click.option("--ground-truth", help="Filter by ground truth label")
def export(
    output_path: str,
    fmt: str,
    registry: str | None,
    risk_level: str | None,
    ground_truth: str | None,
) -> None:
    """Export dataset as CSV or JSON."""

    async def _export():
        from agent_rep.report.dataset_export import export_dataset

        pool = await get_pool()
        async with pool.acquire() as conn:
            count = await export_dataset(
                conn,
                Path(output_path),
                fmt=fmt,
                registry=registry,
                risk_level=risk_level,
                ground_truth=ground_truth,
            )
        await pool.close()
        console.print(f"[green]Exported {count} rows to {output_path}[/green]")

    _run_async(_export())


@main.command()
def stats() -> None:
    """Show summary statistics for blog post."""

    async def _stats():
        from agent_rep.report.blog_stats import compute_stats, format_stats_markdown

        pool = await get_pool()
        async with pool.acquire() as conn:
            dataset_stats = await compute_stats(conn)
        await pool.close()

        md = format_stats_markdown(dataset_stats)
        console.print(md)

    _run_async(_stats())


if __name__ == "__main__":
    main()
