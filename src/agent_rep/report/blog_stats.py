"""Compute and format key statistics for the blog post.

Ownership: Claude Code (ccode-spike branch)
"""

from __future__ import annotations

from dataclasses import dataclass

import asyncpg


@dataclass
class DatasetStats:
    """Summary statistics for the dataset."""

    total_skills: int
    skills_by_registry: dict[str, int]
    skills_with_ground_truth: int
    ground_truth_breakdown: dict[str, int]  # label -> count

    total_scans: int
    scanners_used: list[str]
    scanner_coverage: dict[str, int]  # scanner -> skills scanned

    # Agreement metrics (populated once analysis pipeline provides them)
    agreement_rate: float | None = None
    disagreement_rate: float | None = None
    per_scanner_recall: dict[str, float] | None = None
    per_scanner_fpr: dict[str, float] | None = None

    # Top findings
    top_finding_categories: list[tuple[str, int]] | None = None


async def compute_stats(conn: asyncpg.Connection) -> DatasetStats:
    """Compute summary statistics from the database."""

    # Total skills
    total_skills = await conn.fetchval("SELECT COUNT(*) FROM skills")

    # Skills by registry
    rows = await conn.fetch(
        "SELECT registry, COUNT(*) AS cnt FROM skills GROUP BY registry ORDER BY cnt DESC"
    )
    skills_by_registry = {r["registry"]: r["cnt"] for r in rows}

    # Ground truth coverage
    skills_with_gt = await conn.fetchval(
        "SELECT COUNT(*) FROM skills WHERE ground_truth_label IS NOT NULL"
    )
    gt_rows = await conn.fetch(
        "SELECT ground_truth_label, COUNT(*) AS cnt FROM skills "
        "WHERE ground_truth_label IS NOT NULL GROUP BY ground_truth_label"
    )
    gt_breakdown = {r["ground_truth_label"]: r["cnt"] for r in gt_rows}

    # Total scans
    total_scans = await conn.fetchval("SELECT COUNT(*) FROM scan_results")

    # Scanners used
    scanner_rows = await conn.fetch(
        "SELECT DISTINCT scanner_name FROM scan_results ORDER BY scanner_name"
    )
    scanners_used = [r["scanner_name"] for r in scanner_rows]

    # Coverage per scanner
    cov_rows = await conn.fetch(
        "SELECT scanner_name, COUNT(DISTINCT skill_id) AS cnt "
        "FROM scan_results GROUP BY scanner_name"
    )
    scanner_coverage = {r["scanner_name"]: r["cnt"] for r in cov_rows}

    # Top finding categories
    cat_rows = await conn.fetch(
        """
        SELECT f->>'category' AS category, COUNT(*) AS cnt
        FROM scan_results, jsonb_array_elements(findings) AS f
        GROUP BY category
        ORDER BY cnt DESC
        LIMIT 20
        """
    )
    top_categories = [(r["category"], r["cnt"]) for r in cat_rows]

    return DatasetStats(
        total_skills=total_skills,
        skills_by_registry=skills_by_registry,
        skills_with_ground_truth=skills_with_gt,
        ground_truth_breakdown=gt_breakdown,
        total_scans=total_scans,
        scanners_used=scanners_used,
        scanner_coverage=scanner_coverage,
        top_finding_categories=top_categories,
    )


def format_stats_markdown(stats: DatasetStats) -> str:
    """Format stats as a markdown summary for the blog post."""
    lines = [
        "# Agent Reputation Dataset Statistics",
        "",
        f"**Total skills:** {stats.total_skills:,}",
        f"**Skills with ground truth:** {stats.skills_with_ground_truth:,}",
        f"**Total scan results:** {stats.total_scans:,}",
        f"**Scanners used:** {len(stats.scanners_used)}",
        "",
        "## Skills by Registry",
        "",
    ]

    for registry, count in stats.skills_by_registry.items():
        lines.append(f"- {registry}: {count:,}")

    lines.extend(["", "## Ground Truth Breakdown", ""])
    for label, count in stats.ground_truth_breakdown.items():
        lines.append(f"- {label}: {count:,}")

    lines.extend(["", "## Scanner Coverage", ""])
    for scanner, count in stats.scanner_coverage.items():
        lines.append(f"- {scanner}: {count:,} skills")

    if stats.top_finding_categories:
        lines.extend(["", "## Top Finding Categories", ""])
        for category, count in stats.top_finding_categories[:10]:
            lines.append(f"- {category}: {count:,}")

    if stats.per_scanner_recall:
        lines.extend(["", "## Per-Scanner Recall", ""])
        for scanner, recall in stats.per_scanner_recall.items():
            lines.append(f"- {scanner}: {recall:.1%}")

    if stats.agreement_rate is not None:
        lines.extend([
            "",
            "## Scanner Agreement",
            "",
            f"- Agreement rate: {stats.agreement_rate:.1%}",
            f"- Disagreement rate: {stats.disagreement_rate:.1%}",
        ])

    lines.append("")
    return "\n".join(lines)
