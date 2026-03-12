"""Generate human-readable evidence chains for HIGH-risk skills.

Used by CLI `check` command and blog post narratives.

Ownership: Claude Code (ccode-spike branch)
"""

from __future__ import annotations

from dataclasses import dataclass

import asyncpg


@dataclass
class EvidenceChain:
    """A human-readable evidence chain for a skill."""

    skill_id: str
    risk_level: str
    signals: list[str]  # ordered list of human-readable signal descriptions
    summary: str  # one-line summary

    def render(self) -> str:
        """Render as a multi-line string."""
        lines = [f"Evidence chain for {self.skill_id} [{self.risk_level}]:", ""]
        for i, signal in enumerate(self.signals, 1):
            lines.append(f"  {i}. {signal}")
        lines.extend(["", f"Summary: {self.summary}"])
        return "\n".join(lines)


async def build_evidence_chain(
    conn: asyncpg.Connection,
    skill_id: str,
) -> EvidenceChain | None:
    """Build an evidence chain for a skill from scan results and developer profile.

    Returns None if no scan data exists for this skill.
    """
    # Fetch skill info
    skill = await conn.fetchrow(
        "SELECT * FROM skills WHERE id = $1", skill_id
    )
    if not skill:
        return None

    # Fetch all scan results
    scan_rows = await conn.fetch(
        """
        SELECT scanner_name, risk_layer, risk_level, findings_count, findings,
               scan_timestamp
        FROM scan_results
        WHERE skill_id = $1
        ORDER BY scan_timestamp DESC
        """,
        skill_id,
    )

    if not scan_rows and not skill.get("ground_truth_label"):
        return None

    signals: list[str] = []
    worst_level = "CLEAN"
    level_priority = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "CLEAN": 0}

    # Scanner signals
    for row in scan_rows:
        scanner = row["scanner_name"]
        layer = row["risk_layer"]
        level = row["risk_level"] or "CLEAN"
        count = row["findings_count"]

        if level_priority.get(level, 0) > level_priority.get(worst_level, 0):
            worst_level = level

        if count > 0:
            # Extract top finding categories from JSONB
            findings = row["findings"]
            if isinstance(findings, str):
                import json
                findings = json.loads(findings)

            if findings:
                categories = list({f.get("category", "unknown") for f in findings})
                cat_str = ", ".join(categories[:3])
                signals.append(
                    f"Flagged by {scanner} for {cat_str} at {layer} "
                    f"({count} finding{'s' if count != 1 else ''})"
                )
            else:
                signals.append(
                    f"Flagged by {scanner} at {layer} "
                    f"with {count} finding{'s' if count != 1 else ''}"
                )
        else:
            signals.append(f"Clean scan by {scanner} at {layer}")

    # Developer profile signals
    account_age = skill.get("dev_github_account_age_days")
    if account_age is not None:
        if account_age < 30:
            signals.append(f"Developer account is {account_age} days old (very new)")
        elif account_age < 90:
            signals.append(f"Developer account is {account_age} days old (relatively new)")

    pub_repos = skill.get("dev_github_public_repos")
    if pub_repos is not None and pub_repos < 3:
        signals.append(f"Developer has only {pub_repos} public repositories")

    skills_published = skill.get("dev_skills_published")
    if skills_published is not None:
        plural = "s" if skills_published != 1 else ""
        signals.append(f"Developer has published {skills_published} skill{plural}")

    # Ground truth
    gt_label = skill.get("ground_truth_label")
    if gt_label:
        gt_source = skill.get("ground_truth_source", "unknown source")
        gt_detail = skill.get("ground_truth_detail", "")
        detail_str = f": {gt_detail}" if gt_detail else ""
        signals.append(f"Ground truth: {gt_label} (via {gt_source}{detail_str})")

    # Build summary
    scanner_count = len(scan_rows)
    flagged_count = sum(1 for r in scan_rows if (r["findings_count"] or 0) > 0)
    summary = f"Assessed by {scanner_count} scanner{'s' if scanner_count != 1 else ''}"
    if flagged_count:
        summary += f", flagged by {flagged_count}"
    if account_age is not None and account_age < 90:
        summary += f"; developer account {account_age}d old"
    if gt_label:
        summary += f"; ground truth: {gt_label}"
    summary += "."

    return EvidenceChain(
        skill_id=skill_id,
        risk_level=worst_level,
        signals=signals,
        summary=summary,
    )
