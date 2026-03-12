"""Export skills + scan_results as CSV and JSON.

Filterable by registry, risk level, and ground truth label.

Ownership: Claude Code (ccode-spike branch)
"""

from __future__ import annotations

import csv
import json
from io import StringIO
from pathlib import Path

import asyncpg

EXPORT_QUERY = """
SELECT
    s.id AS skill_id,
    s.content_hash,
    s.registry,
    s.name,
    s.version,
    s.source_url,
    s.ground_truth_label,
    s.ground_truth_source,
    s.ground_truth_detail,
    s.dev_github_account_age_days,
    s.dev_github_public_repos,
    s.dev_github_contributions_last_year,
    s.dev_skills_published,
    sr.scanner_name,
    sr.scanner_version,
    sr.risk_layer,
    sr.scan_timestamp,
    sr.risk_score,
    sr.risk_level,
    sr.findings_count,
    sr.findings
FROM skills s
LEFT JOIN scan_results sr ON s.id = sr.skill_id
WHERE 1=1
"""


def _build_query(
    *,
    registry: str | None = None,
    risk_level: str | None = None,
    ground_truth: str | None = None,
) -> tuple[str, list]:
    """Build filtered export query with parameterized filters."""
    query = EXPORT_QUERY
    params: list = []
    idx = 1

    if registry:
        query += f" AND s.registry = ${idx}"
        params.append(registry)
        idx += 1
    if risk_level:
        query += f" AND sr.risk_level = ${idx}"
        params.append(risk_level)
        idx += 1
    if ground_truth:
        query += f" AND s.ground_truth_label = ${idx}"
        params.append(ground_truth)
        idx += 1

    query += " ORDER BY s.id, sr.scanner_name"
    return query, params


async def export_dataset(
    conn: asyncpg.Connection,
    output_path: Path,
    *,
    fmt: str = "csv",
    registry: str | None = None,
    risk_level: str | None = None,
    ground_truth: str | None = None,
) -> int:
    """Export dataset to a file. Returns number of rows exported.

    Args:
        conn: Database connection.
        output_path: Destination file path.
        fmt: "csv" or "json".
        registry: Filter by registry name.
        risk_level: Filter by risk level.
        ground_truth: Filter by ground truth label.
    """
    query, params = _build_query(
        registry=registry, risk_level=risk_level, ground_truth=ground_truth
    )
    rows = await conn.fetch(query, *params)

    if fmt == "json":
        return _write_json(rows, output_path)
    else:
        return _write_csv(rows, output_path)


def _row_to_dict(row: asyncpg.Record) -> dict:
    """Convert a database record to a serializable dict."""
    d = dict(row)
    # Convert datetime to ISO string
    for key in ("scan_timestamp",):
        if key in d and d[key] is not None:
            d[key] = d[key].isoformat()
    # Parse findings JSONB if it's a string
    if "findings" in d and isinstance(d["findings"], str):
        d["findings"] = json.loads(d["findings"])
    return d


def _write_json(rows: list[asyncpg.Record], output_path: Path) -> int:
    """Write rows as JSON array."""
    data = [_row_to_dict(r) for r in rows]
    output_path.write_text(json.dumps(data, indent=2, default=str))
    return len(data)


def _write_csv(rows: list[asyncpg.Record], output_path: Path) -> int:
    """Write rows as CSV."""
    if not rows:
        output_path.write_text("")
        return 0

    # Flatten findings for CSV
    fieldnames = [
        "skill_id", "content_hash", "registry", "name", "version", "source_url",
        "ground_truth_label", "ground_truth_source", "ground_truth_detail",
        "dev_github_account_age_days", "dev_github_public_repos",
        "dev_github_contributions_last_year", "dev_skills_published",
        "scanner_name", "scanner_version", "risk_layer", "scan_timestamp",
        "risk_score", "risk_level", "findings_count", "findings",
    ]

    buf = StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, extrasaction="ignore")
    writer.writeheader()

    for row in rows:
        d = _row_to_dict(row)
        # Serialize findings as JSON string for CSV
        if "findings" in d and not isinstance(d["findings"], str):
            d["findings"] = json.dumps(d["findings"])
        writer.writerow(d)

    output_path.write_text(buf.getvalue())
    return len(rows)
