"""Helpers for ingesting hosted scanner result pages."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from html import unescape
from typing import Any
from urllib.parse import urlparse

from agent_rep.ingest.base import build_scan_result
from agent_rep.models import Finding, RiskLayer, Severity

_SKILLS_SH_PAGE_RISK_RE = re.compile(r"Risk Level:\s*([A-Z]+)")
_SKILLS_SH_PAGE_ANALYZED_RE = re.compile(
    r"Analyzed</dt><dd[^>]*>([^<]+)</dd>",
    re.IGNORECASE,
)
_SKILLS_SH_FULL_ANALYSIS_RE = re.compile(
    r'"dangerouslySetInnerHTML":\{"__html":"(.*?)"\}',
    re.DOTALL,
)
_SKILLS_SH_FULL_ANALYSIS_ESCAPED_RE = re.compile(
    r'__html\\":\\"(.*?)\\"',
    re.DOTALL,
)

_AGUARA_META_RE = re.compile(
    (
        r"Score:\s*(\d+)/100\s*\(Grade\s*([A-F])\)\.\s*"
        r"(No security issues found\.|(\d+)\s+finding\(s\)\s+detected\.)"
    ),
    re.IGNORECASE,
)
_AGUARA_DATE_FIELD_RE = re.compile(
    (
        r'<p class="text-xs text-gray-500 mb-1">'
        r"(First Seen|Last Scanned|Findings|Score)</p>\s*"
        r'<p class="text-sm text-gray-300 font-mono">'
        r'(?:<span class="font-bold text-white">)?(.*?)(?:</span>)?</p>'
    ),
    re.DOTALL,
)
_AGUARA_FINDING_RE = re.compile(
    r"<div[^>]*rounded-xl overflow-hidden.*?>.*?"
    r"<span[^>]*>\s*(CRITICAL|HIGH|MEDIUM|LOW)\s*</span>.*?"
    r"<span[^>]*font-medium[^>]*>(.*?)</span>.*?"
    r"<span[^>]*hidden sm:inline[^>]*>(.*?)</span>.*?"
    r"<a href=\"/categories/([^\"]+)/\"[^>]*>(.*?)</a>.*?"
    r"<p[^>]*text-xs text-gray-400[^>]*>(.*?)</p>.*?"
    r"<pre[^>]*><code>(.*?)</code></pre>",
    re.DOTALL,
)
_TAG_RE = re.compile(r"<[^>]+>")


RISK_SCORE_BY_LABEL: dict[str, float | None] = {
    "SAFE": None,
    "CLEAN": None,
    "LOW": 0.25,
    "MEDIUM": 0.6,
    "MED": 0.6,
    "HIGH": 0.85,
    "CRITICAL": 1.0,
}

_CLAWSECURE_SEVERITY_BY_LABEL: dict[str, Severity | None] = {
    "SAFE": None,
    "SECURE": None,
    "MODERATE": Severity.MEDIUM,
    "CAUTION": Severity.MEDIUM,
    "HIGH RISK": Severity.HIGH,
    "DENIED": Severity.CRITICAL,
    "PENDING_RESCAN": Severity.HIGH,
    "UNKNOWN": None,
}


@dataclass(frozen=True)
class HostedScanTarget:
    """Minimal DB-backed skill metadata needed for hosted result lookups."""

    skill_id: str
    registry: str
    name: str
    version: str | None
    source_url: str | None
    content_hash: str | None


def _clean_html_text(value: str) -> str:
    text = unescape(value)
    text = text.replace("\\n", "\n").replace("\\/", "/").replace('\\"', '"')
    text = _TAG_RE.sub(" ", text)
    return re.sub(r"\s+", " ", text).strip()


def _parse_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    cleaned = value.strip()
    for fmt in ("%b %d, %Y, %I:%M %p", "%b %d, %Y"):
        try:
            return datetime.strptime(cleaned, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError:
        return None


def _severity_from_label(label: str | None) -> Severity:
    if not label:
        return Severity.MEDIUM
    try:
        return Severity(label.upper())
    except ValueError:
        return Severity.MEDIUM


def _risk_score_from_label(label: str | None) -> float | None:
    if not label:
        return None
    return RISK_SCORE_BY_LABEL.get(label.upper())


def build_skills_sh_partner_url(source_url: str | None, provider: str) -> str | None:
    """Build a provider audit page URL from a canonical skills.sh skill URL."""
    if not source_url:
        return None
    normalized = source_url.rstrip("/")
    if not normalized.startswith("https://skills.sh/"):
        return None
    return f"{normalized}/security/{provider}"


def build_aguara_watch_url(
    *,
    registry: str,
    name: str,
    source_url: str | None,
    base_url: str = "https://watch.aguarascan.com",
) -> str | None:
    """Build the public Aguara Watch report URL for a known skill."""
    base = base_url.rstrip("/")
    if registry == "clawhub":
        return f"{base}/skills/clawhub/{name}/"
    if registry != "skills_sh" or not source_url:
        return None

    parsed = urlparse(source_url)
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if parsed.netloc != "skills.sh" or len(parts) < 3:
        return None

    owner, repo, skill = parts[0], parts[1], parts[2]
    slug = f"{owner}_{repo}__{skill}"
    return f"{base}/skills/skills-sh/{slug}/"


def parse_skills_sh_partner_page(
    *,
    target: HostedScanTarget,
    provider: str,
    page_url: str,
    document: str,
) -> Any:
    """Parse a real skills.sh provider page into a normalized scan result."""
    risk_match = _SKILLS_SH_PAGE_RISK_RE.search(document)
    risk_label = risk_match.group(1).upper() if risk_match else None
    severity = _severity_from_label(risk_label)

    analyzed_match = _SKILLS_SH_PAGE_ANALYZED_RE.search(document)
    analyzed_at = _parse_timestamp(analyzed_match.group(1)) if analyzed_match else None

    analysis_match = _SKILLS_SH_FULL_ANALYSIS_RE.search(document)
    if analysis_match is None:
        analysis_match = _SKILLS_SH_FULL_ANALYSIS_ESCAPED_RE.search(document)
    findings: list[Finding] = []
    if analysis_match:
        analysis_html = analysis_match.group(1)
        segments = [
            segment
            for segment in (
                _clean_html_text(part)
                for part in re.split(r"</p>|</li>", analysis_html)
            )
            if segment and re.search(r"[A-Za-z0-9]", segment) and not segment.startswith("...")
        ]
        for segment in segments[:5]:
            code_match = re.search(r"\b([A-Z]\d{3})\b", segment)
            findings.append(
                Finding(
                    category=code_match.group(1).lower() if code_match else provider,
                    severity=severity,
                    description=segment,
                )
            )

    return build_scan_result(
        skill_id=target.skill_id,
        content_hash=target.content_hash,
        scanner_name=f"skills_sh_{provider}",
        risk_layer=RiskLayer.L3_ORCHESTRATION,
        findings=findings,
        risk_score=_risk_score_from_label(risk_label),
        raw_output={
            "source": "skills_sh_partner_page",
            "provider": provider,
            "page_url": page_url,
            "risk_level": risk_label,
            "analyzed_at": analyzed_at.isoformat() if analyzed_at else None,
        },
        scanned_at=analyzed_at,
    )


def parse_aguara_watch_page(
    *,
    target: HostedScanTarget,
    page_url: str,
    document: str,
) -> Any:
    """Parse a public Aguara Watch report page into a normalized scan result."""
    meta_match = _AGUARA_META_RE.search(document)
    score = int(meta_match.group(1)) if meta_match else None
    findings_total = int(meta_match.group(4)) if meta_match and meta_match.group(4) else 0

    summary_fields = {
        field: _clean_html_text(value)
        for field, value in _AGUARA_DATE_FIELD_RE.findall(document)
    }
    scanned_at = _parse_timestamp(summary_fields.get("Last Scanned"))

    findings: list[Finding] = []
    for match in _AGUARA_FINDING_RE.finditer(document):
        (
            severity_label,
            title,
            rule_id,
            category_slug,
            category_name,
            description,
            evidence,
        ) = match.groups()
        findings.append(
            Finding(
                category=category_slug or category_name.lower().replace(" ", "_"),
                severity=_severity_from_label(severity_label),
                description=_clean_html_text(f"{title}. {description}"),
                evidence=_clean_html_text(evidence),
                cwe_id=rule_id,
            )
        )

    if not findings and findings_total > 0:
        for card in document.split("rounded-xl overflow-hidden")[1:]:
            severity_match = re.search(r">\s*(CRITICAL|HIGH|MEDIUM|LOW)\s*</span>", card)
            title_match = re.search(r'font-medium">(.*?)</span>', card, re.DOTALL)
            rule_match = re.search(
                r'hidden sm:inline">\s*(.*?)\s*</span>',
                card,
                re.DOTALL,
            )
            category_match = re.search(r'href="/categories/([^"]+)/"', card)
            description_match = re.search(
                r'text-xs text-gray-400">(.*?)</p>',
                card,
                re.DOTALL,
            )
            evidence_match = re.search(r"<pre[^>]*><code>(.*?)</code></pre>", card, re.DOTALL)
            if not (severity_match and title_match and description_match):
                continue
            findings.append(
                Finding(
                    category=(category_match.group(1) if category_match else "aguara_watch"),
                    severity=_severity_from_label(severity_match.group(1)),
                    description=_clean_html_text(
                        f"{title_match.group(1)}. {description_match.group(1)}"
                    ),
                    evidence=(
                        _clean_html_text(evidence_match.group(1))
                        if evidence_match
                        else None
                    ),
                    cwe_id=(
                        _clean_html_text(rule_match.group(1))
                        if rule_match
                        else None
                    ),
                )
            )

    risk_score = None
    if score is not None and findings_total > 0:
        risk_score = max(0.0, min(1.0, 1.0 - (score / 100.0)))

    return build_scan_result(
        skill_id=target.skill_id,
        content_hash=target.content_hash,
        scanner_name="aguara_watch",
        risk_layer=RiskLayer.L3_ORCHESTRATION,
        findings=findings,
        risk_score=risk_score,
        raw_output={
            "source": "aguara_watch_page",
            "page_url": page_url,
            "score": score,
            "findings_total": findings_total,
            "summary_fields": summary_fields,
        },
        scanned_at=scanned_at,
    )


def _clawsecure_match_key_from_url(source_url: str | None) -> str | None:
    if not source_url:
        return None
    parsed = urlparse(source_url)
    host = parsed.netloc.lower()
    parts = [part for part in parsed.path.strip("/").split("/") if part]
    if host == "github.com" and len(parts) >= 2:
        return f"github:{parts[0]}/{parts[1]}"
    if host == "clawhub.ai" and parts:
        if parsed.query:
            return None
        return f"clawhub:{parts[-1]}"
    return None


def build_clawsecure_match_key(target: HostedScanTarget) -> str | None:
    """Build the source match key for an existing skill row."""
    if target.registry == "skills_sh":
        if target.source_url:
            parsed = urlparse(target.source_url)
            parts = [part for part in parsed.path.strip("/").split("/") if part]
            if parsed.netloc == "skills.sh" and len(parts) >= 2:
                return f"github:{parts[0]}/{parts[1]}"
    if target.registry == "clawhub":
        return f"clawhub:{target.name}"
    return _clawsecure_match_key_from_url(target.source_url)


def build_clawsecure_match_key_from_registry_row(payload: dict[str, Any]) -> str | None:
    """Build the source match key for a ClawSecure registry row."""
    return _clawsecure_match_key_from_url(payload.get("sourceUrl"))


def build_clawsecure_registry_scan(
    *,
    target: HostedScanTarget,
    payload: dict[str, Any],
) -> Any:
    """Normalize a real ClawSecure registry row into a scan result."""
    score = payload.get("score")
    risk_label = payload.get("riskLevel")
    severity = _CLAWSECURE_SEVERITY_BY_LABEL.get(
        str(risk_label).upper() if risk_label else None
    )
    findings: list[Finding] = []
    warnings = payload.get("warnings") or []
    for warning in warnings:
        if severity is None:
            continue
        findings.append(
            Finding(
                category="clawsecure_warning",
                severity=severity,
                description=str(warning),
            )
        )

    if severity is not None and not findings and score is not None and score < 80:
        findings.append(
            Finding(
                category="clawsecure_registry",
                severity=severity,
                description=f"ClawSecure registry score {score} ({risk_label})",
            )
        )

    risk_score = None
    if score is not None and score < 80:
        risk_score = max(0.0, min(1.0, 1.0 - (float(score) / 100.0)))

    scanned_at = _parse_timestamp(payload.get("scannedAt"))
    raw_output = {
        "source": "clawsecure_registry",
        **payload,
    }
    return build_scan_result(
        skill_id=target.skill_id,
        content_hash=target.content_hash,
        scanner_name="clawsecure",
        risk_layer=RiskLayer.L3_ORCHESTRATION,
        findings=findings,
        risk_score=risk_score,
        raw_output=json.loads(json.dumps(raw_output)),
        scanned_at=scanned_at,
    )
