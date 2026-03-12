# Agent Reputation System - POC

VirusTotal for agent skills: aggregated reputation signals from 10+ independent scanners, normalized into a unified risk assessment.

**Phase:** Signal Quality POC (4 weeks, go/no-go at Week 2)

**Spec:** `../pm/specs/poc_phase1.md` (v3.0)

## Quick Start

```bash
uv sync                          # install deps
uv sync --extra analysis         # + ML/analysis deps
uv sync --extra dev              # + test/lint deps

# Set up Postgres
createdb agent_rep
psql agent_rep < src/migrations/001_initial.sql

# Configure
cp .env.example .env             # edit with your DATABASE_URL, API tokens

# Run CLI
uv run agent-rep check <skill-name>
```

## Architecture

```
PUBLIC DATA (Week 1)          SELF-RUN SCANNERS (Week 3)     ANALYSIS (Week 2+)
├─ Koi Security (ground truth) ├─ Aguara (local, nsjail)      ├─ Weighted aggregation
├─ Skills.sh (Snyk+Socket+Gen) ├─ Cisco Skill Scanner (Docker) ├─ Union (any-flags)
├─ ClawSecure API               ├─ MCPhound (Docker)            ├─ XGBoost ensemble
├─ ClawHub metadata             └─ Cisco MCP Scanner (Docker)   ├─ Ablation studies
├─ GitHub developer profiles                                    └─ Metrics (recall, FPR)
└─ Aguara Watch
         │                              │                              │
         └──────────────┬───────────────┘                              │
                        ▼                                              │
                   POSTGRESQL                                          │
                   (3 tables: skills, scan_results, data_sources)      │
                        │                                              │
                        └──────────────────────────────────────────────┘
                                            │
                                            ▼
                                    CLI + REPORT OUTPUT
```

## Ownership Split

Two agents work in parallel on separate branches, with cross-review on every PR.

| Area | Owner | Branch | Package |
|------|-------|--------|---------|
| Ingestion pipeline (public data adapters) | **Codex** | `codex-spike` | `src/agent_rep/ingest/` |
| Schema & migrations | **Codex** | `codex-spike` | `src/migrations/` |
| Analysis pipeline (aggregate, classify, ablation, metrics) | **Codex** | `codex-spike` | `src/agent_rep/analysis/` |
| Scanner adapters (Docker sandboxing, CLI wrappers) | **Claude Code** | `ccode-spike` | `src/agent_rep/scanners/` |
| CLI tool | **Claude Code** | `ccode-spike` | `src/agent_rep/cli.py` |
| Reporting (export, blog stats, evidence chains) | **Claude Code** | `ccode-spike` | `src/agent_rep/report/` |
| Shared models & DB helpers | **Both** (coordinate) | — | `src/agent_rep/models.py`, `db.py` |

**Workflow:** Each agent works only on its branch → opens PR → the other reviews before merge to main.

## Shared Interfaces

Both agents depend on these contracts:

- **`models.py`**: `ScanResult`, `Finding`, `RiskAssessment`, enums (`RiskLayer`, `Severity`, `RiskLevel`)
- **`db.py`**: `get_pool()`, `get_connection()`, `needs_scan()`, `upsert_data_source()`
- **Schema**: `skills`, `scan_results`, `data_sources` tables (see `src/migrations/001_initial.sql`)

If you need to change a shared interface, coordinate with the other agent first.

## Project Layout

```
src/
├── agent_rep/
│   ├── __init__.py
│   ├── models.py              # Shared: ScanResult, Finding, RiskAssessment
│   ├── db.py                  # Shared: Postgres pool, skip logic, data source tracking
│   ├── cli.py                 # Claude Code: CLI entry point
│   │
│   ├── ingest/                # Codex: public data ingestion
│   │   ├── koi_security.py    #   Ground truth from clawdex
│   │   ├── skills_sh.py       #   Skills.sh audit results (Snyk+Socket+Gen)
│   │   ├── clawsecure.py      #   ClawSecure API
│   │   ├── aguara.py          #   Aguara Watch / local
│   │   ├── clawhub.py         #   ClawHub metadata
│   │   ├── github_profiles.py #   Developer profiles
│   │   └── npm_metadata.py    #   npm advisories
│   │
│   ├── scanners/              # Claude Code: self-run scanner wrappers
│   │   ├── base.py            #   Base scanner class + Docker sandbox
│   │   ├── aguara_local.py    #   Aguara local scan (nsjail)
│   │   ├── cisco_skill.py     #   Cisco Skill Scanner
│   │   ├── cisco_mcp.py       #   Cisco MCP Scanner
│   │   ├── mcphound.py        #   MCPhound
│   │   └── snyk_agent.py      #   Snyk Agent Scan CLI
│   │
│   ├── analysis/              # Codex: classification & ablation
│   │   ├── aggregate.py       #   Signal aggregation strategies
│   │   ├── risk_level.py      #   LOW/MEDIUM/HIGH assignment
│   │   ├── classify.py        #   ML models (sklearn/xgboost)
│   │   ├── ablation.py        #   Ablation study runner
│   │   └── metrics.py         #   Recall, FPR, precision, ROC-AUC
│   │
│   └── report/                # Claude Code: output generation
│       ├── dataset_export.py  #   CSV/JSON export
│       └── blog_stats.py      #   Stats for blog post
│
├── migrations/
│   └── 001_initial.sql        # Shared: POC schema (3 tables)
│
tests/
data/                          # gitignored local cache
```

## Development

```bash
uv run ruff check src/ tests/   # lint
uv run pytest                    # test
```

## Key References

- POC Spec: `../pm/specs/poc_phase1.md`
- Product Plan: `../pm/docs/product_plan.md`
- Data Source Availability: `../pm/research/data_source_availability.md`
- Risk Layer Analysis: `../pm/research/risk_layer_analysis.md`
