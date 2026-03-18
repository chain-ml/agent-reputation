# Agent Reputation System - POC

VirusTotal for agent skills: aggregated reputation signals from 10+ independent scanners, normalized into a unified risk assessment.

**Phase:** Signal Quality POC (4 weeks, go/no-go at Week 2)

**Spec:** `../pm/specs/poc_phase1.md` (v3.0)

## Quick Start

```bash
uv sync                          # install deps
uv sync --extra analysis         # + ML/analysis deps
uv sync --extra dev              # + test/lint deps

# Set up Postgres (native tools)
createdb agent_rep
psql agent_rep < src/migrations/001_initial.sql

# Configure
cp .env.example .env             # edit with your DATABASE_URL, API tokens
# The CLI auto-loads .env from the repo root

# Run CLI
uv run agent-rep check <skill-name>
```

For the end-to-end live pipeline, use
[`docs/live_test_playbook.md`](docs/live_test_playbook.md).

### Quick Start - Docker Postgres

Use this path if you do not have local Postgres client tools such as `createdb` or `psql`.

```bash
uv sync
uv sync --extra analysis
uv sync --extra dev

# Start Postgres in Docker
docker run --name agent-rep-pg \
  -e POSTGRES_DB=agent_rep \
  -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres \
  -p 5432:5432 \
  -d postgres:16-alpine

# Apply schema
docker exec -i agent-rep-pg \
  psql -U postgres -d agent_rep < src/migrations/001_initial.sql

# Configure the app to use the container
export DATABASE_URL='postgresql://postgres:postgres@localhost:5432/agent_rep'
cp .env.example .env
# The CLI auto-loads .env from the repo root

# Run CLI
uv run agent-rep check <skill-name>
```

For the public `skills.sh` audits feed, the preferred config is:

```bash
CLAWHUB_MAX_PAGES=5         # optional: stop after N cursor pages
CLAWHUB_MAX_SKILLS=1000     # optional: stop after N ClawHub skills
CLAWHUB_DETAIL_FRESHNESS_HOURS=24  # optional: reuse recent ClawHub detail data
CLAWHUB_DETAIL_MAX_SKILLS=100       # optional: only enrich N uncached ClawHub skills
CLAWHUB_DETAIL_CONCURRENCY=2        # optional: reduce detail API pressure
SKILLS_SH_AUDITS_URL=https://skills.sh/audits
SKILLS_SH_MAX_PAGES=4       # optional: stop after N audit pages
```

The older `SKILLS_SH_SNYK_URL`, `SKILLS_SH_SOCKET_URL`, and `SKILLS_SH_GEN_URL`
variables are still supported for direct JSON snapshots, but the combined audits
page is the normal live-source path. The page/skill caps are useful for
incremental test runs before scaling up to a full ingest. The ClawHub detail
freshness window helps avoid refetching owner/detail pages on repeated runs,
while the detail-skill cap and low concurrency are the main levers for keeping
the first large run under rate limits.

For the full live sequence, including source probing, ingest, enrichment,
ranking, scanning, and signal reporting, see
[`docs/live_test_playbook.md`](docs/live_test_playbook.md).

To stop and remove the container later:

```bash
docker rm -f agent-rep-pg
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
