# Agent Reputation System - POC

VirusTotal for agent skills: aggregated reputation signals from 10+ independent scanners, normalized into a unified risk assessment.

## License

This project is licensed under the [MIT License](LICENSE).

**Phase:** Signal Quality POC (4 weeks, go/no-go at Week 2)

**Spec:** `../pm/specs/poc_phase1.md` (v3.0)

## Quick Start

```bash
uv sync                          # install deps
uv sync --extra analysis         # + ML/analysis deps
uv sync --extra dev              # + test/lint deps

# Set up Postgres (native tools)
createdb agent_rep
for f in src/migrations/*.sql; do psql agent_rep < "$f"; done

# Build scanner Docker images (required for scan-emerging)
docker compose build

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

# Apply all migrations
for f in src/migrations/*.sql; do
  docker exec -i agent-rep-pg psql -U postgres -d agent_rep < "$f"
done

# Build scanner Docker images (required for scan-emerging)
docker compose build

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

## Scanner Docker Images

The self-run scanners each run inside isolated Docker containers. You must build
the images locally before running `scan-emerging` or any scanner-based commands.

### Build all images at once

```bash
docker compose build
```

This builds all 5 scanner images from `docker-compose.yml`:

| Image | Dockerfile | Base | Notes |
|-------|-----------|------|-------|
| `agent-rep/aguara:latest` | `docker/Dockerfile.aguara` | `golang:1.25-alpine` | Compiles Go binary from source |
| `agent-rep/cisco-skill-scanner:latest` | `docker/Dockerfile.cisco-skill` | — | Cisco AI Skill Scanner |
| `agent-rep/cisco-mcp-scanner:latest` | `docker/Dockerfile.cisco-mcp` | — | Cisco MCP Scanner |
| `agent-rep/mcphound:latest` | `docker/Dockerfile.mcphound` | `node:20-slim` | Installs from npm |
| `agent-rep/snyk:latest` | `docker/Dockerfile.snyk` | `python:3.12-slim` | Downloads Snyk CLI binary (amd64/arm64) |

### Build a single image

```bash
docker build -t agent-rep/aguara:latest -f docker/Dockerfile.aguara .
docker build -t agent-rep/cisco-skill-scanner:latest -f docker/Dockerfile.cisco-skill .
docker build -t agent-rep/cisco-mcp-scanner:latest -f docker/Dockerfile.cisco-mcp .
docker build -t agent-rep/mcphound:latest -f docker/Dockerfile.mcphound .
docker build -t agent-rep/snyk:latest -f docker/Dockerfile.snyk .
```

### Verify images are built

```bash
docker images | grep agent-rep
```

You should see all 5 images listed.

### Prerequisites

- **Docker** daemon running (`docker info` to verify)
- **Internet access** during build (images download dependencies: Go modules, npm packages, Snyk binary)
- **Snyk token** (optional): only needed if running the Snyk scanner. Set `SNYK_TOKEN` in `.env`

### Security model

All scanner containers run with hardened defaults (defined in `docker-compose.yml`):

- Read-only root filesystem
- All Linux capabilities dropped
- No network access (except Snyk, which needs `api.snyk.io`)
- CPU: 0.5 cores, Memory: 512MB, PIDs: 256
- `/tmp` mounted noexec, nosuid

### Troubleshooting

| Symptom | Cause | Fix |
|---------|-------|-----|
| `docker: Error response from daemon: No such image` | Image not built | Run `docker compose build` |
| Aguara build fails with Go errors | Network issue during `go install` | Check internet / proxy settings |
| MCPhound build fails with npm errors | npm registry unreachable | Check internet / npm config |
| Snyk scanner produces no results | Missing token | Set `SNYK_TOKEN` in `.env` |
| Scanner timeout | Large skill or slow machine | Increase `AGUARA_SCAN_TIMEOUT_SECONDS` (default 90s) |

## Database Setup

### All migrations

The schema is split across multiple migration files. Apply them in order:

```bash
# With local psql:
psql agent_rep < src/migrations/001_initial.sql
psql agent_rep < src/migrations/002_github_repos.sql
psql agent_rep < src/migrations/003_skill_popularity_metrics.sql
psql agent_rep < src/migrations/004_clawhub_skill_owners.sql
psql agent_rep < src/migrations/005_mcp_server_refs.sql

# Or with Docker Postgres:
for f in src/migrations/*.sql; do
  docker exec -i agent-rep-pg psql -U postgres -d agent_rep < "$f"
done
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
