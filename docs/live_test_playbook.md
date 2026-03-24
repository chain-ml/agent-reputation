# Live Test Playbook

This runbook is the current end-to-end path for validating the live pipeline on
real data:

1. Probe configured sources.
2. Ingest live public data.
3. Enrich GitHub owner and repo credibility signals.
4. Generate suspicious cohorts.
5. Scan the emerging cohorts.
6. Produce the combined-signal report.

Use this as the authoritative P0 live-test sequence.

## Preconditions

- Repo is on current `main` with the scanner and hosted-source PRs merged.
- Docker daemon is running (`docker info` to verify).
- `.env` exists in the repo root (see [Environment](#environment) below).
- Python deps installed: `uv sync && uv sync --extra analysis --extra dev`

### Build scanner Docker images

All 5 scanner images must be built locally before `scan-emerging` will work:

```bash
docker compose build
```

Verify they exist:

```bash
docker images | grep agent-rep
```

You should see: `agent-rep/aguara`, `agent-rep/cisco-skill-scanner`,
`agent-rep/cisco-mcp-scanner`, `agent-rep/mcphound`, `agent-rep/snyk`.

See the [Scanner Docker Images](../README.md#scanner-docker-images) section in
the README for individual build commands and troubleshooting.

### Start Postgres and apply migrations

```bash
# Start Postgres (skip if you already have one running)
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
```

## Environment

Minimum useful `.env` for the first live pass:

```bash
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/agent_rep

CLAWHUB_URL=https://clawhub.ai/api/v1/skills?limit=200&sort=downloads
CLAWHUB_MAX_PAGES=5
CLAWHUB_MAX_SKILLS=1000
CLAWHUB_DETAIL_FRESHNESS_HOURS=24
CLAWHUB_DETAIL_MAX_SKILLS=0
CLAWHUB_DETAIL_CONCURRENCY=2

SKILLS_SH_AUDITS_URL=https://skills.sh/audits
SKILLS_SH_MAX_PAGES=20

GITHUB_GRAPHQL_URL=https://api.github.com/graphql
GITHUB_TOKEN=...
```

Optional hosted-source follow-ups:

```bash
CLAWSECURE_URL=https://www.clawsecure.ai
AGUARA_URL=https://watch.aguarascan.com
```

Source access expectations today:

| Source | Current live path | Auth |
| --- | --- | --- |
| ClawHub | Public JSON API | No |
| skills.sh audits | Public HTML + JSON pagination | No |
| GitHub | GraphQL API | Yes |
| ClawSecure | Public registry API | No |
| Aguara Watch | Public hosted pages | No |

## 1. Day 0 Source Probe

Run the source probe first to confirm what is actually available:

```bash
uv run agent-rep probe-sources
```

Expected:

- `clawhub_metadata` available
- `skills_sh_audits` available
- `github_profiles` available if `GITHUB_TOKEN` is set and logins are provided

Check the stored source status:

```bash
uv run agent-rep sources
```

If probe fails, stop and fix the source configuration before moving on.

## 2. Live Ingest

Run the primary ingest:

```bash
AGENT_REP_LOG_LEVEL=INFO uv run agent-rep ingest-public-api
```

Expected output shape:

- skills inserted or updated from ClawHub and skills.sh
- scan rows inserted from skills.sh audits
- `data_sources` updated for each source

Optional follow-up hosted-source ingest:

```bash
uv run agent-rep ingest-skills-sh-pages --provider snyk --limit 50
uv run agent-rep ingest-skills-sh-pages --provider socket --limit 50
uv run agent-rep ingest-skills-sh-pages --provider gen --limit 50
uv run agent-rep ingest-aguara-watch --registry skills_sh --limit 50
uv run agent-rep ingest-clawsecure-registry --limit 50 --max-pages 10
```

## 3. Credibility Enrichment

Run GitHub and owner enrichment after the base ingest:

```bash
uv run agent-rep ingest-github-profiles --registry skills_sh --limit 200
uv run agent-rep ingest-github-repos --registry skills_sh --limit 200
uv run agent-rep enhance-clawhub-owners --top-n 100
uv run agent-rep ingest-github-profiles --registry clawhub --limit 200
```

If the first ClawHub pass is rate-limited, keep `CLAWHUB_DETAIL_MAX_SKILLS=0`
for the broad ingest and rely on `enhance-clawhub-owners` for the targeted top
cohort.

## 4. Ranking

Generate the first suspicious cohorts:

```bash
uv run agent-rep sus-clawhub --known-github-only --limit 50 --output sus_clawhub.json
uv run agent-rep sus-skills-sh --limit 50 --output sus_skills_sh.json
```

Sanity-check the ranking:

- ClawHub should prioritize traction plus weak provenance.
- skills.sh should prioritize multi-scanner agreement plus weak provenance.
- Large, credible orgs should be demoted relative to thin or new publishers.

## 5. Scan the Cohort

Run the live emerging-skill scan loop:

```bash
uv run agent-rep scan-emerging --source clawhub --limit 25
uv run agent-rep scan-emerging --source skills_sh --limit 25
```

This is the main live validation point for:

- source fetching and repo resolution
- clone deduplication
- metadata-only scanners
- MCPhound rate limiting
- Cisco MCP / Cisco Skill integration

Known limitation:

- `skills.sh` monorepo subdirectory skills are not fully subdir-aware yet. If a
  scanner requires files at the repo root, the CLI now prints explicit skip
  counts instead of silently dropping them.

## 6. Combined-Signal Report

Produce the go/no-go metrics for the current top skills.sh cohort:

```bash
uv run agent-rep skills-sh-signal-report --top-n 25 --output skills_sh_signal_report.json
```

This report is the current measurement point for:

- aggregated top-25 vs single-source overlap
- aggregated unique share
- disagreement rate
- per-item `could_single_source_find`

## Recommended First Full Run

Use this sequence for the first integrated smoke pass:

```bash
uv run agent-rep probe-sources
AGENT_REP_LOG_LEVEL=INFO uv run agent-rep ingest-public-api
uv run agent-rep ingest-github-profiles --registry skills_sh --limit 200
uv run agent-rep ingest-github-repos --registry skills_sh --limit 200
uv run agent-rep enhance-clawhub-owners --top-n 100
uv run agent-rep ingest-github-profiles --registry clawhub --limit 200
uv run agent-rep sus-clawhub --known-github-only --limit 50 --output sus_clawhub.json
uv run agent-rep sus-skills-sh --limit 50 --output sus_skills_sh.json
uv run agent-rep scan-emerging --source clawhub --limit 25
uv run agent-rep scan-emerging --source skills_sh --limit 25
uv run agent-rep skills-sh-signal-report --top-n 25 --output skills_sh_signal_report.json
```

## Troubleshooting

- `probe-sources` shows unavailable:
  - fix `.env` first; do not continue
- `ingest-public-api` is slow:
  - reduce `CLAWHUB_MAX_PAGES` / `CLAWHUB_MAX_SKILLS`
  - keep `CLAWHUB_DETAIL_MAX_SKILLS=0`
- ClawHub owner enrichment hits rate limits:
  - lower `CLAWHUB_DETAIL_CONCURRENCY`
  - use `enhance-clawhub-owners --top-n ...` instead of broad detail fetches
- `scan-emerging` prints prep skip warnings:
  - expected today for some `skills.sh` monorepo entries
  - record the skip counts; this is an active follow-up area
- GitHub enrichment returns no rows:
  - confirm `GITHUB_TOKEN`
  - confirm the target registry actually has GitHub logins populated

## Success Criteria for P0

The playbook is working if all of the following are true:

- `probe-sources` confirms live source availability
- `ingest-public-api` writes real skills and scans into Postgres
- `sus-clawhub` and `sus-skills-sh` produce plausible ranked cohorts
- `scan-emerging` stores real scanner outputs for at least part of both cohorts
- `skills-sh-signal-report` produces the top-25 comparison metrics
