# Source Discovery Checklist

Purpose: validate which external scanner/result sources are actually usable for
the POC and how they should be integrated.

For each source, answer:
- Is there a documented endpoint?
- Does it return JSON, HTML, or both?
- Is auth required?
- Is it bulk-queryable or only one-off?
- Does it provide precomputed results, or only live scans?
- Can we map results back to a stable skill identifier?

## Status Legend

- `untested`: no probe run yet
- `working`: confirmed usable from this project
- `auth_required`: endpoint exists but needs credentials
- `html_only`: usable via scrape, not direct JSON
- `one_off_only`: usable per skill/URL, not bulk
- `blocked`: no working path found yet

## Source Checklist

### ClawSecure

Known assumptions in code:
- Config vars: `CLAWSECURE_URL`, `CLAWSECURE_TOKEN`
- Current adapter expects a GET-able JSON feed of audit records
- Normalizer: `src/agent_rep/ingest/clawsecure.py`

Findings:
- Official ClawSecure materials document a `POST /api/v1/clearance` Security
  Clearance API for programmatic verification.
- The public registry page also exposes live JSON endpoints:
  - `/api/registry?page=1&page_size=5`
  - `/api/registry/featured`
  - `/api/registry/categories`
- Verified live on 2026-03-17:
  - `GET /api/registry` returns structured rows with `scanId`, `agentName`,
    `creator`, `score`, `riskLevel`, `category`, `sourceUrl`, `contentHash`,
    and `scannedAt`
  - `POST /api/v1/clearance` returns structured one-off results, including
    `UNKNOWN` and `PENDING_RESCAN` states

Implications:
- The old generic `GET` feed assumption was incomplete.
- There is a real bulk JSON registry surface, but it does not carry our
  registry-native skill IDs directly.
- The implemented integration matches registry rows back onto existing skills by:
  - normalized GitHub repo URL for `skills_sh`
  - ClawHub slug for `clawhub`

Recommended integration path:
- Use the implemented real client path:
  - `uv run agent-rep ingest-clawsecure-registry --limit 10 --max-pages 5`
- Use `POST /api/v1/clearance` only for targeted one-off lookups where we have
  a verified identifier or ClawSecure-native content hash.

Recommended env config today:
- `CLAWSECURE_URL` can point at `https://www.clawsecure.ai` for future CLI/env
  wiring, but the current real command has a safe default and does not require
  it

Current status:
- `working`
- bulk JSON registry confirmed
- one-off POST confirmed
- no auth required for the verified endpoints we used

### Aguara Watch

Known assumptions in code:
- Config vars: `AGUARA_URL`, `AGUARA_TOKEN`
- Current adapter expects a GET-able JSON feed of scan results
- Normalizer: `src/agent_rep/ingest/aguara.py`

Findings:
- Internal research consistently describes Aguara Watch as continuously scanning
  28K+ skills across multiple registries.
- Public per-skill report pages are live and stable under:
  - `/skills/clawhub/<slug>/`
  - `/skills/skills-sh/<owner>_<repo>__<skill>/`
- Verified live on 2026-03-17:
  - report pages contain parseable summary blocks (`Score`, `Findings`,
    `First Seen`, `Last Scanned`)
  - flagged pages contain repeated finding cards with severity, title, rule id,
    category, description, and evidence
- We still do not have a confirmed public bulk JSON query API for hosted Watch
  results.

Implications:
- Hosted Watch is ready for automation as page-based enrichment.
- The old `AGUARA_URL` generic JSON assumption remains speculative.
- Local Aguara remains the broader fallback, but hosted page ingestion is now
  implemented and verified.

Recommended integration path:
- Use the implemented page-ingest path:
  - `uv run agent-rep ingest-aguara-watch --registry skills_sh --limit 10`
  - `uv run agent-rep ingest-aguara-watch --registry clawhub --limit 10`
- Keep local Aguara for source code scanning and broader coverage.

Recommended env config today:
- `AGUARA_URL` can remain unset; the current command defaults to
  `https://watch.aguarascan.com`

Current status:
- `working` via HTML report pages
- `working` as a local scanner fallback
- bulk hosted JSON feed still unconfirmed

### skills.sh Combined Audits

Known assumptions in code:
- Config var: `SKILLS_SH_AUDITS_URL`
- Current path uses HTML + JSON pagination
- Client: `SkillsShAuditsClient`

Questions to answer:
- Does the public audits page remain stable?
- Does pagination still come from `/api/audits/{page}`?
- Are there hidden rate limits?

Validation steps:
1. Confirm page loads.
2. Confirm embedded payload still contains `initialRows` and `totalRows`.
3. Confirm pagination API still works.
4. Record whether public access remains unauthenticated.

Current status:
- `working`
- Public
- HTML-backed with JSON pagination
- Best current bulk source for `skills.sh` scanner coverage

### skills.sh Partner Feeds

Targets:
- `SKILLS_SH_SNYK_URL`
- `SKILLS_SH_SOCKET_URL`
- `SKILLS_SH_GEN_URL`

Why they matter:
- cleaner single-source ingestion than reconstructing from `skills.sh/audits`
- better aggregated-vs-single-source comparisons
- no HTML parsing if direct JSON exists

Findings:
- Public per-skill partner pages exist conceptually at:
  - `/security/snyk`
  - `/security/socket`
  - `/security/gen`
- Verified live on 2026-03-17:
  - the per-skill pages are SSR HTML with parseable `Risk Level`, `Analyzed`,
    and `Full Analysis` content
- We still have not confirmed machine-readable bulk endpoints for those
  partner-specific results.
- The direct partner URL env vars in code (`SKILLS_SH_SNYK_URL`,
  `SKILLS_SH_SOCKET_URL`, `SKILLS_SH_GEN_URL`) remain placeholders unless such
  feeds are discovered.
- Today, the best bulk path remains `skills.sh/audits`, but the real per-skill
  pages are now implemented for targeted refreshes.

Implications:
- Do not set the partner feed env vars unless we discover real JSON feeds.
- For bulk ingestion and ranking experiments, continue using
  `SKILLS_SH_AUDITS_URL`.
- A future direct partner feed would still be valuable because it would improve:
  - cleaner single-source attribution
  - aggregated-vs-single-source comparisons
  - avoidance of HTML parsing

Recommended integration path:
- Short term:
  - use combined audits for broad bulk coverage
  - use the real per-skill page commands for targeted refreshes:
    - `uv run agent-rep ingest-skills-sh-pages --provider snyk --limit 10`
    - `uv run agent-rep ingest-skills-sh-pages --provider socket --limit 10`
    - `uv run agent-rep ingest-skills-sh-pages --provider gen --limit 10`
- Future: add partner-specific clients only after confirming public or
  authenticated JSON feeds.

Recommended env config today:
- leave these unset unless a real feed is found:
  - `SKILLS_SH_SNYK_URL`
  - `SKILLS_SH_SOCKET_URL`
  - `SKILLS_SH_GEN_URL`

Current status:
- `working` via per-skill HTML pages
- no confirmed bulk JSON partner feeds

### GitHub Profiles / Repos

Known assumptions in code:
- `GITHUB_GRAPHQL_URL`, `GITHUB_TOKEN`
- repo enrichment uses GitHub REST

Current status:
- `working`
- auth required
- bulk-queryable within rate limits

Recommended env config:
```bash
GITHUB_GRAPHQL_URL=https://api.github.com/graphql
GITHUB_TOKEN=...
```

## Decision Rules

Use the source if:
- it is stable enough to automate
- it adds signal we do not already get elsewhere
- it does not introduce ambiguous identity without provenance

Prefer not to use the source if:
- it is HTML-only and duplicates signal we already ingest better elsewhere
- it only supports one-off manual scans and we already have a local scanner path
- it cannot be mapped back to stable skill identifiers with reasonable confidence

## Immediate Next Actions

1. Decide whether to wire the real ClawSecure registry endpoint into the
   environment-driven `ingest-public-api` path or keep it as a targeted command.
2. Inspect Aguara Watch/dashboard traffic for any hosted JSON endpoint beyond
   the now-working page scrape.
3. Inspect `skills.sh` partner security pages for direct JSON/XHR feeds.
4. Add targeted refresh commands for `socket` and `gen` to the standard runbook
   once verified live in the same way as `snyk`.
