-- Agent Reputation System - Initial Schema
-- POC: 3 core tables per spec v3.0

-- Skills: the primary entity we're assessing
-- Identity: registry-scoped ID is primary, content_hash enables cross-registry dedup
CREATE TABLE IF NOT EXISTS skills (
    id TEXT PRIMARY KEY,                    -- registry:name@version
    content_hash TEXT,                      -- SHA-256 (Gen Skill ID compatible)
    canonical_id TEXT,                      -- cross-registry dedup key (defaults to content_hash)
    registry TEXT NOT NULL,                 -- "clawhub", "skills_sh", "skillsmp", "npm", "pypi"
    name TEXT NOT NULL,
    version TEXT,
    source_url TEXT,
    description TEXT,
    developer_github TEXT,                  -- GitHub username of author

    -- Ground truth
    ground_truth_label TEXT,                -- "MALICIOUS", "SAFE", "SUSPICIOUS", "UNKNOWN"
    ground_truth_source TEXT,               -- "koi_security", "manual_audit", "community_report"
    ground_truth_detail TEXT,               -- attack category, CVE, etc.
    ground_truth_derived_from JSONB,        -- scanner names used to derive label (contamination tracking)
    in_holdout_set BOOLEAN DEFAULT FALSE,   -- manually adjudicated evaluation set

    -- Developer profile (denormalized -- separate table in Phase 3)
    dev_github_account_age_days INT,
    dev_github_public_repos INT,
    dev_github_contributions_last_year INT,
    dev_skills_published INT,
    dev_profile_raw JSONB,

    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_skills_content_hash ON skills(content_hash);
CREATE INDEX IF NOT EXISTS idx_skills_canonical ON skills(canonical_id);
CREATE INDEX IF NOT EXISTS idx_skills_registry ON skills(registry);
CREATE INDEX IF NOT EXISTS idx_skills_ground_truth ON skills(ground_truth_label);

-- Scan results from any scanner
CREATE TABLE IF NOT EXISTS scan_results (
    id SERIAL PRIMARY KEY,
    skill_id TEXT REFERENCES skills(id),
    content_hash TEXT,                      -- hash of content at scan time

    scanner_name TEXT NOT NULL,
    scanner_version TEXT,
    risk_layer TEXT NOT NULL,               -- "L1_implementation", "L2_metadata", "L3_orchestration"

    scan_timestamp TIMESTAMPTZ NOT NULL,

    -- Summary fields for fast queries
    risk_score FLOAT,
    risk_level TEXT,
    findings_count INT DEFAULT 0,

    -- Full structured data
    findings JSONB DEFAULT '[]',
    raw_output JSONB,

    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_scan_results_skill ON scan_results(skill_id);
CREATE INDEX IF NOT EXISTS idx_scan_results_scanner ON scan_results(scanner_name);
CREATE INDEX IF NOT EXISTS idx_scan_results_layer ON scan_results(risk_layer);
CREATE INDEX IF NOT EXISTS idx_scan_results_skip ON scan_results(skill_id, scanner_name, scan_timestamp DESC);

-- Data source tracking (Day 0 spike results)
CREATE TABLE IF NOT EXISTS data_sources (
    id TEXT PRIMARY KEY,                    -- "skills_sh_snyk", "clawsecure_api", etc.
    source_type TEXT NOT NULL,              -- "public_api", "scrape", "self_run", "advisory_feed"
    status TEXT DEFAULT 'untested',         -- "available", "unavailable", "rate_limited", "auth_required"
    last_checked TIMESTAMPTZ,
    skills_covered INT DEFAULT 0,
    notes TEXT
);
