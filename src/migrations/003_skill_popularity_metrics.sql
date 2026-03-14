CREATE TABLE IF NOT EXISTS skill_popularity_metrics (
    skill_id TEXT NOT NULL REFERENCES skills(id),
    source_id TEXT NOT NULL,
    downloads BIGINT,
    installs_all_time INT,
    installs_current INT,
    stars INT,
    comments INT,
    versions INT,
    raw JSONB,
    last_observed_at TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (skill_id, source_id)
);

CREATE INDEX IF NOT EXISTS idx_skill_popularity_source
    ON skill_popularity_metrics(source_id);

CREATE INDEX IF NOT EXISTS idx_skill_popularity_installs_current
    ON skill_popularity_metrics(installs_current DESC);

CREATE INDEX IF NOT EXISTS idx_skill_popularity_downloads
    ON skill_popularity_metrics(downloads DESC);
