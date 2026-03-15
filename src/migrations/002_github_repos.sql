-- GitHub repository metadata for repo-level credibility signals

CREATE TABLE IF NOT EXISTS github_repos (
    repo_full_name TEXT PRIMARY KEY,       -- owner/repo
    owner_login TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    stars INT,
    forks INT,
    watchers INT,
    archived BOOLEAN,
    repo_created_at TIMESTAMPTZ,
    repo_updated_at TIMESTAMPTZ,
    raw JSONB,
    last_enriched_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_github_repos_owner ON github_repos(owner_login);
