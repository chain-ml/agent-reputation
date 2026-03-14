CREATE TABLE IF NOT EXISTS clawhub_skill_owners (
    skill_slug TEXT PRIMARY KEY,
    developer_github TEXT,
    owner_display_name TEXT,
    owner_image_url TEXT,
    raw JSONB,
    first_observed_at TIMESTAMPTZ DEFAULT NOW(),
    last_observed_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_clawhub_skill_owners_developer
    ON clawhub_skill_owners(developer_github);
