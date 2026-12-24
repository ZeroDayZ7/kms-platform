-- Add version tracking and durable rewrap job state without changing the applied 001 migration.
ALTER TABLE keys
    ADD COLUMN IF NOT EXISTS master_key_version INT NOT NULL DEFAULT 1
    CHECK (master_key_version > 0);

CREATE TABLE IF NOT EXISTS key_rewrap_jobs (
    target_master_version INT PRIMARY KEY CHECK (target_master_version > 0),
    status TEXT NOT NULL CHECK (status IN ('Running', 'Completed')) DEFAULT 'Running',
    last_key_id UUID NULL,
    processed_count BIGINT NOT NULL DEFAULT 0 CHECK (processed_count >= 0),
    lease_owner UUID NULL,
    lease_expires_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ NULL,
    CHECK ((lease_owner IS NULL) = (lease_expires_at IS NULL))
);

CREATE INDEX IF NOT EXISTS idx_keys_master_version_id
    ON keys (master_key_version, id);
