CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS keys (
    id UUID PRIMARY KEY,
    service_id TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    version INT NOT NULL,
    encrypted_key_data BYTEA NOT NULL,
    master_key_version INT NOT NULL CHECK (master_key_version > 0),
    public_key_pem TEXT NOT NULL DEFAULT '',
    purpose TEXT NOT NULL DEFAULT 'Signing',
    status TEXT NOT NULL DEFAULT 'Active',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (service_id, algorithm, version)
);

CREATE INDEX IF NOT EXISTS idx_keys_service_algorithm_active
    ON keys (service_id, algorithm, is_active);

CREATE INDEX IF NOT EXISTS idx_keys_service_algorithm_version
    ON keys (service_id, algorithm, version);

CREATE UNIQUE INDEX IF NOT EXISTS uniq_active_key_per_service_algorithm
    ON keys (service_id, algorithm)
    WHERE is_active = TRUE;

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

CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY,
    caller_service TEXT NOT NULL,
    target_service TEXT NOT NULL,
    action TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    status TEXT NOT NULL,
    reason TEXT NULL,
    prev_hash TEXT NULL,
    signature BYTEA NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON audit_logs (created_at DESC);