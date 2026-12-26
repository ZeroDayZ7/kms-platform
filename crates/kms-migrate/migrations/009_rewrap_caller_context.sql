-- Preserve the authenticated initiator and stable operation identifier for a rewrap job.
ALTER TABLE key_rewrap_jobs
    ADD COLUMN IF NOT EXISTS caller_service TEXT NULL,
    ADD COLUMN IF NOT EXISTS operation_id UUID NULL;

CREATE INDEX IF NOT EXISTS idx_key_rewrap_jobs_operation_id
    ON key_rewrap_jobs (operation_id)
    WHERE operation_id IS NOT NULL;
