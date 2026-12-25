-- Version the existing immutable hash chain and establish a transactional head.
-- Historical hashes are never recomputed. Invalid legacy history blocks migration.

ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS sequence BIGINT;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS hash_version TEXT NOT NULL DEFAULT 'v1';

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;

DO $$
DECLARE
    entry RECORD;
    expected_hash TEXT := '0000000000000000000000000000000000000000000000000000000000000000';
    next_sequence BIGINT := 0;
    total_rows BIGINT;
    matching_rows BIGINT;
BEGIN
    SELECT COUNT(*) INTO total_rows FROM audit_logs;
    WHILE next_sequence < total_rows LOOP
        SELECT COUNT(*) INTO matching_rows
        FROM audit_logs
        WHERE prev_hash = expected_hash;
        IF matching_rows <> 1 THEN
            RAISE EXCEPTION 'Existing audit history has a missing link or fork after sequence %; validate/restore it before applying migration 010', next_sequence;
        END IF;
        SELECT id, hash INTO entry
        FROM audit_logs
        WHERE prev_hash = expected_hash;
        next_sequence := next_sequence + 1;
        IF entry.hash !~ '^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'Existing audit record % has no valid SHA-256 hash; validate/restore it before applying migration 010', entry.id;
        END IF;
        UPDATE audit_logs
        SET sequence = next_sequence, hash_version = 'v1'
        WHERE id = entry.id;
        expected_hash := entry.hash;
    END LOOP;
END;
$$;

ALTER TABLE audit_logs ALTER COLUMN sequence SET NOT NULL;
ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_hash_version_check
    CHECK (hash_version IN ('v1', 'v2'));
ALTER TABLE audit_logs ADD CONSTRAINT audit_logs_hash_format_check
    CHECK (hash ~ '^[0-9a-f]{64}$' AND prev_hash ~ '^[0-9a-f]{64}$');
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_logs_sequence
    ON audit_logs (sequence);

CREATE TABLE audit_chain_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    last_sequence BIGINT NOT NULL CHECK (last_sequence >= 0),
    last_hash TEXT NOT NULL CHECK (last_hash ~ '^[0-9a-f]{64}$'),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO audit_chain_state (singleton, last_sequence, last_hash)
SELECT TRUE, COALESCE(MAX(sequence), 0), COALESCE(
    (SELECT hash FROM audit_logs ORDER BY sequence DESC LIMIT 1),
    '0000000000000000000000000000000000000000000000000000000000000000'
)
FROM audit_logs;

CREATE OR REPLACE FUNCTION audit_logs_validate_append() RETURNS trigger AS $$
DECLARE
    current_sequence BIGINT;
    current_hash TEXT;
BEGIN
    SELECT last_sequence, last_hash
    INTO current_sequence, current_hash
    FROM audit_chain_state
    WHERE singleton = TRUE
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Audit chain checkpoint is missing';
    END IF;
    IF NEW.sequence <> current_sequence + 1 THEN
        RAISE EXCEPTION 'Audit sequence conflict: expected %, got %', current_sequence + 1, NEW.sequence;
    END IF;
    IF NEW.prev_hash <> current_hash THEN
        RAISE EXCEPTION 'Audit previous hash does not match the durable checkpoint';
    END IF;
    IF NEW.hash_version NOT IN ('v1', 'v2') OR NEW.hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'Invalid audit hash version or hash format';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION audit_logs_advance_checkpoint() RETURNS trigger AS $$
BEGIN
    UPDATE audit_chain_state
    SET last_sequence = NEW.sequence,
        last_hash = NEW.hash,
        updated_at = NOW()
    WHERE singleton = TRUE;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_validate_append ON audit_logs;
CREATE TRIGGER trg_audit_logs_validate_append
    BEFORE INSERT ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_validate_append();
DROP TRIGGER IF EXISTS trg_audit_logs_advance_checkpoint ON audit_logs;
CREATE TRIGGER trg_audit_logs_advance_checkpoint
    AFTER INSERT ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_advance_checkpoint();

CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_immutable();