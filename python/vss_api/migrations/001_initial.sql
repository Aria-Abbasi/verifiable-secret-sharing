-- Ceremony ledger schema. Only public ceremony metadata is persisted:
-- group parameters, threshold, commitments and digests. Secrets and share
-- values are never written to disk.
CREATE TABLE IF NOT EXISTS ceremonies (
    id            TEXT PRIMARY KEY,
    group_name    TEXT NOT NULL,
    threshold     INTEGER NOT NULL CHECK (threshold BETWEEN 1 AND 255),
    total         INTEGER NOT NULL CHECK (total BETWEEN 1 AND 255),
    secret_length INTEGER NOT NULL CHECK (secret_length >= 0),
    commitments   TEXT NOT NULL,
    digest        TEXT NOT NULL,
    created_at    TEXT NOT NULL,
    CHECK (threshold <= total)
);

CREATE INDEX IF NOT EXISTS idx_ceremonies_created_at ON ceremonies (created_at DESC);

CREATE TABLE IF NOT EXISTS audit_log (
    seq         INTEGER PRIMARY KEY,
    action      TEXT NOT NULL CHECK (action IN ('split', 'register', 'combine', 'verify')),
    ceremony_id TEXT REFERENCES ceremonies (id),
    digest      TEXT NOT NULL,
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL UNIQUE,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_log (created_at DESC);
