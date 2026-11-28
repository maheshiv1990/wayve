-- Postgres server log lines saved in the database (same DDL as init.sql).
--
-- The email-sync worker (`observability::db_server_log`) reads the server's
-- JSON log files (2026-11-postgres-logging.sql) and keeps only the security
-- lines: connections, disconnections, failed logins and pgaudit's DDL / role
-- changes. Row data never reaches this table: a line's `detail`, `statement`
-- and `hint` are not copied, and pgaudit logs no bind parameters.
--
-- Not tamper-proof: the superuser can delete rows. Pruned after
-- DB_SERVER_LOG_RETENTION_DAYS (default 90). Idempotent.

CREATE TABLE IF NOT EXISTS db_server_logs (
    id BIGSERIAL PRIMARY KEY,
    logged_at TIMESTAMPTZ NOT NULL,
    -- connect | disconnect | auth_failed | audit
    kind TEXT NOT NULL,
    severity TEXT,
    db_user TEXT,
    db_name TEXT,
    application TEXT,
    client TEXT,
    pid INTEGER,
    message TEXT NOT NULL,
    -- Postgres' own line identity, so re-reading a file never duplicates.
    session_id TEXT NOT NULL,
    line_num BIGINT NOT NULL,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT db_server_logs_kind_chk
        CHECK (kind IN ('connect', 'disconnect', 'auth_failed', 'audit')),
    CONSTRAINT db_server_logs_line_uniq UNIQUE (session_id, line_num)
);
CREATE INDEX IF NOT EXISTS idx_db_server_logs_logged_at
    ON db_server_logs (logged_at DESC);
CREATE INDEX IF NOT EXISTS idx_db_server_logs_kind
    ON db_server_logs (kind, logged_at DESC);

-- How far into each log file the worker has read. Files are reused weekly
-- (postgresql-Mon.json ...), so a file shorter than its offset starts over.
CREATE TABLE IF NOT EXISTS db_server_log_cursor (
    file_name TEXT PRIMARY KEY,
    byte_offset BIGINT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
