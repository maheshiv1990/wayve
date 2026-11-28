-- Audit logging settings for production Postgres (prod only).
--
-- Stored with ALTER SYSTEM in postgresql.auto.conf on the data volume, so they
-- survive container recreates. Edit this file and re-run it as the superuser;
-- everything takes effect on the reload at the end, except `logging_collector`,
-- which Postgres reads only at startup (a container recreate). Only
-- `shared_preload_libraries=pgaudit` stays in infra/docker-compose.prod.yml.
-- Don't put these back as `-c` flags there: a command-line flag overrides
-- ALTER SYSTEM.
--
-- What is logged:
-- - every connection and disconnection, with user, database, app and client;
-- - every DDL (CREATE / ALTER / DROP / TRUNCATE) and role or GRANT change, via
--   pgaudit, as `AUDIT: SESSION` lines.
-- Bind parameters are not logged and reads / data writes are not audited, so
-- row data stays out of the log (CASA 6.5.1). Set passwords as SCRAM hashes or
-- with psql's \password, never ALTER ROLE ... PASSWORD 'plain': the statement
-- text is logged.
--
-- Where it goes: JSON lines in /var/log/postgresql (the `pg_logs_prod`
-- volume), one file per weekday (postgresql-Mon.json ...), each emptied when
-- its day comes round again, so a week is kept on disk. The email-sync worker
-- copies the security lines into the `db_server_logs` table
-- (2026-11-db-server-logs.sql). Not in `docker logs` any more: the collector
-- takes the server's output.
--
-- Needs pgaudit loaded (hadal-postgres:prod, 2026-11-pgaudit.sql). ALTER SYSTEM
-- can't run inside a transaction, so run with plain psql, not `-1`. Idempotent.

\set ON_ERROR_STOP on

ALTER SYSTEM SET log_connections = on;
ALTER SYSTEM SET log_disconnections = on;
ALTER SYSTEM SET log_line_prefix = '%m [%p] user=%u db=%d app=%a client=%h ';
ALTER SYSTEM SET pgaudit.log = 'ddl, role';
ALTER SYSTEM SET pgaudit.log_catalog = off;
ALTER SYSTEM SET pgaudit.log_parameter = off;

-- JSON log files for the db_server_logs ingester. logging_collector needs a
-- restart; until then the server keeps logging to stderr.
ALTER SYSTEM SET logging_collector = on;
ALTER SYSTEM SET log_destination = 'jsonlog';
ALTER SYSTEM SET log_directory = '/var/log/postgresql';
ALTER SYSTEM SET log_filename = 'postgresql-%a.log';
ALTER SYSTEM SET log_rotation_age = '1d';
ALTER SYSTEM SET log_rotation_size = 0;
ALTER SYSTEM SET log_truncate_on_rotation = on;
-- The worker runs as another uid in another container; the volume is mounted
-- read-only into that container only.
ALTER SYSTEM SET log_file_mode = '0644';

SELECT pg_reload_conf();
