-- Audit logging settings for production Postgres (prod only).
--
-- Stored with ALTER SYSTEM in postgresql.auto.conf on the data volume, so they
-- survive container recreates and can be changed later with a reload, no
-- restart: edit this file, re-run it as the superuser. Only
-- `shared_preload_libraries=pgaudit` stays in infra/docker-compose.prod.yml,
-- because Postgres reads it only at startup. Don't put these back as `-c` flags
-- there: a command-line flag overrides ALTER SYSTEM.
--
-- What they log (`docker logs hadal_postgres_prod`):
-- - every connection and disconnection, with user, database, app and client;
-- - every DDL (CREATE / ALTER / DROP / TRUNCATE) and role or GRANT change, via
--   pgaudit, as `AUDIT: SESSION` lines.
-- Bind parameters are not logged and reads / data writes are not audited, so
-- row data stays out of the log (CASA 6.5.1). Set passwords as SCRAM hashes or
-- with psql's \password, never ALTER ROLE ... PASSWORD 'plain': the statement
-- text is logged.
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

SELECT pg_reload_conf();
