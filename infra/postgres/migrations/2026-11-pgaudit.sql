-- pgaudit: audit log of schema and role changes (prod only).
--
-- Needs the hadal-postgres:prod image (infra/postgres/Dockerfile.prod) with
-- `shared_preload_libraries=pgaudit`, see infra/docker-compose.prod.yml. Not in
-- init.sql: the stock postgres:15 used by dev and CI has no pgaudit, and the
-- CREATE would fail there.
--
-- The extension adds the event triggers pgaudit uses to name the objects a
-- DDL statement touched. Idempotent.
CREATE EXTENSION IF NOT EXISTS pgaudit;
