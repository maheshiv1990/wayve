-- The backend's own database login, instead of the superuser (prod only).
--
-- Until now the backend, both email workers and every admin tool logged in as
-- `rwayve`, the cluster superuser. A superuser can read and write server
-- files, run shell commands (COPY ... PROGRAM), create roles and change server
-- settings, so any SQL injection or leaked DATABASE_URL was a full takeover of
-- the database host.
--
-- `wayve_backend` is an ordinary role that:
-- - owns the app's tables, sequences, functions and types, so the boot-time
--   schema checks in `startup.rs` (ALTER TABLE ... ADD COLUMN IF NOT EXISTS,
--   CREATE INDEX, CREATE POLICY) keep working;
-- - keeps BYPASSRLS, because several tables use FORCE ROW LEVEL SECURITY and
--   the owner-pool paths (sync worker, auth, admin) rely on not being filtered.
--   User-scoped reads still switch to `wayve_app` with SET LOCAL ROLE, which
--   is why it is a member of `wayve_app`;
-- - has no SUPERUSER, CREATEDB, CREATEROLE or REPLICATION.
--
-- Also: only named roles may connect to the app database (no PUBLIC CONNECT).
--
-- No password here: `scripts/secure-db.sh apply` sets it from a SCRAM hash so
-- the plain text never reaches the pgaudit statement log. Idempotent; run as
-- the superuser. `scripts/secure-db.sh fix-ownership` re-runs it after a hand
-- migration so new objects belong to `wayve_backend` too.

\set ON_ERROR_STOP on

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wayve_backend') THEN
        CREATE ROLE wayve_backend LOGIN;
    END IF;
END $$;
ALTER ROLE wayve_backend LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
    BYPASSRLS;

-- SET LOCAL ROLE wayve_app for the RLS-scoped transactions (db.rs).
GRANT wayve_app TO wayve_backend;

-- The app database: only named roles connect. The superuser connects anyway.
DO $$
BEGIN
    EXECUTE format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO wayve_backend', current_database());
    IF current_database() <> 'postgres' THEN
        REVOKE CONNECT, TEMPORARY ON DATABASE postgres FROM PUBLIC;
    END IF;
END $$;

-- The boot-time schema checks create tables and indexes in `public`.
GRANT USAGE, CREATE ON SCHEMA public TO wayve_backend;

-- Hand every app object in `public` to wayve_backend. Extension members
-- (pgcrypto) stay with their owner. ALTER TABLE also moves the table's
-- indexes and its serial / identity sequences.
DO $$
DECLARE
    r record;
BEGIN
    FOR r IN
        SELECT c.oid::regclass AS obj, c.relkind
          FROM pg_class c
          JOIN pg_namespace n ON n.oid = c.relnamespace
         WHERE n.nspname = 'public'
           AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S')
           AND pg_get_userbyid(c.relowner) <> 'wayve_backend'
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                              AND d.deptype = 'e')
           -- A sequence owned by a column moves with its table.
           AND NOT (c.relkind = 'S' AND EXISTS (
                    SELECT 1 FROM pg_depend d
                     WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                       AND d.refclassid = 'pg_class'::regclass
                       AND d.deptype IN ('a', 'i')))
         ORDER BY c.relkind DESC
    LOOP
        EXECUTE format('ALTER %s %s OWNER TO wayve_backend',
            CASE r.relkind
                WHEN 'v' THEN 'VIEW'
                WHEN 'm' THEN 'MATERIALIZED VIEW'
                WHEN 'f' THEN 'FOREIGN TABLE'
                WHEN 'S' THEN 'SEQUENCE'
                ELSE 'TABLE'
            END,
            r.obj);
    END LOOP;

    FOR r IN
        SELECT p.oid::regprocedure AS obj
          FROM pg_proc p
          JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'public'
           AND pg_get_userbyid(p.proowner) <> 'wayve_backend'
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
                              AND d.deptype = 'e')
    LOOP
        EXECUTE format('ALTER ROUTINE %s OWNER TO wayve_backend', r.obj);
    END LOOP;

    -- Enums and domains; a table's row type and array types follow their owner.
    FOR r IN
        SELECT t.oid::regtype AS obj
          FROM pg_type t
          JOIN pg_namespace n ON n.oid = t.typnamespace
         WHERE n.nspname = 'public'
           AND t.typtype IN ('e', 'd')
           AND pg_get_userbyid(t.typowner) <> 'wayve_backend'
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid
                              AND d.deptype = 'e')
    LOOP
        EXECUTE format('ALTER TYPE %s OWNER TO wayve_backend', r.obj);
    END LOOP;
END $$;

-- Objects wayve_backend creates later get the same read grants init.sql gives
-- wayve_app for the superuser's objects.
ALTER DEFAULT PRIVILEGES FOR ROLE wayve_backend IN SCHEMA public
    GRANT SELECT ON TABLES TO wayve_app;
ALTER DEFAULT PRIVILEGES FOR ROLE wayve_backend IN SCHEMA public
    GRANT USAGE ON SEQUENCES TO wayve_app;

-- A hand migration still run as the superuser leaves its objects usable by the
-- app (until `secure-db.sh fix-ownership` hands them over).
ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER IN SCHEMA public
    GRANT ALL ON TABLES TO wayve_backend;
ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER IN SCHEMA public
    GRANT ALL ON SEQUENCES TO wayve_backend;
ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER IN SCHEMA public
    GRANT EXECUTE ON FUNCTIONS TO wayve_backend;
