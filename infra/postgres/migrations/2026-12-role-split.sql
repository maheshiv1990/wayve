-- Split the app's database login into roles that each do one job (prod only).
--
-- Before: `wayve_backend` was the API's, both workers' and the boot schema
-- checks' login, and it owned every table. An owner can drop or empty its
-- tables, turn RLS off on them, change their grants and delete audit rows, so
-- one SQL injection anywhere in the app could do all of that.
--
-- After:
-- - `wayve_owner` (NOLOGIN) owns every app object. Nobody logs in as it. It has
--   BYPASSRLS so the SECURITY DEFINER helpers it owns (`app_is_channel_member`,
--   the channel member cap and admin handoff triggers) see every row, which
--   they need to, also once the logins lose BYPASSRLS.
-- - `wayve_migrator` runs the boot-time schema checks (`startup.rs`) and only
--   those. Its sessions start as `wayve_owner` (ALTER ROLE ... SET role), so
--   what it creates belongs to the owner. Only the API container has its URL.
-- - `wayve_backend` (API) and `wayve_worker` (email sync + body workers) own
--   nothing and get SELECT / INSERT / UPDATE / DELETE only: no DDL, TRUNCATE,
--   TRIGGER or REFERENCES, and they can't change any grant.
-- - People: the superuser `rwayve` is break-glass for the owner. Each super
--   admin gets a named login (`scripts/secure-db.sh add-admin <name>`): a
--   NOINHERIT member of `wayve_owner`, so it can do nothing until it runs
--   `SET ROLE wayve_owner`. Both log every statement (pgaudit.log = 'all').
--
-- `wayve_backend` and `wayve_worker` keep BYPASSRLS for now: many queries run
-- on the pool outside a user-scoped transaction and rely on it. Taking it away
-- is a later, separate change.
--
-- No passwords here: `scripts/secure-db.sh apply-roles` sets them as SCRAM
-- verifiers, so the plain text never reaches the pgaudit log. Needs
-- 2026-11-app-login-role.sql first. Idempotent; run as the superuser.
-- `secure-db.sh fix-ownership` re-runs it after a hand migration so new objects
-- belong to `wayve_owner`.

\set ON_ERROR_STOP on

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wayve_backend') THEN
        RAISE EXCEPTION 'wayve_backend is missing: run 2026-11-app-login-role.sql (secure-db.sh apply) first';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wayve_owner') THEN
        CREATE ROLE wayve_owner NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wayve_migrator') THEN
        CREATE ROLE wayve_migrator LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wayve_worker') THEN
        CREATE ROLE wayve_worker LOGIN;
    END IF;
END $$;

ALTER ROLE wayve_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;
ALTER ROLE wayve_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
ALTER ROLE wayve_worker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS;
ALTER ROLE wayve_backend NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;

-- The migrator's sessions run as the owner from the first statement.
GRANT wayve_owner TO wayve_migrator;
ALTER ROLE wayve_migrator SET role = 'wayve_owner';

-- The worker runs the same RLS-scoped helpers as the API in places.
GRANT wayve_app TO wayve_worker;

-- People's sessions log every statement, not only DDL and role changes.
-- pgaudit.log can only be set by a superuser, so a login can't turn it off.
ALTER ROLE CURRENT_USER SET pgaudit.log = 'all';

DO $$
BEGIN
    EXECUTE format('GRANT CONNECT, TEMPORARY ON DATABASE %I TO wayve_worker, wayve_migrator',
                   current_database());
END $$;

-- Only the owner creates objects in `public`.
GRANT USAGE, CREATE ON SCHEMA public TO wayve_owner;
REVOKE CREATE ON SCHEMA public FROM wayve_backend;
GRANT USAGE ON SCHEMA public TO wayve_backend, wayve_worker;

-- Everything wayve_backend owned (tables with their indexes, sequences,
-- policies and triggers; functions; types) moves to the owner. The grants it
-- made, e.g. to wayve_app, move with them.
REASSIGN OWNED BY wayve_backend TO wayve_owner;

-- Objects still owned by the superuser (a hand migration run without SET ROLE)
-- move too. Extension members (pgcrypto, pgaudit) stay with their owner.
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
           AND pg_get_userbyid(c.relowner) <> 'wayve_owner'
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
        EXECUTE format('ALTER %s %s OWNER TO wayve_owner',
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
           AND pg_get_userbyid(p.proowner) <> 'wayve_owner'
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid
                              AND d.deptype = 'e')
    LOOP
        EXECUTE format('ALTER ROUTINE %s OWNER TO wayve_owner', r.obj);
    END LOOP;

    FOR r IN
        SELECT t.oid::regtype AS obj
          FROM pg_type t
          JOIN pg_namespace n ON n.oid = t.typnamespace
         WHERE n.nspname = 'public'
           AND t.typtype IN ('e', 'd')
           AND pg_get_userbyid(t.typowner) <> 'wayve_owner'
           AND NOT EXISTS (SELECT 1 FROM pg_depend d
                            WHERE d.classid = 'pg_type'::regclass AND d.objid = t.oid
                              AND d.deptype = 'e')
    LOOP
        EXECUTE format('ALTER TYPE %s OWNER TO wayve_owner', r.obj);
    END LOOP;
END $$;

-- A SECURITY DEFINER helper runs with a fixed search_path (CASA 3.1.4).
CREATE OR REPLACE FUNCTION app_is_channel_member(cid int, uid int)
RETURNS boolean LANGUAGE sql SECURITY DEFINER STABLE
SET search_path = public, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM public.channel_members WHERE channel_id = cid AND user_id = uid)
$$;
ALTER FUNCTION app_is_channel_member(int, int) OWNER TO wayve_owner;

-- The logins: rows, not schema. Ownership no longer gives them anything.
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO wayve_backend, wayve_worker;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO wayve_backend, wayve_worker;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO wayve_backend, wayve_worker;
-- Left over from when the backend owned the schema or got ALL from the
-- superuser's default privileges.
REVOKE TRUNCATE, REFERENCES, TRIGGER ON ALL TABLES IN SCHEMA public FROM wayve_backend, wayve_worker;
REVOKE UPDATE ON ALL SEQUENCES IN SCHEMA public FROM wayve_backend, wayve_worker;

-- What the owner (the migrator, a hand migration under SET ROLE) creates later.
ALTER DEFAULT PRIVILEGES FOR ROLE wayve_owner IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO wayve_backend, wayve_worker;
ALTER DEFAULT PRIVILEGES FOR ROLE wayve_owner IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO wayve_backend, wayve_worker;
ALTER DEFAULT PRIVILEGES FOR ROLE wayve_owner IN SCHEMA public
    GRANT EXECUTE ON FUNCTIONS TO wayve_backend, wayve_worker;
-- The same read grants wayve_app has on everything else today.
ALTER DEFAULT PRIVILEGES FOR ROLE wayve_owner IN SCHEMA public
    GRANT SELECT ON TABLES TO wayve_app;
ALTER DEFAULT PRIVILEGES FOR ROLE wayve_owner IN SCHEMA public
    GRANT USAGE ON SEQUENCES TO wayve_app;

-- The superuser's default privileges gave the backend ALL (incl. TRUNCATE and
-- TRIGGER) on what it creates (2026-11-app-login-role.sql); rows only now.
ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER IN SCHEMA public
    REVOKE ALL ON TABLES FROM wayve_backend;
ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER IN SCHEMA public
    REVOKE ALL ON SEQUENCES FROM wayve_backend;
ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO wayve_backend, wayve_worker;
ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO wayve_backend, wayve_worker;
ALTER DEFAULT PRIVILEGES FOR ROLE CURRENT_USER IN SCHEMA public
    GRANT EXECUTE ON FUNCTIONS TO wayve_backend, wayve_worker;

-- wayve_backend no longer creates anything, so its default privileges are moot.
ALTER DEFAULT PRIVILEGES FOR ROLE wayve_backend IN SCHEMA public
    REVOKE SELECT ON TABLES FROM wayve_app;
ALTER DEFAULT PRIVILEGES FOR ROLE wayve_backend IN SCHEMA public
    REVOKE USAGE ON SEQUENCES FROM wayve_app;
