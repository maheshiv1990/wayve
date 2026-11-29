-- Remove the self-service RLS bypass flag from every policy (prod).
--
-- Every policy began `current_setting('app.bypass', true) = 'on' OR ...`, and
-- any session, `wayve_app` included, may set a custom setting, so one injected
-- `set_config('app.bypass', 'on', true)` inside a user-scoped transaction
-- opened every row of every RLS table (CASA 3.1.4, known-gaps row 267).
-- Privileged cross-tenant work doesn't need the flag: it runs on a login with
-- BYPASSRLS (today the app logins; later only the privileged pool,
-- `DATABASE_PRIV_URL`).
--
-- Each policy is changed in place (ALTER POLICY) from its live definition with
-- the flag's term taken out, so a policy that differs from init.sql keeps the
-- rest of its rule. Fails, changing nothing, if any policy still reads the flag
-- afterwards. init.sql has the same policies without the flag. Idempotent; run
-- as the superuser.

\set ON_ERROR_STOP on

BEGIN;

DO $$
DECLARE
    flag constant text := '(current_setting(''app.bypass''::text, true) = ''on''::text) OR ';
    p record;
    sql text;
BEGIN
    FOR p IN
        SELECT schemaname, tablename, policyname, qual, with_check
          FROM pg_policies
         WHERE schemaname = 'public'
           AND (qual LIKE '%app.bypass%' OR with_check LIKE '%app.bypass%')
    LOOP
        sql := format('ALTER POLICY %I ON %I.%I', p.policyname, p.schemaname, p.tablename);
        IF p.qual IS NOT NULL THEN
            sql := sql || ' USING (' || replace(p.qual, flag, '') || ')';
        END IF;
        IF p.with_check IS NOT NULL THEN
            sql := sql || ' WITH CHECK (' || replace(p.with_check, flag, '') || ')';
        END IF;
        EXECUTE sql;
    END LOOP;

    IF EXISTS (SELECT 1 FROM pg_policies
                WHERE schemaname = 'public'
                  AND (qual LIKE '%app.bypass%' OR with_check LIKE '%app.bypass%')) THEN
        RAISE EXCEPTION 'a policy still reads app.bypass: %',
            (SELECT string_agg(tablename || '.' || policyname, ', ') FROM pg_policies
              WHERE schemaname = 'public'
                AND (qual LIKE '%app.bypass%' OR with_check LIKE '%app.bypass%'));
    END IF;
END $$;

COMMIT;
