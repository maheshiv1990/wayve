-- Table-by-table privileges for the RLS role, and append-only audit tables (prod).
--
-- The same block ends infra/postgres/init.sql, so a fresh database matches.
-- Needs 2026-12-role-split.sql first on prod (its roles are optional here).
-- Idempotent; run as the superuser: `sudo scripts/secure-db.sh psql < this file`.

\set ON_ERROR_STOP on

-- ============================================================================
-- wayve_app: least privilege (CASA 3.1.4, 5.1.8)
-- ============================================================================
-- `wayve_app` is the role user-scoped transactions switch to (db.rs
-- `with_rls_user_tx`). It used to read every table, and every future one by
-- default, so one injected query inside such a transaction could read password
-- hashes, API-key hashes, mailbox token ciphertext and wrapped keys. Now it gets:
--   - rows of the RLS tables (each policy limits them to the caller's own);
--   - read on the few non-RLS tables the user-scoped queries and the RLS
--     policies join (shared-inbox membership, snoozes, labels);
--   - `users` and `email_accounts` without their credential columns, and
--     `organizations (id, name)`;
--   - nothing else, and nothing on tables created later unless granted here.
-- A new user-scoped query on another table needs a grant in this block (and the
-- same in infra/postgres/migrations/2026-12-table-grants.sql).
--
-- Audit tables are append-only for the app logins (`wayve_backend`,
-- `wayve_worker`, when they exist): INSERT and SELECT, no UPDATE / DELETE /
-- TRUNCATE. Retention pruning goes through `app_prune_log`, which runs as the
-- owner and keeps at least 7 days (30 for db_server_logs). Foreign-key cascades
-- from a deleted user still apply: they run as the table owner.
--
-- Idempotent. Run as the superuser (or the schema owner).

-- Who has the password, for the caller only: `wayve_app` can't read the column.
CREATE OR REPLACE FUNCTION app_user_has_password(uid int)
RETURNS boolean LANGUAGE sql SECURITY DEFINER STABLE
SET search_path = public, pg_temp AS $$
    SELECT u.password IS NOT NULL FROM public.users u
     WHERE u.id = uid AND uid = nullif(current_setting('app.user_id', true), '')::int
$$;
REVOKE ALL ON FUNCTION app_user_has_password(int) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_user_has_password(int) TO wayve_app;

-- Retention pruning for the append-only logs, with a floor so a misused login
-- can't wipe recent history.
CREATE OR REPLACE FUNCTION app_prune_log(log_table text, keep_days int)
RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
DECLARE
    deleted bigint;
BEGIN
    CASE log_table
        WHEN 'audit_logs' THEN
            DELETE FROM public.audit_logs
             WHERE created_at < now() - make_interval(days => greatest(keep_days, 7));
        WHEN 'activity_events' THEN
            DELETE FROM public.activity_events
             WHERE created_at < now() - make_interval(days => greatest(keep_days, 7));
        WHEN 'db_server_logs' THEN
            DELETE FROM public.db_server_logs
             WHERE logged_at < now() - make_interval(days => greatest(keep_days, 30));
        ELSE
            RAISE EXCEPTION 'app_prune_log: % is not a prunable log', log_table;
    END CASE;
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END
$$;
REVOKE ALL ON FUNCTION app_prune_log(text, int) FROM PUBLIC;

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM wayve_app;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM wayve_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM wayve_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM wayve_app;

DO $$
DECLARE
    -- Row-level security limits each of these to the caller's own rows.
    rls_tables text[] := ARRAY[
        'notes', 'tasks', 'task_attachments', 'drive_files', 'folders',
        'meetings', 'meeting_participants', 'reminders', 'noise_senders',
        'secure_messages', 'user_jira_connections', 'user_gitlab_connections',
        'emails', 'email_attachments', 'email_threads', 'email_thread_meta',
        'email_contacts', 'messages', 'channels', 'channel_members',
        'channel_messages', 'channel_invites', 'channel_join_requests',
        'chat_attachments', 'message_reactions'];
    -- Read by the user-scoped queries and the RLS policies; no secrets.
    read_tables text[] := ARRAY[
        'shared_inbox_members', 'shared_inbox_email_state', 'email_snoozes',
        'mailbox_labels'];
    -- Never readable as wayve_app, whatever their name.
    secret_columns text := '(password|token|secret|salt|private_key|jti|_iv$|_encrypted$|^sso_sub$|^external_id$)';
    t text;
    cols text;
    r record;
BEGIN
    FOREACH t IN ARRAY rls_tables LOOP
        IF to_regclass('public.' || t) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON public.%I TO wayve_app', t);
        END IF;
    END LOOP;
    FOREACH t IN ARRAY read_tables LOOP
        IF to_regclass('public.' || t) IS NOT NULL THEN
            EXECUTE format('GRANT SELECT ON public.%I TO wayve_app', t);
        END IF;
    END LOOP;

    -- The serial / identity sequences of the RLS tables, for INSERT.
    FOR r IN
        SELECT s.oid::regclass AS seq
          FROM pg_class s
          JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = s.oid
                          AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
          JOIN pg_class tbl ON tbl.oid = d.refobjid
          JOIN pg_namespace n ON n.oid = tbl.relnamespace
         WHERE s.relkind = 'S' AND n.nspname = 'public' AND tbl.relname = ANY (rls_tables)
    LOOP
        EXECUTE format('GRANT USAGE ON SEQUENCE %s TO wayve_app', r.seq);
    END LOOP;

    -- users and email_accounts: every column except the credentials.
    FOREACH t IN ARRAY ARRAY['users', 'email_accounts'] LOOP
        SELECT string_agg(quote_ident(a.attname), ', ' ORDER BY a.attnum) INTO cols
          FROM pg_attribute a
         WHERE a.attrelid = ('public.' || t)::regclass
           AND a.attnum > 0 AND NOT a.attisdropped
           AND a.attname !~ secret_columns;
        EXECUTE format('GRANT SELECT (%s) ON public.%I TO wayve_app', cols, t);
    END LOOP;
    GRANT SELECT (id, name) ON public.organizations TO wayve_app;

    -- Logins that exist only in prod (2026-12-role-split.sql).
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wayve_owner') THEN
        ALTER DEFAULT PRIVILEGES FOR ROLE wayve_owner IN SCHEMA public REVOKE ALL ON TABLES FROM wayve_app;
        ALTER DEFAULT PRIVILEGES FOR ROLE wayve_owner IN SCHEMA public REVOKE ALL ON SEQUENCES FROM wayve_app;
        ALTER FUNCTION app_user_has_password(int) OWNER TO wayve_owner;
        ALTER FUNCTION app_prune_log(text, int) OWNER TO wayve_owner;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wayve_backend') THEN
        ALTER DEFAULT PRIVILEGES FOR ROLE wayve_backend IN SCHEMA public REVOKE ALL ON TABLES FROM wayve_app;
        ALTER DEFAULT PRIVILEGES FOR ROLE wayve_backend IN SCHEMA public REVOKE ALL ON SEQUENCES FROM wayve_app;
    END IF;
    FOREACH t IN ARRAY ARRAY['wayve_backend', 'wayve_worker'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = t) THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION app_prune_log(text, int) TO %I', t);
            EXECUTE format(
                'REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_logs, public.api_key_audit_log, '
                'public.activity_events, public.org_key_audit_log, public.db_server_logs FROM %I', t);
        END IF;
    END LOOP;
END $$;

GRANT EXECUTE ON FUNCTION app_is_channel_member(int, int) TO wayve_app;
