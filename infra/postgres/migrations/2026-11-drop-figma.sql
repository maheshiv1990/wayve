-- The Figma integration was removed (2026-11-29). Drops its two tables: the
-- attached design links and the per-user OAuth connections (encrypted Figma
-- access and refresh tokens). Idempotent; hand-apply after the deploy that
-- removes the code, as superuser, after a backup.
BEGIN;
DROP TABLE IF EXISTS figma_links;
DROP TABLE IF EXISTS figma_accounts;
COMMIT;
