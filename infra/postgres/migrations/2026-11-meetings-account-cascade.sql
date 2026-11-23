-- Foreign key with cascade deletion for meetings imported from external mail/calendar accounts
-- Ensures synced Google/Microsoft meetings are deleted when the connected account is removed.

DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_meetings_account') THEN
    ALTER TABLE meetings
      ADD CONSTRAINT fk_meetings_account
      FOREIGN KEY (account_id)
      REFERENCES email_accounts(id)
      ON DELETE CASCADE;
  END IF;
END $$;
