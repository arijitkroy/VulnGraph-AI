BEGIN;
ALTER TABLE reviews ADD COLUMN assessment TEXT;
PRAGMA user_version=5;
COMMIT;
