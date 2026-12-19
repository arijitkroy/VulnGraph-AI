BEGIN;
ALTER TABLE snapshots ADD COLUMN origin TEXT;
PRAGMA user_version=2;
COMMIT;
