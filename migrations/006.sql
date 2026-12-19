BEGIN;
CREATE TABLE report_archive (
 id INTEGER PRIMARY KEY AUTOINCREMENT, snapshot INTEGER NOT NULL REFERENCES snapshots ON DELETE CASCADE,
 created TEXT NOT NULL, actor TEXT NOT NULL, format TEXT NOT NULL, scope TEXT NOT NULL,
 priority TEXT NOT NULL, size INTEGER NOT NULL, digest TEXT NOT NULL, payload BLOB NOT NULL
);
CREATE INDEX report_history ON report_archive(snapshot,id);
PRAGMA user_version=6;
COMMIT;
