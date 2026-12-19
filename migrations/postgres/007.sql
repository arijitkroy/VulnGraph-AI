CREATE TABLE report_archive (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, snapshot bigint NOT NULL REFERENCES snapshots ON DELETE CASCADE,
 created TEXT NOT NULL, actor TEXT NOT NULL, format TEXT NOT NULL, scope TEXT NOT NULL,
 priority TEXT NOT NULL, size INTEGER NOT NULL, digest TEXT NOT NULL, payload bytea NOT NULL
);
CREATE INDEX report_history ON report_archive(snapshot,id);
