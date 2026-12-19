BEGIN;
CREATE TABLE advisory (
 source TEXT NOT NULL, identifier TEXT NOT NULL, modified TEXT NOT NULL,
 body TEXT NOT NULL, search_text TEXT NOT NULL, PRIMARY KEY(source,identifier)
);
CREATE INDEX advisory_recent ON advisory(modified DESC,identifier);
CREATE TABLE advisory_package (
 ecosystem TEXT NOT NULL, package TEXT NOT NULL, source TEXT NOT NULL, identifier TEXT NOT NULL,
 PRIMARY KEY(ecosystem,package,source,identifier),
 FOREIGN KEY(source,identifier) REFERENCES advisory ON DELETE CASCADE
);
CREATE INDEX advisory_reverse ON advisory_package(source,identifier);
CREATE TABLE feed (
 source TEXT PRIMARY KEY, enabled INTEGER DEFAULT 0, watermark TEXT, since_date TEXT,
 etag TEXT, next_run BIGINT DEFAULT 0, lease BIGINT DEFAULT 0, last_success BIGINT, last_error TEXT
);
INSERT INTO feed(source) VALUES ('github'),('kev'),('nvd');
CREATE TABLE feed_run (
 id TEXT PRIMARY KEY, source TEXT NOT NULL, started BIGINT NOT NULL, finished BIGINT,
 state TEXT NOT NULL, changed INTEGER DEFAULT 0, detail TEXT
);
CREATE INDEX feed_history ON feed_run(started DESC);
PRAGMA user_version=3;
COMMIT;
