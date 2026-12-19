CREATE TABLE IF NOT EXISTS snapshots(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, owner text NOT NULL, name text NOT NULL, revision text NOT NULL,
 created text DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::text, state text DEFAULT 'QUEUED', digest text, inventory text,
 UNIQUE(owner,name,revision));
CREATE TABLE IF NOT EXISTS records(
 snapshot bigint REFERENCES snapshots ON DELETE CASCADE, key text, kind text, body text,
 PRIMARY KEY(snapshot,key));
CREATE TABLE IF NOT EXISTS reviews(
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, snapshot bigint, key text, actor text, status text, note text,
 created text DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::text, FOREIGN KEY(snapshot,key) REFERENCES records ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS traces(
 rowid bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, snapshot bigint REFERENCES snapshots ON DELETE CASCADE, actor text,
 created text DEFAULT (CURRENT_TIMESTAMP AT TIME ZONE 'UTC')::text, body text);
CREATE INDEX IF NOT EXISTS trace_lookup ON traces(snapshot,actor,rowid DESC);
CREATE INDEX IF NOT EXISTS review_lookup ON reviews(snapshot,id);
CREATE TABLE IF NOT EXISTS jobs(
 snapshot bigint PRIMARY KEY, action text NOT NULL, payload bytea, state text DEFAULT 'QUEUED',
 attempts integer DEFAULT 0, updated timestamptz DEFAULT now(), error text, duration_ms bigint,
 generation bigint DEFAULT 1);
CREATE TABLE IF NOT EXISTS indexed(
 snapshot bigint PRIMARY KEY, collection text NOT NULL, config text NOT NULL);
