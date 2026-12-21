CREATE TABLE workspaces (
 slug TEXT PRIMARY KEY, created TEXT NOT NULL
);
INSERT INTO workspaces VALUES ('local',CAST(CURRENT_TIMESTAMP AS TEXT));
CREATE TABLE accounts (
 workspace TEXT NOT NULL REFERENCES workspaces(slug), username TEXT NOT NULL,
 password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','reviewer','viewer')),
 enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), repositories TEXT NOT NULL,
 version INTEGER NOT NULL DEFAULT 1, PRIMARY KEY(workspace,username)
);
CREATE TABLE security_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, workspace TEXT NOT NULL, username TEXT NOT NULL,
 created TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, status INTEGER NOT NULL
);
CREATE INDEX audit_lookup ON security_events(workspace,id);
CREATE INDEX workspace_snapshots ON snapshots(owner,id);
ALTER TABLE jobs ADD COLUMN workspace TEXT NOT NULL DEFAULT 'local' REFERENCES workspaces(slug);
CREATE INDEX workspace_jobs ON jobs(workspace,updated);
