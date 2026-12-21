BEGIN;
CREATE TABLE factors (
 workspace TEXT NOT NULL REFERENCES workspaces(slug),
 username TEXT NOT NULL, secret TEXT NOT NULL,
 last_step BIGINT NOT NULL, recovery TEXT NOT NULL,
 PRIMARY KEY(workspace,username)
);
PRAGMA user_version=9;
COMMIT;
