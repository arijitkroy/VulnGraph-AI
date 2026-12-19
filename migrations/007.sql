BEGIN;
CREATE TABLE console_policy (id INTEGER PRIMARY KEY, version INTEGER NOT NULL, body TEXT NOT NULL);
INSERT INTO console_policy VALUES (1,0,'{}');
CREATE TABLE conversations (
 id TEXT PRIMARY KEY, snapshot INTEGER NOT NULL REFERENCES snapshots ON DELETE CASCADE,
 actor TEXT NOT NULL, title TEXT NOT NULL, finding TEXT, version INTEGER NOT NULL DEFAULT 0, updated TEXT NOT NULL
);
CREATE INDEX conversation_lookup ON conversations(snapshot,actor,updated);
ALTER TABLE traces ADD COLUMN conversation TEXT REFERENCES conversations(id) ON DELETE CASCADE;
CREATE INDEX turn_lookup ON traces(conversation);
PRAGMA user_version=7;
COMMIT;
