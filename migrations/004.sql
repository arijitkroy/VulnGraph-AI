BEGIN;
INSERT INTO feed(source) VALUES ('osv'),('cwe'),('asvs');
PRAGMA user_version=4;
COMMIT;
