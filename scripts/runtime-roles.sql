\set ON_ERROR_STOP on
\getenv api_password API_DB_PASSWORD
\getenv worker_password WORKER_DB_PASSWORD
BEGIN;
SELECT pg_advisory_xact_lock(174631);
DO $roles$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='vg_console') THEN
        CREATE ROLE vg_console LOGIN;
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='vg_worker') THEN
        CREATE ROLE vg_worker LOGIN;
    END IF;
    IF EXISTS (SELECT FROM pg_auth_members WHERE member IN ('vg_console'::regrole,'vg_worker'::regrole)) THEN
        RAISE EXCEPTION 'Unexpected runtime role membership';
    END IF;
END;
$roles$;
ALTER ROLE vg_console LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT PASSWORD :'api_password';
ALTER ROLE vg_worker LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT PASSWORD :'worker_password';
REVOKE CREATE ON SCHEMA public FROM PUBLIC, vg_console, vg_worker;
GRANT USAGE ON SCHEMA public TO vg_console, vg_worker;
COMMIT;
