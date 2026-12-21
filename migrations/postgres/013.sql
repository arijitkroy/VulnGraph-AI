CREATE TABLE report_jobs (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 snapshot bigint NOT NULL REFERENCES snapshots ON DELETE CASCADE,
 actor text NOT NULL, format text NOT NULL, scope text NOT NULL, priority text NOT NULL,
 state text NOT NULL DEFAULT 'QUEUED', stage text NOT NULL DEFAULT 'QUEUED',
 attempts integer NOT NULL DEFAULT 0, updated timestamptz NOT NULL DEFAULT now(),
 available timestamptz NOT NULL DEFAULT now(), duration_ms bigint, error text, report_id bigint
);
CREATE INDEX report_job_dispatch ON report_jobs(state,available,updated);
CREATE INDEX report_jobs_recent ON report_jobs(snapshot,id DESC);
CREATE UNIQUE INDEX report_active ON report_jobs(snapshot,actor,format,scope,priority)
 WHERE state IN ('QUEUED','SENT','RUNNING');
ALTER TABLE report_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE report_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY report_job_scope ON report_jobs USING (
 (current_user='vg_worker' OR vg_admin() OR actor=vg_actor())
 AND EXISTS (SELECT FROM snapshots s WHERE s.id=report_jobs.snapshot)
);
GRANT SELECT,INSERT,UPDATE ON report_jobs TO vg_console,vg_worker;
GRANT SELECT,INSERT,DELETE ON report_archive TO vg_worker;
