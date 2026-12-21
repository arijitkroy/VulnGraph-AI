ALTER TABLE jobs ADD COLUMN stage text NOT NULL DEFAULT 'QUEUED',
 ADD COLUMN units integer NOT NULL DEFAULT 0,
 ADD COLUMN total integer NOT NULL DEFAULT 0,
 ADD COLUMN available timestamptz NOT NULL DEFAULT now();

CREATE TABLE job_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 workspace text NOT NULL, snapshot bigint NOT NULL, action text NOT NULL,
 generation bigint NOT NULL, attempt integer NOT NULL, state text NOT NULL,
 stage text NOT NULL, duration_ms bigint, error text, recorded timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX job_events_recent ON job_events(workspace,id DESC);
CREATE INDEX job_events_snapshot ON job_events(snapshot,id DESC);
ALTER TABLE job_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_events FORCE ROW LEVEL SECURITY;
CREATE POLICY event_scope ON job_events USING (
 workspace=vg_workspace() AND (current_user='vg_worker' OR vg_admin()
 OR EXISTS (SELECT FROM snapshots s WHERE s.id=job_events.snapshot))
);
GRANT SELECT,INSERT ON job_events TO vg_console,vg_worker;
CREATE FUNCTION record_job_state() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND OLD.generation=NEW.generation AND OLD.state=NEW.state
    AND OLD.stage=NEW.stage THEN RETURN NEW; END IF;
 INSERT INTO job_events(workspace,snapshot,action,generation,attempt,state,stage,duration_ms,error)
 VALUES (NEW.workspace,NEW.snapshot,NEW.action,NEW.generation,NEW.attempts,NEW.state,
 NEW.stage,NEW.duration_ms,NEW.error);
 RETURN NEW;
END;
$$;
CREATE TRIGGER track_job AFTER INSERT OR UPDATE ON jobs FOR EACH ROW EXECUTE FUNCTION record_job_state();
CREATE INDEX jobs_dispatch ON jobs(workspace,state,available,updated);
