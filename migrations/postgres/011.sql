-- All tenant context is transaction-local. No workspace means no snapshot access.
CREATE FUNCTION vg_workspace() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('vg.workspace', true),'')
$$;
CREATE FUNCTION vg_actor() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT NULLIF(current_setting('vg.actor', true),'')
$$;
CREATE FUNCTION vg_admin() RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT current_setting('vg.role', true)='admin'
$$;
CREATE FUNCTION vg_operator() RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT current_setting('vg.operator', true)='1'
$$;

CREATE POLICY workspaces_read ON workspaces FOR SELECT
 USING (slug=vg_workspace() OR vg_operator() OR current_user='vg_worker');
CREATE POLICY workspaces_create ON workspaces FOR INSERT WITH CHECK (vg_operator());
CREATE POLICY members ON accounts USING
 (workspace=vg_workspace() AND (vg_admin() OR username=vg_actor()))
 WITH CHECK (workspace=vg_workspace() AND (vg_admin() OR username=vg_actor()));
CREATE POLICY own_factor ON factors USING
 (username=vg_actor() AND workspace=CASE WHEN vg_operator() THEN 'local' ELSE vg_workspace() END);
CREATE POLICY event_read ON security_events FOR SELECT USING (workspace=vg_workspace() AND vg_admin());
CREATE POLICY event_append ON security_events FOR INSERT WITH CHECK
 (workspace=vg_workspace() AND (username=vg_actor() OR username='anonymous'));

CREATE POLICY repository ON snapshots USING (
 owner=vg_workspace() AND
 (current_user='vg_worker' OR vg_admin() OR current_setting('vg.repositories',true)='null'
 OR jsonb_exists(NULLIF(current_setting('vg.repositories',true),'')::jsonb,name))
);
CREATE POLICY records_scope ON records USING (EXISTS (SELECT FROM snapshots s WHERE s.id=records.snapshot));
CREATE POLICY reviews_scope ON reviews USING (EXISTS (SELECT FROM snapshots s WHERE s.id=reviews.snapshot));
CREATE POLICY exports_scope ON report_archive USING (EXISTS (SELECT FROM snapshots s WHERE s.id=report_archive.snapshot));
CREATE POLICY personal_threads ON conversations USING
 (actor=vg_actor() AND EXISTS (SELECT FROM snapshots s WHERE s.id=conversations.snapshot));
CREATE POLICY personal_traces ON traces USING
 (actor=vg_actor() AND EXISTS (SELECT FROM snapshots s WHERE s.id=traces.snapshot));
-- Purge jobs survive snapshot deletion. The recorded workspace remains authoritative.
CREATE POLICY queue_scope ON jobs USING (
 workspace=vg_workspace() AND (current_user='vg_worker' OR vg_admin()
 OR EXISTS (SELECT FROM snapshots s WHERE s.id=jobs.snapshot))
);
CREATE POLICY index_scope ON indexed USING (
 EXISTS (SELECT FROM snapshots s WHERE s.id=indexed.snapshot)
 OR EXISTS (SELECT FROM jobs j WHERE j.snapshot=indexed.snapshot AND j.action='purge')
);

DO $policies$
DECLARE relation_name text;
BEGIN
 FOREACH relation_name IN ARRAY ARRAY['workspaces','accounts','factors','security_events',
 'snapshots','records','reviews','report_archive','conversations','traces','jobs','indexed']
 LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',relation_name);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',relation_name);
 END LOOP;
END;
$policies$;

GRANT SELECT ON schema_versions TO vg_console,vg_worker;
GRANT SELECT,INSERT ON security_events,workspaces TO vg_console;
GRANT SELECT,INSERT,UPDATE ON accounts TO vg_console;
GRANT SELECT,INSERT,UPDATE,DELETE ON factors,snapshots,records,jobs,conversations,traces,report_archive TO vg_console;
GRANT SELECT,INSERT ON reviews TO vg_console;
GRANT SELECT ON indexed TO vg_console;
GRANT SELECT,UPDATE ON console_policy TO vg_console;
GRANT SELECT ON workspaces,records,reviews TO vg_worker;
GRANT SELECT,UPDATE ON snapshots TO vg_worker;
GRANT SELECT,INSERT,UPDATE,DELETE ON indexed,jobs TO vg_worker;
GRANT SELECT,INSERT,UPDATE,DELETE ON advisory,advisory_package,feed,feed_run TO vg_console,vg_worker;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO vg_console;
