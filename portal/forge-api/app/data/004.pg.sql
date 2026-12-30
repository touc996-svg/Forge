ALTER TABLE workflow_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE workflow_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY workflow_scope ON workflow_runs FOR ALL USING (
 tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)
) WITH CHECK (
 tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)
);
ALTER TABLE planning_reservations ENABLE ROW LEVEL SECURITY;
ALTER TABLE planning_reservations FORCE ROW LEVEL SECURITY;
CREATE POLICY reservation_scope ON planning_reservations FOR ALL USING (
 tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)
) WITH CHECK (
 tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)
);
