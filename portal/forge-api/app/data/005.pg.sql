ALTER TABLE dev_leases ENABLE ROW LEVEL SECURITY;
ALTER TABLE dev_leases FORCE ROW LEVEL SECURITY;
CREATE POLICY dev_lease_scope ON dev_leases FOR ALL USING (
 tenant=current_setting('forge.tenant',true) AND project=current_setting('forge.project',true)
) WITH CHECK (
 tenant=current_setting('forge.tenant',true) AND project=current_setting('forge.project',true)
);
ALTER TABLE local_artifacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE local_artifacts FORCE ROW LEVEL SECURITY;
CREATE POLICY local_artifact_scope ON local_artifacts FOR ALL USING (
 tenant=current_setting('forge.tenant',true) AND project=current_setting('forge.project',true)
) WITH CHECK (
 tenant=current_setting('forge.tenant',true) AND project=current_setting('forge.project',true)
);
