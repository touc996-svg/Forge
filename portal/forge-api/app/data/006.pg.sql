ALTER TABLE managed_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE managed_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY managed_credentials_scope ON managed_credentials FOR ALL USING (
 tenant=current_setting('forge.tenant',true) AND project=current_setting('forge.project',true)
) WITH CHECK (
 tenant=current_setting('forge.tenant',true) AND project=current_setting('forge.project',true)
);
