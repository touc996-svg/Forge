ALTER TABLE operations_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE operations_records FORCE ROW LEVEL SECURITY;
CREATE POLICY operations_scope ON operations_records FOR ALL USING (
 tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)
) WITH CHECK (
 tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)
);
