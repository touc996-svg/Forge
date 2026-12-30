-- Existing sessions get their immutable tenant/project from the referenced identity.
ALTER TABLE sessions ADD COLUMN tenant TEXT;
ALTER TABLE sessions ADD COLUMN project TEXT;
UPDATE sessions SET tenant=i.tenant, project=i.project FROM identities i WHERE i.id=sessions.identity_id;
ALTER TABLE sessions ALTER COLUMN tenant SET NOT NULL;
ALTER TABLE sessions ALTER COLUMN project SET NOT NULL;
ALTER TABLE identities ADD CONSTRAINT identities_scoped_id UNIQUE(id,tenant,project);
ALTER TABLE sessions ADD CONSTRAINT sessions_scoped_identity FOREIGN KEY(identity_id,tenant,project) REFERENCES identities(id,tenant,project);
ALTER TABLE identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE identities FORCE ROW LEVEL SECURITY;
CREATE POLICY identities_scope ON identities FOR ALL USING (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)) WITH CHECK (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true));
ALTER TABLE sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY sessions_scope ON sessions FOR ALL USING (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)) WITH CHECK (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true));
ALTER TABLE budgets ENABLE ROW LEVEL SECURITY;
ALTER TABLE budgets FORCE ROW LEVEL SECURITY;
CREATE POLICY budgets_scope ON budgets FOR ALL USING (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)) WITH CHECK (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true));
ALTER TABLE plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE plans FORCE ROW LEVEL SECURITY;
CREATE POLICY plans_scope ON plans FOR ALL USING (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)) WITH CHECK (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true));
ALTER TABLE catalog ENABLE ROW LEVEL SECURITY;
ALTER TABLE catalog FORCE ROW LEVEL SECURITY;
CREATE POLICY catalog_scope ON catalog FOR ALL USING (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)) WITH CHECK (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true));
ALTER TABLE audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_scope ON audit FOR ALL USING (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)) WITH CHECK (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true));
ALTER TABLE infra_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE infra_jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY infra_jobs_scope ON infra_jobs FOR ALL USING (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)) WITH CHECK (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true));
ALTER TABLE forge_modules ENABLE ROW LEVEL SECURITY;
ALTER TABLE forge_modules FORCE ROW LEVEL SECURITY;
CREATE POLICY forge_modules_scope ON forge_modules FOR ALL USING (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true)) WITH CHECK (tenant = current_setting('forge.tenant', true) AND project = current_setting('forge.project', true));
-- Authentication is a read-only exact digest lookup prior to setting the scope.
CREATE POLICY sessions_auth_lookup ON sessions FOR SELECT USING (
 digest = current_setting('forge.auth_digest', true) AND current_setting('forge.tenant',true) IS DISTINCT FROM tenant
);
CREATE POLICY identities_auth_lookup ON identities FOR SELECT USING (
 EXISTS (SELECT 1 FROM sessions s WHERE s.identity_id=identities.id AND s.digest=current_setting('forge.auth_digest',true))
);
-- Worker discovery is read-only. Claim, recovery, and every mutation are scoped.
CREATE POLICY infra_jobs_worker_discovery ON infra_jobs FOR SELECT USING (
 current_setting('forge.worker_scan',true)='on' AND status IN ('queued','running')
);
ALTER TABLE plans ADD CONSTRAINT plans_requester_scope FOREIGN KEY(requester,tenant,project) REFERENCES identities(id,tenant,project);
ALTER TABLE plans ADD CONSTRAINT plans_approver_scope FOREIGN KEY(approver,tenant,project) REFERENCES identities(id,tenant,project);
ALTER TABLE infra_jobs ADD CONSTRAINT infra_requester_scope FOREIGN KEY(requester,tenant,project) REFERENCES identities(id,tenant,project);
ALTER TABLE infra_jobs ADD CONSTRAINT infra_approver_scope FOREIGN KEY(approver,tenant,project) REFERENCES identities(id,tenant,project);
ALTER TABLE forge_modules ADD CONSTRAINT module_creator_scope FOREIGN KEY(creator,tenant,project) REFERENCES identities(id,tenant,project);
ALTER TABLE operations_records ADD CONSTRAINT operations_actor_scope FOREIGN KEY(actor,tenant,project) REFERENCES identities(id,tenant,project);
