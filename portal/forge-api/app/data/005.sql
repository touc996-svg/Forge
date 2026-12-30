CREATE TABLE dev_leases (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, project TEXT NOT NULL,
 name TEXT NOT NULL, template_digest TEXT NOT NULL, digest TEXT NOT NULL,
 archive TEXT, created BIGINT NOT NULL, expires BIGINT NOT NULL,
 status TEXT NOT NULL, requester TEXT NOT NULL, signature TEXT NOT NULL
);
CREATE INDEX dev_leases_scope ON dev_leases(tenant,project,status,expires);
CREATE TABLE local_artifacts (
 tenant TEXT NOT NULL, project TEXT NOT NULL, name TEXT NOT NULL,
 version TEXT NOT NULL, digest TEXT NOT NULL, archive TEXT NOT NULL,
 source_id TEXT NOT NULL, created BIGINT NOT NULL, signature TEXT NOT NULL,
 PRIMARY KEY(tenant,project,name,version)
);
