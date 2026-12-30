CREATE TABLE IF NOT EXISTS identities (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, project TEXT NOT NULL,
 name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('viewer','operator','approver','admin')),
 password_hash TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
 failures INTEGER NOT NULL DEFAULT 0, locked_until BIGINT NOT NULL DEFAULT 0,
 UNIQUE(tenant,project,name)
);
CREATE TABLE IF NOT EXISTS sessions (
 digest TEXT PRIMARY KEY, identity_id TEXT NOT NULL REFERENCES identities(id),
 expires BIGINT NOT NULL, stepped BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS budgets (
 tenant TEXT NOT NULL, project TEXT NOT NULL,
 limit_cents BIGINT NOT NULL CHECK(limit_cents>=0), PRIMARY KEY(tenant,project)
);
CREATE TABLE IF NOT EXISTS plans (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, project TEXT NOT NULL,
 requester TEXT NOT NULL REFERENCES identities(id), environment TEXT NOT NULL,
 action TEXT NOT NULL, parameters TEXT NOT NULL, digest TEXT NOT NULL,
 cost_cents BIGINT NOT NULL CHECK(cost_cents>=0), expires BIGINT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('pending','approved','executed','cancelled','expired')),
 approver TEXT REFERENCES identities(id), approval_expires BIGINT, approval_signature TEXT,
 result TEXT, created BIGINT NOT NULL
);
CREATE TABLE IF NOT EXISTS catalog (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, project TEXT NOT NULL,
 name TEXT NOT NULL, owner TEXT NOT NULL, repository TEXT NOT NULL,
 lifecycle TEXT NOT NULL, created BIGINT NOT NULL, UNIQUE(tenant,project,name)
);
CREATE TABLE IF NOT EXISTS audit (
 tenant TEXT NOT NULL, project TEXT NOT NULL, seq BIGINT NOT NULL,
 actor TEXT NOT NULL, event TEXT NOT NULL, payload TEXT NOT NULL,
 timestamp BIGINT NOT NULL, previous TEXT NOT NULL, signature TEXT NOT NULL,
 PRIMARY KEY(tenant,project,seq)
);
CREATE INDEX IF NOT EXISTS plans_scope ON plans(tenant,project,status);
CREATE INDEX IF NOT EXISTS catalog_scope ON catalog(tenant,project);
