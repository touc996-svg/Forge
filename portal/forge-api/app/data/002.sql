CREATE TABLE IF NOT EXISTS infra_jobs (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, project TEXT NOT NULL,
 workspace TEXT NOT NULL, action TEXT NOT NULL, parameters TEXT NOT NULL,
 requester TEXT NOT NULL REFERENCES identities(id),
 source_id TEXT, digest TEXT NOT NULL, request_signature TEXT NOT NULL,
 cost_cents BIGINT NOT NULL CHECK(cost_cents=0),
 status TEXT NOT NULL CHECK(status IN ('pending','approved','queued','running','succeeded','failed','cancelled','interrupted')),
 created BIGINT NOT NULL, expires BIGINT NOT NULL,
 approver TEXT REFERENCES identities(id), approval_expires BIGINT, approval_signature TEXT,
 claimed_by TEXT, heartbeat BIGINT, cancel_requested INTEGER NOT NULL DEFAULT 0,
 result TEXT, result_signature TEXT, error TEXT, finished BIGINT
);
CREATE INDEX IF NOT EXISTS infra_jobs_scope ON infra_jobs(tenant,project,workspace,created);
CREATE INDEX IF NOT EXISTS infra_jobs_queue ON infra_jobs(status,created);
CREATE TABLE IF NOT EXISTS forge_modules (
 tenant TEXT NOT NULL, project TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
 definition TEXT NOT NULL, digest TEXT NOT NULL, creator TEXT NOT NULL REFERENCES identities(id),
 created BIGINT NOT NULL, PRIMARY KEY(tenant,project,name,version)
);
