CREATE TABLE workflow_runs (
 id TEXT PRIMARY KEY, tenant TEXT NOT NULL, project TEXT NOT NULL,
 requester TEXT NOT NULL, approver TEXT NOT NULL, plan_id TEXT NOT NULL UNIQUE,
 runbook_digest TEXT NOT NULL, steps TEXT NOT NULL, receipts TEXT NOT NULL,
 status TEXT NOT NULL, deadline BIGINT NOT NULL, created BIGINT NOT NULL,
 updated BIGINT NOT NULL, signature TEXT NOT NULL
);
CREATE INDEX workflow_runs_scope ON workflow_runs(tenant,project,created);
CREATE TABLE planning_reservations (
 tenant TEXT NOT NULL, project TEXT NOT NULL, name TEXT NOT NULL,
 parameters TEXT NOT NULL, estimated_cents BIGINT NOT NULL,
 actual_cents BIGINT, cost_record TEXT, status TEXT NOT NULL,
 expires BIGINT NOT NULL, signature TEXT NOT NULL,
 PRIMARY KEY(tenant,project,name), UNIQUE(tenant,project,cost_record)
);
