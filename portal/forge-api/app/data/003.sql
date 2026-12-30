CREATE TABLE IF NOT EXISTS operations_records (
 tenant TEXT NOT NULL, project TEXT NOT NULL, kind TEXT NOT NULL,
 name TEXT NOT NULL, version BIGINT NOT NULL CHECK(version>0),
 payload TEXT NOT NULL, digest TEXT NOT NULL, signature TEXT NOT NULL,
 actor TEXT NOT NULL REFERENCES identities(id), created BIGINT NOT NULL,
 PRIMARY KEY(tenant,project,kind,name,version)
);
CREATE INDEX IF NOT EXISTS operations_records_scope ON operations_records(tenant,project,kind,created);
