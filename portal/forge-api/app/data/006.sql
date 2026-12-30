CREATE TABLE managed_credentials (
 tenant TEXT NOT NULL, project TEXT NOT NULL, name TEXT NOT NULL,
 version BIGINT NOT NULL, verifier TEXT NOT NULL, rotated BIGINT NOT NULL,
 signature TEXT NOT NULL, PRIMARY KEY(tenant,project,name)
);
