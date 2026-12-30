# FORGE — Enterprise foundation increment

Baseline archive commit: `857492522a22fbc1aa7cabce9bb05a112848bcc0`.
This is a working incremental patch, not completion of all 250 capabilities.

## Local startup (macOS or Linux)

Run from the repository root. Never reuse production credentials in this demo.
Python 3.12 was used for this execution; original Python 3.14 container build
and CI still need independent validation.

```bash
make install
make check
umask 077
mkdir -p .forge
test -f .forge/audit-key || .venv/bin/python -c 'import secrets; print(secrets.token_hex(32))' > .forge/audit-key
chmod 600 .forge/audit-key
export FORGE_AUDIT_KEY="$(cat .forge/audit-key)"
export FORGE_DATABASE_URL="sqlite:///.forge/forge.db"
export PYTHONPATH=portal/forge-api
.venv/bin/python -m app.admin demo platform admin admin
.venv/bin/python -m app.admin demo platform operator operator
.venv/bin/python -m app.admin demo platform reviewer approver
make run
```

Open http://127.0.0.1:8000/. OpenAPI: http://127.0.0.1:8000/docs.
The CLI prompts for separate step-up passwords and displays a random 24-hour
session token once. Copy it into the local workspace, not into a shell command.
To renew an existing identity use the same CLI command with `--renew`; it
invalidates existing session tokens. Keep the audit key external to the DB;
losing it prevents verification of the audit chain. Don't rotate that key
until a versioned-key migration is implemented.

### Reproducible local demonstration

1. Connect as admin. Enter your step-up password and set a zero-cent budget.
2. Disconnect and connect as operator. Choose network.check, create a plan.
   Review the actual submitted parameters, digest, and expiration.
3. Disconnect and connect as reviewer. Step up, review the digest and approve.
4. Reconnect as operator, step up and execute. Verify actual overlap result.
5. Repeat with catalog.register (synthetic URL), artifact.digest (nonsecret
   sample text), or policy.workload (submitted policy flags, not live admission).
6. Observe the service catalog and HMAC-verified audit events. Reload after a
   restart: plans, approvals, catalog, identities and events persist.
7. An attempt to execute twice is rejected. A changed digest or expired approval
   is rejected. Unknown action / production environment is rejected.

The HTTP integration tests automate these flows without credentials outside
a disposable database. To reproduce:

```bash
PYTHONPATH=portal/forge-api .venv/bin/python -m pytest portal/forge-api/tests -v
PYTHONPATH=portal/forge-api .venv/bin/python -m app.registry
```

### PostgreSQL acceptance (pending)

The same data layer supports a PostgreSQL URI and uses a transaction-scoped
advisory lock to serialize local mutations. Its schema uses portable SQL,
bound parameters and explicit tenant/project scope. It does not implement
PostgreSQL RLS. The runtime driver installed in this executor, but starting
a disposable PostgreSQL server failed with PermissionError on Unix socket
creation. Do not represent this as a PostgreSQL acceptance pass.

For an explicitly disposable local PostgreSQL database named forge_test,
set FORGE_TEST_POSTGRES_URL privately to its URI and run the same tests.
The fixture creates and drops a random schema per test. Do not use real data,
a production database, or an external database. This is a second validation
environment, not a second count of unique tests.

## Operational API

All enterprise routes require an explicit database/audit key and scoped bearer
token. /health, /ready and /api/v1/platform preserve their original public
contracts; their readiness result is legacy API process readiness, not
production infrastructure readiness.

| Method and route (prefix /api/v1/enterprise) | Purpose |
|---|---|
| GET /me | Current identity and scope |
| POST /step-up | Password proof, valid 5 minutes, lockout on repeated failures |
| POST /identities/{id}/revoke | Step-up admin revokes same-scope identity and related plans |
| GET /budget | Read approved local budget |
| PUT /budget | Step-up admin sets budget |
| POST /plans | Operator proposes an allowlisted development/staging action |
| GET /plans | Scoped plan register and review parameters |
| POST /plans/{id}/approve | Independent approver/admin, step-up, exact digest |
| POST /plans/{id}/execute | Requester, step-up, current independent approval |
| POST /plans/{id}/cancel | Requester or admin, step-up |
| GET /catalog | Scoped service metadata |
| GET /audit | Validate HMAC event chain and return last 200 entries |
| GET /registry | 250 capability ledger |

Plan execution is transactional, bounded to database-only effects, and
persists across restarts. It is not yet a multi-step external worker engine.
Artifact content is hashed before persistence; do not submit secrets in any
operation. Inputs are bounded and no arbitrary shell or outbound fetch exists.
Costs are zero only for these local, non-billable database-only operations.
Positive cost reservation/reconciliation, real provider estimates and cloud
execution are not implemented. This is not a production authentication, key
management or regulatory compliance system. TLS, encrypted data at rest,
external audit anchoring, distributed rate limiting and full identity lifecycle
remain required for production. The local web app has CSP and transient token
state; visual browser/device acceptance has not been performed.

## Verification and scope

- 3 original tests preserved; 40 additional meaningful tests, 43 total.
- SQLite HTTP integration tests, role/tenant/project negative tests, immutable
  approval digest and signature tampering, replay, concurrency, revocation,
  persistence and scanner-report fixtures.
- 13 domains, 50 features, 250 immutable capability IDs; 10 locally accepted,
  12 implemented/configured but unverified, 228 specified.
- Actual Python runtime dependency audit, see evidence/dependency-audit.json
  and evidence/dependency-audit-error.txt. The audit resolved dependencies at
  execution time; the direct requirements are pinned, transitives and dev
  pins are not yet locked across platforms. No known vulnerabilities returned;
  this is not a container scan or certification.
- Existing Helm, Docker, kind, Calico policy, RBAC and APEX assets preserved.
  Historical 18 local Kubernetes checks were not rerun.
- Strict workflow no longer ignores unfixed findings. All severity levels
  included in image scan, exact image ID compared with the smoke-tested image,
  JSON gate rejects malformed reports and HIGH/CRITICAL. Synthetic fixtures
  test the gate, not Trivy itself. Actual Trivy/Gitleaks, container, SBOM,
  provenance, signing, deployment, restore and rollback remain unverified.
  Existing publishing job has an explicit failing release-acceptance dependency
  until these mandatory gates are implemented and independently observed.
  Do not remove this blocker or publish on the strength of the local suite.
- No cloud account, paid resources, live credentials, or remote Git updates.

## Rollback

Stop the local API and preserve .forge/ and audit key securely. If this patch
is uncommitted and no conflicting changes exist, verify `git apply -R --check
<patch-path>` before reversing it. If committed, use a reviewed Git revert.
Never delete the DB or evidence just to revert code. PostgreSQL schema rollback
and recovery are not yet independently tested.

## Portfolio description (current scope)

Extended a local-first FastAPI DevSecOps platform with a governed operations
control plane, scoped identities and password step-up, immutable independent
approvals, persistent local actions, HMAC audit verification and a
250-capability evidence registry. Built HTTP and security regressions and
strengthened fail-closed CI release gates. Cloud and recovery acceptance remain
in progress.
