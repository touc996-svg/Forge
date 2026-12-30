# FORGE Enterprise final engineering closeout candidate

## Baseline and acceptance boundary

The authoritative user archive is a Git archive of
`ee96744f3521000eb9c9ad67b0ac75a68c55f20f`. The frozen registry definition
contains 13 domains, 50 features and 250 capabilities. This is an incremental
patch against that exact exported tree, not the older Batch 03 archive.
No TITAN or NEXUS code was introduced.

This is not a production release. Six previously specified-only capabilities
now have executable implementation paths, but provider protocol contract
tests are not live provider acceptance. The capability audit reports every
one of the 121 previously implemented-unverified items, six prior specified
items and 20 external blockers, with the actual linked JUnit case outcomes,
implementation file checks and each individual remaining limitation. The
registry does not promote an item solely because its linked tests pass.

## Final observed totals

- 459 baseline test identities retained; 7 meaningful new cases (four provider
  approval/replay paths, billing scope, optimization readback and comprehensive
  RLS).
- SQLite: 465 passed, 0 failed/errors, 1 skipped of 466.
- PostgreSQL: 465 passed, 0 failed/errors, 1 skipped of 466.
- Same skipped case in both runs: actual local Docker lifecycle. No runtime
  bypass. The engineering gate intentionally fails on that skip and the
  unaccepted capabilities.
- 111 locally accepted (+8), 119 implemented-unverified (+6 implemented,
  -8 accepted), 20 externally blocked unchanged, 0 specified-only remaining.
  Nine features have all five capabilities locally accepted.
- All 147 previously unaccepted rows audited: 121 originally unverified,
  6 originally specified, 20 externally blocked. 368 linked test/suite
  observations passed, without automatically accepting the underlying
  capabilities. No missing referenced implementation files.
- No live-provider acceptance was added. The 119 unverified capabilities
  include unfinished implementation breadth; they are not all merely
  awaiting external credentials.

## Scoped provider jobs (FORGE-0047, 0050, 0053, 0100)

Use the existing infrastructure job API and worker. An operator submits
`provider.review` with a profile name. It makes a bounded authenticated
read against the approved target. A subsequent mutation job uses that
successful review's source ID; independent approval, step-up and queueing
are required. The worker revalidates the signed review, profile digest,
expiration, target identity, current remote configuration, requester,
approver and zero-cost budget before sending its single POST.
One review may not be reused for another mutation, even after failure or
cancellation. Ambiguous remote responses require operator inspection, never
automatic retry. A successful local job records the provider request receipt;
`verified: false` explicitly means the intended remote outcome has not yet
been observed, not that the deployment/run/cancellation completed.

Install a private mode-0600 JSON array outside the source checkout, referenced
by `FORGE_PROVIDER_ACTION_PROFILES`. Each entry has exactly these fields:

- tenant, project, name, action, target
- credential_env (matching FORGE_PROVIDER_SECRET_*)
- zero_cost_verified (true only with independently verified cost conditions),
- expires (Unix time, future at most 24 hours),
- cost_evidence_digest (SHA-256 of operator-reviewed cost evidence).

Action-specific target fields:

| action | target keys |
|---|---|
| github.dispatch | org, repo, workflow_id (integer), tag, commit (40-hex) |
| github.cancel | org, repo, workflow_id, run_id, commit |
| azure.run | org, project, pipeline_id, commit, ref (refs/heads/...) |
| argo.sync | host, port, ca_file, application, project, repo_url, commit, spec_digest |

For GitHub dispatch use an immutable protected release tag; the app checks
its resolved commit before dispatch but cannot prevent an out-of-band tag
retarget between independent provider REST calls. Verify workflow runner
and downstream actions cannot incur charges or mutate paid infrastructure.
A GitHub dispatch response without a run ID is not a verified run. Azure
requires the approved pipeline revision and explicitly pinned self-repository
version. Verify external repository resources and pipeline side effects
outside FORGE before enabling the profile. Argo supports a single source,
exact app-spec digest, no prune, no force, an approved TLS CA and an
authorization token restricted to the disposable application. The operator
must verify the destination and workload cost policy; Argo may perform
resource reconciliation, so do not enable profiles against production or
paid clusters. Never put tokens in the profile file, job parameters, evidence
or Git. Use least-privilege short-lived credentials in the worker environment.

Do not enable a profile if cost or authorization conditions cannot be proven.
No live authorized profile or credential was available in this executor.
Contract tests cover action dispatch, independent approval, scope, replay,
and readback with explicitly synthetic protocol responses.

## Billing and optimization (FORGE-0191, 0205)

`billing.discover` uses Azure Consumption usageDetails read-only on
an operator-approved subscription. Profile file `FORGE_BILLING_PROFILES`
contains exact tenant/project/name/subscription/credential_env/zero_cost_verified/
expires/cost_evidence_digest fields. Token environment name starts with
FORGE_BILLING_SECRET_. Date range is 1–31 past days. Currency and quantity
are decimal strings; subscription scope is checked on each row. Provider
pagination is reported as incomplete, not silently counted as a full interval.
The API does not import billed amounts or change the planning ledger
automatically. AWS and GCP billing retrieval remain unresolved; never call
chargeable billing APIs without explicit authorization.

`container.optimize` uses a successful `container.inspect` source in
the same workspace, immutable container ID and requested integer nano_cpus.
It requires independent approval and current restrictive container configuration,
running state and low measured utilization. A single reduction is bounded to
25%, with floor 0.1 CPU. The worker freshly measures utilization, checks the
reviewed configuration digest, applies Docker update, then re-inspects the
CPU limit, image, memory, security, running state and utilization. It does not
claim longer-term performance or cost savings. The existing opt-in local Docker
lifecycle test now also exercises CPU limit changes and post-change stats.

## PostgreSQL and Terraform hardening

Migration 007.pg.sql adds tenant/project columns to legacy session records,
compound foreign keys, FORCE RLS to eight previously application-scoped
tables (identities, sessions, budgets, plans, catalog, audit, infra_jobs and
forge_modules); earlier migrations force RLS on six additional tenant tables.
All fourteen are observed in the PostgreSQL tests. Authentication performs
an exact session digest lookup before assigning transaction-local tenant
scope. Trusted worker discovery reads queued/running job IDs/scopes, disables
global scan, and re-enters scoped access before authorization or writes.
RLS guards accidental missing filters, not arbitrary SQL by a trusted
service database principal. Separate least-privilege migration owner/runtime
role and worker hosting remain advisable; superuser, BYPASSRLS or schema-owner
credentials are not an isolation boundary. Never expose raw SQL or DB credentials
to tenant users. Existing tests that deliberately mutate DB records now
explicitly scope the trusted tamper transaction; their original integrity
assertions remain intact.

Terraform artifacts use scoped AES-GCM envelope encryption and fresh nonces.
State, backup state, saved plans and generated configuration are decrypted
only into a private job runtime directory, then resealed under the workspace
lock before success is reported. Plaintext Terraform state is no longer
intentionally kept at rest in managed persistent workspaces. On Linux the
default runtime is /dev/shm; on macOS configure
FORGE_TERRAFORM_RUNTIME_DIR to an operator-verified private RAM-backed or
encrypted volume (mode 0700). Do not point it at unencrypted persistent storage.
The inflight marker blocks replay after an interrupted effect. Inspect the
retained directory and recover manually before clearing the marker; loss of
volatile state on reboot may require restoring an approved backup. Do not
blindly resume interrupted mutations. Existing cleartext workspaces require an
explicit trusted migration: stop workers, back up and verify the workspace,
configure FORGE_TF_ALLOW_LEGACY_IMPORT=1 temporarily, run a reviewed local
operation to seal artifacts, then remove the setting and securely handle any
old cleartext backups. A previously sealed workspace rejects unsealed files.
DB review parameters remain non-secret application inputs, not a secret store.

The physical recovery drill creates fresh isolated clusters only.
FORGE_WAL_LOOPBACK_DISPOSABLE=1 selects the explicit loopback path for a
sandbox which denies Unix sockets. It verifies pg_basebackup with
pg_verifybackup, WAL archive restoration to a named restore point, exclusion
of a later committed row, streaming replay, old primary stop/connection
failure, promotion and new write. Local process fencing is not distributed
fencing or automatic production failover. Production RPO/RTO remains unverified.

## Reproduce the acceptance

1. Apply the patch to a clean checkout at the archive revision. Commit after
   reviewing it. Install the pinned requirements in an isolated virtualenv.
2. Provide the binaries listed in scripts/run_local_acceptance.sh and a
   disposable loopback forge_test database with a non-superuser role.
   Enable the WAL drill with the local matching PostgreSQL binaries. Run:

   ```bash
   scripts/run_local_acceptance.sh
   ```

   This runs the full SQLite and PostgreSQL suites and then the deliberately
   blocking engineering gate. For local Docker acceptance, explicitly
   configure FORGE_RUN_DOCKER_TESTS=1, FORGE_DOCKER_TEST_SOCKET and
   FORGE_DOCKER_TEST_IMAGE (existing local Linux image with /bin/sleep);
   the test never pulls.
3. For browser acceptance install Playwright and a Chromium executable,
   set FORGE_BROWSER_PYTHON and FORGE_CHROMIUM if necessary, run
   scripts/run_browser_acceptance.sh. The disposable fixture tests independent
   approval, cross-tenant denial, 50 feature navigation controls, seven added
   job controls, unauthorized provider denial and 390/820/1440px layouts.
4. On an authorized, disposable Docker daemon, build and smoke-test the actual
   release candidate using scripts/build_release_candidate.sh with a fresh
   evidence directory and separately trusted Ed25519 signing/verification
   keys. The unfiltered Trivy scan must match the exact smoke-tested image ID;
   no HIGH/CRITICAL exclusions are allowed. Do not publish.
5. To verify actual worker-node workloads and network isolation, use
   scripts/kube_worker_acceptance.sh. Read its explicit preconditions: local
   disposable kind Docker, approved immutable locally available node/test
   images and SHA-256 verified operator-reviewed CNI manifest. It verifies
   both clients can initially connect, only the permitted client can connect
   after the NetworkPolicy, actual rollout response changes and rollback
   with isolation still enforced. This script was syntax-checked but not
   executed here. The existing real TLS Kubernetes control-plane/Helm drill
   is not a substitute for running pods or CNI acceptance.
6. Independently review the registry and evidence. Actual cloud/CI/Argo/billing
   calls require authorized credentials and verified zero-cost conditions.
   Do not activate paid resources or treat imported DORA receipts as live
   CI-sourced telemetry.

## Evidence and demonstration workflow

The evidence directory final-closeout contains full JUnit XML for both
databases, the initial baseline attempt (local socket/path problems, retained
as historical evidence), physical recovery receipt, actual Chromium
screenshots and receipt, dependency and source scan results, runtime
availability record, registry transition count, an individual audit of
all previously unaccepted capabilities and the blocking engineering report.
For a demonstration: show authenticated scope, submit and approve a local
Terraform plan, apply and inspect sealed state, perform independent approved
remediation, show actual Helm declaration rollback/control-plane evidence,
then display PostgreSQL recovery proof and the immutable registry. Demo only
validated local capabilities. Do not simulate provider actions.

## Release blockers

- Actual Docker daemon/CLI absent, actual release image build, smoke and
  unfiltered image vulnerability scan not run; existing Docker test skipped.
- No delegated cgroup runtime/worker node and no actual CNI policy enforcement
  observed. The actual control-plane and Helm tests run, not worker execution.
- No live approved AWS/Azure/GCP, GitHub, Azure DevOps, Argo CD, billing or
  CI deployment credentials. Existing 20 external blockers remain.
- The six new implementations are not independently live-accepted. Other
  incomplete capabilities are individually identified in the audit; a passing
  test is insufficient to override a known implementation limitation.
- Source scan is not the image scan. Actual source scan used a cached Trivy
  database and showed two MEDIUM and 53 LOW configuration findings, no HIGH
  or CRITICAL source findings and no detected secrets. The actual pip-audit
  reported no known dependency vulnerabilities. No production-ready claim.

No paid cloud resources were activated; no provider evidence was fabricated.
The original publish gate remains closed.
