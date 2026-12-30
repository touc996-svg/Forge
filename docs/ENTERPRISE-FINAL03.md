# FORGE Enterprise Final Batch 03 — consolidated candidate

## Verified base and status

Source archive: user-provided git archive with embedded revision
`5ee30471a6ecccb4c9393350fc0ee936090a14db`. The patch applies against this
exact exported tree. The temporary local Git import has a different commit ID
because the source archive contains tracked files, not original Git objects.
The 50-feature/250-capability taxonomy is unchanged. All earlier tests are
retained; the prior migration ledger test now additionally requires migration
003 and, on PostgreSQL, its separate RLS policy migration, while preserving its
original checksum corruption assertion.

This candidate is **not final production acceptance**. The registry defines
per-capability evidence and limitations. A passing local test suite is not a
claim that all 250 capabilities are implemented, that any provider accepted the
integration, or that a production release is secure.

## Consolidated regression and registry results

- Original baseline: 76 passing tests before implementation.
- Integrated SQLite: 381 passed, zero failures, errors or skips.
- Integrated PostgreSQL: 381 passed, zero failures, errors or skips.
- 381 distinct automated test cases, 762 executions across both databases.
- 77 capabilities locally accepted with scoped evidence; 75 implemented but
  unverified, 20 blocked externally and 78 still specified. Four features have
  all five capabilities locally accepted; 26 have at least one locally
  accepted capability. None has live provider acceptance.
- Trivy source filesystem scan: zero HIGH/CRITICAL findings, no detected
  secrets or dependency vulnerabilities, 53 LOW and two MEDIUM failed
  configuration checks. This is not a release image scan or a clean
  configuration report. The dependency audit independently reported no known
  vulnerabilities at the time of execution.
- The engineering acceptance gate intentionally exits nonzero because many
  registry capabilities remain unaccepted. No release is authorized.

## Implemented and demonstrated

- Approval-bound, versioned, HMAC-authenticated operational records: service
  metadata, versioned environment declarations, cost imports, SLO definitions,
  incident and finding records, immutable runbook definitions, golden-path
  templates, and imported deployment receipts. Records are scoped by tenant and
  project; PostgreSQL FORCE RLS applies to the new operations table. Authenticated
  transactions set their scope via transaction-local settings. Existing original
  SQLite/PG governance and trusted worker logic remain intact.
- Scoped reads, cost allocation/anomaly reports, all five DORA calculations from
  **approved imported receipts**, signed compliance export, local policy-check
  runbook execution (independent approval, reviewed version and digest,
  stop-on-denial), and actual Python API ZIP scaffolding. Runbook execution
  is transactional and synchronous, not a replacement for a durable workflow
  engine. SLO reports use actual TLS endpoint probe records; incident context
  ranks observed symptoms by count, not AI-generated or established root causes.
- Real HTTP instrumentation with protected Prometheus scrape endpoint, bounded
  histogram labels and live Grafana dashboard. OpenTelemetry SDK spans carry
  W3C trace context and export via OTLP HTTP. Sensitive request fields are not
  included. Request logs are optional structured logs; no centralized log
  ingestion/retention service is implied.
- Real local PostgreSQL encrypted backup and isolated restore. Source snapshot
  is exported, pg_dump and pg_restore are actually invoked, restored table row
  counts and content fingerprints are checked, and restore time is measured.
  No real production data was used; snapshot equality is not a production
  recovery point guarantee or PITR. Keys and encrypted binary backups are not
  included in this patch.
- Real Kubernetes API-server and etcd control plane with TLS, RBAC and immutable
  deployment admission rules. Helm chart rendering, install, upgrade and
  rollback were exercised against actual API objects. The authenticated
  read-only Kubernetes adapter retrieved observed deployment state using a
  restricted service-account credential. The local cluster has **zero nodes**;
  no pods were scheduled. No CNI, actual container rollout, HPA behavior or
  runtime network isolation was validated. The Helm control-plane drill uses
  synthetic image digests to test declaration identity only.
- Real Git declaration commit, stale revision denial, and restoration commit in
  a disposable repo. No Git remote, Argo CD sync or actual external PR.
- Real local HTTP traffic split, full candidate promotion, stable-version
  restoration and observed failed backend traffic followed by recovery. These
  are disposable loopback traffic tests, not an approved production deployment.
- Strict offline candidate bundle tools bind exact Docker archive content,
  image config digest, Trivy scan, CycloneDX SBOM and provenance to Ed25519.
  Tests exercise synthetic archive evidence and reject mismatches or HIGH/
  CRITICAL results. The full Docker image construction, scan, signing and
  registry promotion were **not performed** in this executor. Existing
  publication block is preserved.
- GitHub Actions and Azure DevOps read-only adapters use fixed HTTPS hosts and
  server-scoped credential profiles. Live provider credentials were absent;
  synthetic response tests are not live authentication acceptance. Workflow
  triggers/cancellation, artifact downloads and release mutations remain
  disabled. No cloud billing or cloud resources were activated.
- Actual local verified TLS probe (minimum TLS 1.2, CA and hostname validation,
  cert digest/expiry), submitted firewall evaluation (not applied firewall
  change), and stored probe receipts. Negative untrusted certificate test passed.

## Reproduce regression acceptance

Use disposable local runtimes. Install API and worker dependencies from the
existing Makefile and pinned requirements:

```bash
make install
.venv/bin/pip install -r requirements-infra.txt
```

Set the following environment variables to verified locally installed binaries.
For PostgreSQL provide a **disposable loopback** database called `forge_test`,
owned by a non-superuser, NOBYPASSRLS runtime role. The backup role must be able
to create and remove only the intentionally disposable drill databases; run
against a dedicated local PostgreSQL instance, never production.

```bash
export FORGE_TEST_POSTGRES_URL='postgresql://forge_runner@127.0.0.1:55439/forge_test'
export FORGE_TERRAFORM_BIN="$(command -v terraform)"
export FORGE_ANSIBLE_PLAYBOOK_BIN="$PWD/.venv/bin/ansible-playbook"
export FORGE_HELM_BIN="$(command -v helm)"
export KUBE_APISERVER_BIN="$(command -v kube-apiserver)"
export KUBECTL_BIN="$(command -v kubectl)"
export ETCD_BIN="$(command -v etcd)"
export FORGE_DR_PORT=55439
export FORGE_DR_USER=forge_runner
export FORGE_DR_BINDIR="$(pg_config --bindir)"
scripts/run_local_acceptance.sh
```

The script runs both SQLite and real PostgreSQL suites with mandatory
Terraform, Ansible, Helm, actual control-plane and restore tests. The final
engineering gate deliberately rejects remaining registry capabilities and
requires all test identities to be passing. Different runtime runs of the same
test identity do not inflate the distinct test count. The manual GitHub
workflow requires explicit free-runner confirmation and never deploys or
publishes; it was not executed in a remote runner here.

## Reproduce other observed local runtime drills

- Chromium: install Playwright in a disposable dev environment and provide a
  verified Chromium executable. Run `FORGE_CHROMIUM=/path/to/chromium
  scripts/run_browser_acceptance.sh`; this generates a private temporary
  fixture and verifies real proposal, approver step-up, requester execution,
  cross-tenant denial and 390/820/1440-pixel overflow checks. Browser evidence
  contains screenshots of synthetic records only.
- Observability: provide `PROMETHEUS_BIN`, `PROMTOOL_BIN`, and
  `GRAFANA_HOME` from approved official distributions, then run
  `scripts/run_observability_drill.sh`. The wrapper starts actual API,
  Prometheus and Grafana on loopback with random test-only auth and queries
  the real data APIs before stopping all processes. Local test sampling is
  faster than the included standard Prometheus configuration.
- Kubernetes: set `KUBE_APISERVER_BIN`, `KUBECTL_BIN`, `ETCD_BIN`,
  `HELM_BIN` to locally approved binaries and run
  `scripts/kube_control_plane_drill.sh .forge/kube-evidence`. This starts
  disposable TLS etcd/API server, applies existing quotas/RBAC/NetworkPolicies
  and the opt-in immutable admission policy, performs real Helm release
  operations, and verifies an actual restricted bearer-token discovery.
  It does not start nodes or a CNI. Ports 12379, 12380, 16443 must be unused.
- Recovery: `scripts/recovery_drill.py` accepts only `forge_dr_*` database
  names on loopback, refuses an existing restore target and removes only a
  target it created on failure. Supply a private random 32-byte hex key in
  `FORGE_DR_KEY` via the trusted execution environment. Use a new private
  output path, `--source`, `--target`, `--port`, `--user`, `--bindir`.
  Successful restored target is retained for review; dispose of your
  disposable instance after inspection. Never include the key in output.
- `scripts/progressive_drill.py` starts and stops isolated loopback servers,
  exercises actual HTTP traffic routing and measures recovery.
- `scripts/gitops_local.py` accepts only a new `forge_gitops_*` directory,
  no remotes, no dirty state, immutable pinned image references, and
  development/staging only.
- Release candidate: on an authorized local disposable Docker daemon, provide
  `FORGE_SIGNING_KEY` (owner-only raw Ed25519 private key) and independently
  trusted `FORGE_VERIFICATION_KEY` (raw public key) outside the candidate
  directory. Run `scripts/build_release_candidate.sh NEW_DIRECTORY` from
  a clean committed revision. It builds, smoke-tests, saves the exact image,
  scans unfiltered severities with unfixed findings included, generates an
  SBOM, binds provenance and signs/verifies the bundle. Never publish on the
  basis of these tools alone; independent deployment/recovery gates remain
  necessary. No candidate image has been generated here.

## Server-managed integration profiles

Configuration files must be private (0600), bounded, not symlinks, and scoped
to tenant/project. They are installed by trusted operators, not submitted by
API clients. Set `FORGE_DEVOPS_PROFILES`, `FORGE_KUBE_PROFILES`, or
`FORGE_TLS_PROFILES` to the corresponding JSON file. No credential may be
stored in the source, the UI, or the receipts.

DevOps profile example (replace values with authorized real scope; do not
use a paid provider without verified zero cost):

```json
[{"tenant":"example","project":"platform","name":"ci-read","provider":"github","organization":"example","repository":"repo","credential_env":"FORGE_DEVOPS_SECRET_CI","zero_cost_verified":true}]
```

Kubernetes profile:

```json
[{"tenant":"example","project":"platform","name":"staging-read","host":"127.0.0.1","port":16443,"ca_file":"/private/ca.crt","namespace":"staging","credential_env":"FORGE_KUBE_SECRET_STAGING","cluster_read":false,"zero_cost_verified":true}]
```

TLS probe profile:

```json
[{"tenant":"example","project":"platform","name":"demo-service","host":"127.0.0.1","port":8443,"ca_file":"/private/ca.crt","zero_cost_verified":true}]
```

Service-level probe reports use the probe profile name corresponding to the
registered service name. For new observability endpoints, set a strong
`FORGE_METRICS_TOKEN` (at least 32 bytes); no token means a 503, wrong token a
401. Set `FORGE_OTLP_TRACES_ENDPOINT` only to an authorized HTTPS collector or
an explicit loopback HTTP receiver at `/v1/traces`. Optional
`FORGE_REQUEST_LOGS=1` emits structured request-completion logs. Never
configure an untrusted collector.

## Mandatory blockers

- Actual Docker release image build, runtime smoke/security tests and strict
  Trivy HIGH/CRITICAL image scan were not run. No result may be attributed to
  the release image from a Python dependency audit or filesystem scan.
- Kubernetes API-server/Helm evidence is not an actual worker-node rollout.
  Runtime network isolation, CNI traffic enforcement, pod readiness, load
  scaling, automatic progressive workload rollback and effective kernel
  restrictions are not validated.
- Live AWS/Azure/GCP, GitHub Actions, Azure DevOps, Argo CD, cloud billing and
  cloud mutations require appropriate credentials, verified zero-cost bounds
  and independent approvals. No paid resources have been activated.
- Legacy database tables and global workers are still application-scoped;
  comprehensive PostgreSQL RLS across those tables, distinct migration/runtime
  owners and encrypted active Terraform state are not complete. Existing
  encrypted Terraform backups and private workspace permissions are intact.
- Central log system, traced multi-service telemetry, actual CI-sourced DORA,
  PITR/replication/fencing, external secret rotation, actual signed registry
  publication, approval-bound provisioning leases, governed long-running
  runbooks, workload optimization and predictive AIOps are not complete.
- Registry entries still `specified`, `implemented_unverified` or
  `blocked_external` are not accepted. Do not count those entries as
  production features. The prior unconditional publication block remains.

Evidence lives in `evidence/final03/`: integrated JUnit, Chromium receipts,
actual PostgreSQL restore, Kubernetes control-plane, Prometheus and Grafana
query results, loopback progression, source/dependency security evidence and
registry transitions. Historical Batch 02 evidence is preserved. The
Starlette TestClient deprecation warning is inherited from current dependency
resolution and is not a test failure.
