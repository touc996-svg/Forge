# FORGE Enterprise Batch 02 — infrastructure execution

## Base and delivery

The foundation tree is byte-for-byte the user-provided archive at
`857492522a22fbc1aa7cabce9bb05a112848bcc0` plus the previously delivered
`forge-enterprise-foundation.patch`, SHA-256
`1d4e9ddc3d07bb7ad4892354d57dc50d87703cfb4f610ae54a44bb9f3484cb0f`.
The executor's temporary foundation commit is
`17963baa253bf99bf9b279ee1c117d2c8dc5c3da`; this is an import commit,
not a claimed commit on your GitHub repository. Apply the Batch 02 patch
after the foundation, not to the original archive alone.

## Run locally (macOS / Linux)

Use a trusted, private, single-host worker. Do not run this against a production
account. Retain the original foundation runtime environment and audit key.

```bash
make install
.venv/bin/python -m pip install -r requirements-infra.txt
export PYTHONPATH=portal/forge-api
export FORGE_DATABASE_URL="sqlite:///.forge/forge.db"
export FORGE_AUDIT_KEY="$(cat .forge/audit-key)"
export FORGE_INFRA_ROOT="$PWD/.forge/infra"
export FORGE_ANSIBLE_PLAYBOOK_BIN="$PWD/.venv/bin/ansible-playbook"
export FORGE_TERRAFORM_BIN="$(command -v terraform)"
mkdir -p .forge/infra
chmod 700 .forge/infra
make run
```

Terraform must be installed separately from an approved official distribution.
Local runtime acceptance here used Terraform 1.12.2 with the published SHA256
checksum, Ansible Core 2.20.12, and disposable PostgreSQL 16.2. These are test
runtime versions, not production security recommendations. Set the same
environment variables in a second terminal and run:

```bash
.venv/bin/python -m app.infra_worker
```

Open http://127.0.0.1:8000/, use existing scoped identities and choose
Infrastructure execution from the menu. Set an approved zero-cent budget in
the original workspace. Submit a Terraform plan, switch to an independent
approver, perform password step-up and approve the proposed mutation, then
return to the requester, step up, and queue. The worker executes the saved
plan, not a freshly recomputed plan. Refresh jobs for observed state and
receipts. Use the same approach for Ansible check/apply and Terraform recovery.
Module registry actions require admin step-up and an exact version. Use the
Plan pinned module control to populate the exact module reference and inputs.

## Disposable runtime acceptance

```bash
export FORGE_RUN_INFRA_TESTS=1
PYTHONPATH=portal/forge-api .venv/bin/python -m pytest portal/forge-api/tests -v
PYTHONPATH=portal/forge-api .venv/bin/python -m app.registry
PYTHONPATH=portal/forge-api .venv/bin/python scripts/demo_batch02.py
```

Runtime tests are opt-in, intentionally not silently replaced with fake
Terraform or Ansible executables. On a disposable local PostgreSQL database
named forge_test, set FORGE_TEST_POSTGRES_URL privately to a non-superuser
role's loopback URI and rerun the exact same test suite. Each case uses a
random schema; never point these tests at a production database. PostgreSQL
migration ledger records checksums and rejects modified applied migrations.
Tenant and project separation is verified through actual PostgreSQL-backed
HTTP queries; database-enforced RLS is not implemented. SQLite uses the same
service interface. The PG driver and migration ledger preserve the existing
001 schema.

## Live cloud discovery (disabled unless explicitly approved)

Never put credentials in FORGE requests or configuration profiles. Install
and authenticate the official AWS CLI v2, Azure CLI and Google Cloud CLI out
of band, using read-only identities scoped to the intended account,
subscription or project. Use isolated service-owned CLI credential directories.
FORGE does not perform login, activate credits, create resources or change
cloud configuration. Live calls are not executed by the supplied test suite.

Set FORGE_CLOUD_PROFILES to a private 0600 JSON file outside Git. Example
structure (synthetic identifiers, not usable credentials):

```json
[
  {"tenant":"demo","project":"platform","name":"aws-read","provider":"aws",
   "account":"123456789012","region":"us-east-1","cli_profile":"approved",
   "read_cost_verified_zero":false},
  {"tenant":"demo","project":"platform","name":"azure-read","provider":"azure",
   "subscription":"00000000-0000-0000-0000-000000000001",
   "directory":"00000000-0000-0000-0000-000000000002",
   "read_cost_verified_zero":false},
  {"tenant":"demo","project":"platform","name":"gcp-read","provider":"gcp",
   "cloud_project":"approved-project","account":"reader@example.com",
   "read_cost_verified_zero":false}
]
```

False means unavailable. A trusted host operator may explicitly change
this to true only after independently verifying the approved read operations
have zero monetary cost for that account and authorizing them. This flag is
an operator attestation, not automated pricing verification or permission to
use a paid API. Jobs also require an approved budget. If the profile changes
after submission, the worker refuses execution. No AWS, Azure or GCP credentials
were available in the test executor; no live provider results were fabricated.
Cloud provider data is never replaced with fixture data at runtime.

AWS authenticates with STS and checks the account, then discovers regional
EC2/VPC/subnet/security groups and account S3 buckets including location and
versioning. Azure checks subscription and Entra directory and discovers
resource groups, VMs, virtual networks/subnets, NSGs and storage account
metadata. GCP checks the explicitly approved project and account and discovers
Compute VM/network/subnetwork and bucket metadata. Discovery is intentionally
limited to configured scopes and selected metadata; provider-wide discovery,
full resource configuration, write APIs, automatic pricing and cloud
decommissioning remain unaccepted.

Normalized snapshots contain actual provider/resource IDs, locations,
reported operational state, selected owner metadata and relationships.
The latest two successful observations for the same scope are compared;
first observation has no drift result. Failures do not supply fake resources.
The fixture tests verify command construction, scope rejection, normalization
and drift comparison only. Live credentials/CLI availability and provider
cost verification are genuine external acceptance blockers.

## Execution and security design

- Dedicated worker; DB-serialized queue claims; signed request/result/approval
  records; same-scope identity checks; approval expiry at start; revocation
  and cancellation checked while running; no arbitrary shell.
- Jobs persist across server restarts. Queued jobs are recoverable. Stale
  running jobs are marked interrupted after their 180-second lease, never
  automatically replayed: the administrator must inspect state and request a
  fresh plan. Process-group cancellation and deadline are tested.
- Fixed allowlist, bounded input/output, 120-second worker deadline, trusted
  executable paths, isolated subprocess environment. Only fixed cloud CLI
  discovery operations see scoped host credentials.
- Local Terraform configuration generated from bounded plain strings with
  language interpolation escaped, or from a registered built-in module;
  no uploaded HCL, provisioners, external plugins, module downloads, arbitrary
  commands, cloud providers, remote state backends or production operations.
- Terraform validates, plans, stores a binary plan digest and config/state
  digests, applies that plan only after unchanged digest checks. Workspace
  filesystem lock complements Terraform state locking. Single-host worker
  intentionally avoids distributed shared-filesystem locking claims.
- Private directories and file creation mask. State backup is authenticated
  AES-GCM encrypted with domain-separated key derived from the foundation
  audit key, bound to tenant/project/workspace/job, checksummed and restored
  into a new empty workspace using real terraform state push. Keep the audit
  key protected and do not rotate without recovery key migration. Active
  local Terraform state is plaintext under 0700 directories: only synthetic
  nonsecret values are allowed. No production sensitive-state/KMS claim.
- Ansible executes a generated localhost file-copy playbook only; syntax
  check, check mode, approval-bound review digest and precondition hash,
  actual apply and observed convergence. User text encoded before templating.
  No SSH or arbitrary playbook input.
- All local actions have a deterministic zero external cost. Paid/unknown
  cost actions cannot be represented. Existing zero-cost budget accounting
  remains intact; paid reservations/reconciliation are not implemented.
- Infrastructure frontend uses existing authentication and API, no generated
  telemetry. Forms, action buttons, module comparison, inventory filtering
  and refresh have real endpoint connections. Static asset/HTTP tests and
  JavaScript syntax pass; visual browser/device acceptance remains pending.

## Evidence and limits

- Original 43 regressions preserved, 33 new tests; 76 unique tests,
  repeated on SQLite and real non-superuser PostgreSQL 16.2.
- Actual Terraform/Ansible receipts: evidence/batch02/local-execution-expanded.json.
  Eleven successful local actions, real exit codes, state checksums, verified
  audit chain. Reproducible with scripts/demo_batch02.py.
- Test reports: evidence/batch02/sqlite-retested.xml and postgres-retested.xml with
  text logs. PostgreSQL version/non-superuser evidence:
  evidence/batch02/postgres-runtime.txt. Earlier 73-test and initial 76-test reports are retained
  as intermediate observations, not added to the unique test count.
- Registry: 19 new locally accepted capabilities (29 total); Batch 02 15
  live-provider blocked, 10 implemented/configured but not fully verified,
  1 specified (provider-specific cloud provisioning validation). All 250
  immutable IDs and 50 features preserved. No cloud capability is marked
  live-provider accepted. 350-test target remains unfinished.
- The first worker dependency audit found an Ansible advisory; fixed patch
  upgrade to 2.20.12 and second scan (zero known vulnerabilities returned for the resolved worker requirements) are recorded separately. Both complete suites were repeated on the upgraded Ansible release. No scanner suppression.
  The existing strict release blocker stays in effect. No actual container
  scan, signed release, production deployment or full external recovery gate
  has been verified. No paid resources or remote repository writes.

Rollback: stop worker and API, retain private runtime root, encrypted backup
artifacts, DB and audit key. Use reviewed git revert or reverse-apply
check for the patch only. Do not automatically drop tables or reverse
infrastructure state; reconcile through a fresh reviewed plan.

### Final dependency retest

The two complete 76-test suites used Ansible Core 2.20.12 in its isolated
runtime environment and the foundation Python process used cryptography
50.0.0. The Ansible runtime's cryptography dependency was additionally pinned
to 50.0.0 to match requirements-infra.txt; both actual Ansible acceptance tests
passed again (evidence/batch02/ansible-pinned.xml). This repeat does not
increase the unique-test count. Registry transitions preserve the immutable
taxonomy; the staged implementation-to-acceptance transitions are recorded
in evidence/batch02/registry-transitions.json.
