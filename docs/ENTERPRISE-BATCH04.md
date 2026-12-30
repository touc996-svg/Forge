# FORGE Enterprise — Batch 04 (first closeout increment)

Baseline: Git archive comment `0eeb8654eba0190ef36cab956bddc820fded9893`. This
increment preserves the 50 features, 250 immutable capability definitions and
381 existing tests. The source was received as a Git archive, not a checkout
with the original Git history.

## Delivered

- Versioned, independently approved Terraform workspace policies limit changes,
  deletions and updates. The signed result records policy revision, rule digest,
  plan digest, counts and explicit denials. Apply is checked at submission,
  queue, worker claim and authorization polling. Old plans require a fresh
  plan. Policy revisions are rejected during a running apply. Existing local
  provider restrictions, budget, approval, saved-plan and state checks remain.
- Environment-specific engineering workspace consolidates registered repositories,
  declared service dependencies/documentation, environment declarations,
  imported deployment receipts, SLO requirements and still-valid approved
  requester actions. These are declared operational records, not a runtime
  readiness certificate or independent CI provenance.
- Read-only Kubernetes declaration comparison detects missing deployments,
  image and replica drift, and reports incomplete observations separately.
  It requires a scoped approved profile and verifies that the desired revision
  and authorization remain current after discovery. The real control-plane
  drill demonstrates drift after Helm upgrade and declaration convergence
  after rollback. No workload scheduling, network-policy enforcement or
  cloud-provider acceptance is claimed.
- Release script chooses an absolute Python interpreter before Docker build.
  Default: project `.venv/bin/python`; override: `FORGE_RELEASE_PYTHON`.
  The full Trivy severity scan, image identity and Ed25519 bundle verification
  remain mandatory. Untracked nonignored files now block release.

## Acceptance and scope

Evidence: `evidence/batch04/`. Actual local Terraform 1.12.2, Ansible Core
2.20.12, Kubernetes 1.34.1, etcd 3.6.4 and Helm 3.19.0 were used in the
disposable test environment. Terraform, Kubernetes, etcd and Helm downloads
were checked against their published SHA-256 checksums. No cloud resources
were activated. Tests of alternate Kubernetes observations are explicitly
synthetic; authenticated real control-plane receipts are separate.

Integrated SQLite suite: 404 passed, 1 skipped (actual PostgreSQL recovery),
0 failures. All 405 unique tests collected, including 24 new tests. Two
deprecation warnings. The focused infrastructure suite passed 51/51 and
the Kubernetes suite passed 13/13. These counts overlap; do not add them.

Registry transitions: 83 locally accepted (+6), 80 implemented/unverified
(+5 net), 20 external blocked, 67 specified (-11). No externally blocked
capability was relabeled as accepted. No production release authorization.

PostgreSQL recovery and the full PostgreSQL-backed suite require a verified
disposable PostgreSQL runtime. Docker image security and signing require a
working local Docker daemon, current scanner database and a trusted key pair.
New UI browser acceptance remains outstanding. Existing acceptance gate stays
fail-closed.

## Apply and verify on the Mac

From the clean baseline checkout:

```bash
git apply --check ~/Downloads/forge-enterprise-batch04.patch
git apply ~/Downloads/forge-enterprise-batch04.patch
git diff --check
export FORGE_RUN_INFRA_TESTS=1
export FORGE_TERRAFORM_BIN="$(command -v terraform)"
export FORGE_ANSIBLE_PLAYBOOK_BIN="$PWD/.venv/bin/ansible-playbook"
export FORGE_RUN_HELM_TESTS=1
export FORGE_HELM_BIN="$(command -v helm)"
make check
```

The optional DR and real Kubernetes drill require the explicit, disposable
runtime settings in `scripts/run_local_acceptance.sh`. Do not point acceptance
at a production database or Kubernetes context.

Before the image build, review and commit this patch (including evidence).
Use the same independently trusted signing key pair as the previous attempt
(outside repository and bundle), with no secrets printed or committed:

```bash
export FORGE_RELEASE_PYTHON="$PWD/.venv/bin/python"
# FORGE_SIGNING_KEY and FORGE_VERIFICATION_KEY must already be set
trivy image --download-db-only
bash scripts/build_release_candidate.sh "$HOME/forge-release-$(date +%Y%m%d-%H%M%S)"
```

A completed build or health check alone is not an accepted release.
