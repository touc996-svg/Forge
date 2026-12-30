# FORGE Enterprise — Batch 05: Predictive Operations and Governed Recovery

Baseline: user commit `a044ada` (Batch 04), reconstructed locally from their
verified Batch 03 archive and the previously delivered Batch 04 patch. No
remote changes were performed. Registry retains 50 features and all 250 IDs.

## Actual capabilities

- **Predictive operations:** source-linked HTTP/TLS probe latency, robust rolling
  median and MAD anomaly detection, past-only walk-forward accuracy evaluation,
  empirical absolute-error quantile with sufficient samples, and bounded
  recommendations. The service uses actual signed observations from the current
  scoped profile, excludes legacy observations without the profile digest and
  separates failed probes from successful latency predictions. This is not a
  workload/CPU forecast or a calibrated statistical confidence interval.
- **Governed remediation:** preview a policy-checked signed local Terraform plan,
  bind the preview to a durable job, independently approve, queue and execute
  the generated local plan. Destructive remediation requires an independent
  administrator. The actual post-apply Terraform replan reports convergence or
  recovery-review-required. No arbitrary commands, cloud mutation, or automatic
  recovery. This additional risk gate applies to `terraform.remediate`;
  ordinary `terraform.apply` retains its original independent approval policy.
- **Backup protection:** approved versioned policy with interval and retention,
  due assessment, no automatic deletion, actual encrypted-artifact digest and
  AEAD authentication, and restore eligibility enforced at request, queue,
  claim and execution polling. Retention age uses the signed creation timestamp.
  Backup scheduling is a declaration and due report only; no autonomous
  scheduler or remote backup storage. Recovery still requires an independently
  approved job to a new workspace.
- **Verified finding history:** scope-bound, immutable finding revisions and
  actual before/after TLS evidence. Only TLS availability findings can be
  verified by this new route; generic finding closure is not proof of CVE
  remediation.
- **Control mapping:** independently approved requirement identifiers mapped to
  exact signed record revisions and digest, supersession detection and scoped
  report. Not independent control assessment or certification.

## Acceptance

Focused tests: 20 passed, zero failures and zero skips, including actual
loopback TLS observations, an intentionally slowed local endpoint, actual
Terraform apply/replan, encrypted backup tamper denial and restore. Evidence:
`evidence/batch05/targeted.xml`, `tls-prediction.json`,
`remediation.json`. The TLS and Terraform drill data are synthetic test
inputs executed against real disposable runtimes, not production telemetry.
No external provider or paid action was invoked.

Integrated SQLite suite: 424 passed, 1 skipped (actual PostgreSQL recovery),
0 failures, 2 deprecation warnings. All 425 tests collected, including all
405 existing tests and 20 new tests. Focused counts overlap the integrated
counts and must not be added.

Registry: 93 local accepted (+10), 83 implemented/unverified (+3), 20 external
blocked, 54 specified (-13). 176 implemented or locally accepted; 74 are
specified or externally blocked. External blocked entries include existing
adapter code but do not count toward this conservative implementation total.
The engineering and security gates are not bypassed.

PostgreSQL-backed acceptance, actual disposable PostgreSQL recovery, final
Docker security gate, new browser workflow acceptance and provider acceptance
remain outstanding in this workspace.

## Mac validation

```bash
git apply --check ~/Downloads/forge-enterprise-batch05.patch
git apply ~/Downloads/forge-enterprise-batch05.patch
git diff --check
export FORGE_RUN_INFRA_TESTS=1
export FORGE_TERRAFORM_BIN="$(command -v terraform)"
export FORGE_ANSIBLE_PLAYBOOK_BIN="$PWD/.venv/bin/ansible-playbook"
export FORGE_RUN_HELM_TESTS=1
export FORGE_HELM_BIN="$(command -v helm)"
make check
```

To execute the two optional acceptance drills on the Mac, reuse the previously
verified disposable TLS Kubernetes and PostgreSQL recovery environments. The
suite must not be pointed at live or production infrastructure. Once reviewed,
commit the candidate before attempting the existing strict image build/scan.
