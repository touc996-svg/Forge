# FORGE Enterprise consolidation candidate

Apply on the verified Mac Batch 05 commit e01d8fd. The source was reconstructed
from the Batch 03 archive and exact previously delivered Batch 04 and Batch 05
patches. No GitHub push or provider mutation was performed.

## Delivered
- Approval-bound durable local policy checks; one transition per DB transaction,
  signed receipts, scope enforcement, cancellation and deadline checks.
- Atomic, signed planning-only reservation ledger and reconciliation against
  approved imported cost records. No provider expenditure or quote.
- Scoped structured evidence files and exact trace-ID correlation, recurring
  error codes, median-based metric trend flags, allowlisted exports.
- Service and network topology, unresolved-edge reporting, static route
  proposal verification.
- Actual disposable local Git corrective patch generation and replay check.
- Provider profile syntax validation and bounded local tracked-tree secret
  pattern scanning; neither proves cloud identity or comprehensive security.

## Test evidence and scope
An earlier integrated run in this increment collected 435 tests, passed 434
and skipped the explicit PostgreSQL recovery drill. After additional provider
validation, corrective Git and repository scanning changes, the targeted
suite passed 24/24. The final code has not undergone a fresh complete runtime
suite after those additions. Run make check and the disposable acceptance
procedures on the Mac. PostgreSQL, browser, Docker image and live-provider
acceptance of this candidate remain unverified. The release gate stays closed.

## Configuration
All enabled operations remain scoped to authenticated tenant/project. Set
FORGE_EVIDENCE_PROFILES to an absolute path to a mode-0600 JSON array of
objects with tenant, project, name, path (absolute canonical private JSONL
source), and services (authorized identifiers). Supported structured events:
log (level, code), metric (metric, value), trace (status, duration_ms).
Each event includes kind, service, at (Unix seconds) and optional trace_id
(32 hex chars). Raw bodies never appear in the report. The source producer must
be configured independently by the operator; synthetic fixtures are not live
telemetry. Set FORGE_REPOSITORY_PROFILES to a mode-0600 JSON array of objects
with tenant, project, name, root (absolute canonical mode-0700 dedicated local
Git repo). Scanner detects limited patterns in tracked working-tree files,
not history or untracked files. No external publish, sync or cloud execution.

## Pending
See evidence/consolidation/registry-transitions.json for exact counts and
remaining IDs. This is an incomplete consolidation candidate, not a completed
250-capability enterprise release. Many external integrations, active
Terraform state hardening, PITR/failover and more remain incomplete.
