# FORGE
## Enterprise Internal Developer Platform & DevSecOps Delivery System

FORGE is a local-first Internal Developer Platform designed to standardize
software delivery, automate infrastructure operations, enforce security
guardrails, and improve developer experience.

## Current release candidate — Enterprise closeout

FORGE is an independently developed, local-first internal developer platform for governed infrastructure execution, DevSecOps, platform engineering, and operational recovery. Its tenant-scoped FastAPI workspace connects approval-bound execution, policy evaluation, evidence collection, and infrastructure automation.

| Capability or verification | Latest recorded evidence |
|---|---|
| Engineering domains / feature definitions | 13 / 50 |
| Capability definitions | 250 |
| Locally accepted capabilities | 111 |
| Implemented, pending independent acceptance | 119 |
| Blocked by external dependencies | 20 |
| Integrated local regression run | 461 passed, 5 skipped, 0 failed |
| Release integrity and CVE gate tests | 18 passed (includes four added OCI identity tests) |
| Local ARM64 release image | Healthy; zero HIGH/CRITICAL findings in the recorded full Trivy scan |
| Release integrity | CycloneDX SBOM, OCI descriptor chain, file hashes, Ed25519 signature and build provenance verified |

The signed local release candidate is bound to source commit [`79f41ff`](https://github.com/touc996-svg/forge-devops-platform/commit/79f41ffe052118d3ffbd6b8691b2ce1707f93844). The integrated suite was recorded before the four additional OCI tests; those tests were validated separately.

### Public staging acceptance — December 30, 2026

[Live FORGE staging workspace](https://forge-enterprise-demo.onrender.com) · Render Free web service · isolated Neon Free PostgreSQL database.

The deployed source is commit [`0414630`](https://github.com/touc996-svg/forge-devops-platform/commit/04146307eaa557e931dfa68d20b05ebc234c6e6b). The project owner ran the final HTTPS acceptance checks from macOS after configuration fixes: **20/20 passed, 0 failed**.

- Health and readiness returned HTTP 200; unauthenticated access to the identity endpoint returned HTTP 401.
- Authenticated identity, registry, budget, plans, catalog, audit, infrastructure jobs, profiles, inventory, modules, service records, service graph, workflows, and planning reservation queries returned HTTP 200.
- Audit-chain validity and the exact 50 feature / 250 capability definition counts passed.
- The staging database uses a dedicated runtime role without PostgreSQL superuser or BYPASSRLS privileges; database connectivity uses verified TLS.

This is read-only API smoke and content acceptance, not independent verification of all 250 capability implementations. Sign-in requires a privately issued operator session token. No live cloud-provider credentials, infrastructure execution worker, or paid services were activated. The staging infrastructure directory is ephemeral, and the separately signed local ARM64 candidate does not attest to Render's build. Production release gates remain open.

### Engineering highlights

- Governed Terraform and Ansible execution with independent approvals, persistent jobs, drift checks, and encrypted state protection.
- Tenant-scoped authentication, role-based access, PostgreSQL isolation controls, and tamper-evident audit records.
- Kubernetes/Helm control-plane workflows, local GitOps, progressive delivery, and rollback validation.
- Prometheus, Grafana, OpenTelemetry, recovery drills, operational evidence, and predictive operations.
- Hardened non-root Alpine API container, strict unfiltered vulnerability gating, and content-addressed signed release verification.
- Scoped multi-cloud adapters and provider actions; authenticated live provider acceptance is still pending.

### Evidence and limitations

- [Engineering closeout report](docs/ENTERPRISE-FINAL-CLOSEOUT.md)
- [Capability audit](evidence/final-closeout/capability-audit.json)
- [Capability registry](portal/forge-api/app/data/registry.json)
- [Local release candidate procedure](scripts/build_release_candidate.sh)
- [Acceptance gate](scripts/acceptance_gate.py)

![FORGE workspace](evidence/final-closeout/browser/workspace-1440.png)

The local release-image scan is a point-in-time result for the signed ARM64 candidate, not a warranty of security. AMD64, live cloud provider acceptance and production publishing remain separate gates. This repository is a portfolio engineering project, not a claim of completed production deployment.

## Platform Objectives

- Developer self-service portal
- Software catalog and golden paths
- Automated CI/CD
- Infrastructure as Code
- Kubernetes and Helm
- GitOps deployment automation
- DevSecOps and supply-chain security
- Progressive delivery and rollback
- Metrics, logs, traces and alerts
- SLOs, backup and disaster recovery
- Resource and cost governance

## Technology Stack (architecture and integration targets)

| Domain | Technology |
|---|---|
| Developer portal | Backstage |
| Platform API | Python / FastAPI |
| Containers | Docker |
| CI/CD | GitHub Actions |
| Container registry | GHCR |
| Security | Trivy, Gitleaks, pip-audit |
| Infrastructure | Terraform |
| Kubernetes | kind |
| Packaging | Helm |
| GitOps | Argo CD |
| Policy | Kyverno |
| Supply chain | SBOM, Cosign |
| Metrics | Prometheus |
| Dashboards | Grafana |
| Logs | Loki |
| Tracing | OpenTelemetry / Tempo |

## Historical implementation milestones

### Batch 1 — Foundation
- Initial FastAPI platform API
- Health and readiness endpoints
- Platform metadata endpoint
- Automated tests

### Batch 2 — Containerization and Delivery
- Non-root Docker image
- Docker health check
- Hardened Docker Compose configuration
- GitHub Actions CI workflow
- Automated test and formatting gates
- Dependency, secret and filesystem security scans
- GHCR publishing gated by passing jobs
- SBOM and build provenance generation

## Local Development

```bash
make install
make check
make audit
make run
```

## Container Development

```bash
make docker-build
make docker-smoke
```

The container smoke-test endpoint is:
http://127.0.0.1:18100/health

## API Documentation

http://127.0.0.1:8000/docs

### Batch 3 — Kubernetes Platform

- Isolated kind Kubernetes cluster
- Calico CNI and enforced NetworkPolicies
- Development, staging, and platform namespaces
- Helm-based FORGE API and APEX MLOps deployments
- RBAC, Pod Security Admission, resource quotas and limits
- Non-root containers, probes, and container hardening
- Verified cross-namespace allowed and blocked traffic
- APEX authenticated prediction API with health checks

**Technical documentation**
- [Kubernetes Platform Guide](docs/KUBERNETES.md)
- [Platform Architecture](docs/ARCHITECTURE.md)
- [Validation Results — 18 passed, 0 failed](docs/VALIDATION-RESULTS.md)
- [Portfolio and CV Summary](docs/PORTFOLIO-SUMMARY.md)
- [GitHub Actions CI/CD Run](https://github.com/touc996-svg/forge-devops-platform/actions/runs/42629601193)

## Demonstration Workloads

1. APEX MLOps
2. NEXUS AI

## Architecture Direction

GitHub -> GitHub Actions -> Security Gates -> GHCR
-> Argo CD -> Kubernetes -> Observability

## Development Model

The initial environment is local-first using Docker and kind.
Cloud deployment is a future extension.

No production cloud deployment is claimed.

## Engineering Principles

- Secure by default
- Least privilege
- Reproducible builds
- Infrastructure as Code
- GitOps and auditable changes
- Automated quality gates
- Observable systems
- Tested recovery procedures
- Documentation as part of delivery

## Enterprise control-plane increment

See [Enterprise audit](docs/ENTERPRISE-AUDIT.md) and
[Enterprise foundation](docs/ENTERPRISE-FOUNDATION.md) for the verified archive
baseline, current acceptance evidence, and startup instructions. The original
health API, Helm chart and historical Kubernetes demonstration remain intact.
The new root workspace provides governed local operations after explicit setup.
The 250-capability registry is an acceptance ledger, not a completion claim.
Production publishing is deliberately blocked until mandatory release evidence
can be verified; see the linked report.

## Enterprise Batch 02

See [Infrastructure execution](docs/ENTERPRISE-BATCH02.md) for real local
Terraform and Ansible workflows, PostgreSQL validation, scoped read-only cloud
discovery setup, durable job controls, and the updated evidence registry.
No live cloud acceptance or production release is claimed.

## Enterprise Final Batch 03 candidate

See [Final Batch 03 implementation and acceptance evidence](docs/ENTERPRISE-FINAL03.md).
The candidate preserves the immutable feature registry and existing worker
controls. Do not confuse a passing local regression suite with final production
acceptance: the independent release gate remains closed until all mandatory
capabilities and actual release-image/runtime checks pass.

### Final engineering closeout

See [Final engineering closeout candidate](docs/ENTERPRISE-FINAL-CLOSEOUT.md)
for the latest governed provider actions, local billing/optimization scope,
PostgreSQL RLS and Terraform protection, reproducible evidence and remaining
mandatory acceptance blockers. A passing local regression is not production
release authorization.

### Browser session lifecycle hotfix

Connect exchanges an operator-issued token for a separate browser-only bearer
session, with no inherited password step-up and an expiry of at most one hour
(or the issued token's earlier expiry). Disconnect all revokes the connected browser sessions in the database, clears
client credentials and returns to the token form.
The original issued token remains reusable until expiry or trusted offline
rotation; offline rotation or identity revocation deletes all of its sessions.
If server revocation cannot be confirmed, the UI explicitly reports that fact.
Short-lived browser tokens (not operator-issued tokens or passwords) are held in
per-tab sessionStorage to survive reloads. The UI revalidates each selected
identity against the API. Add account and the account selector support up to
four connected identities; no role is granted by the client. Tab storage is
readable by same-origin scripts, so this convenience is intended for the
controlled staging/demo workspace; use a trusted browser, disconnect all when
finished, and do not expose credentials. No persistent localStorage is used.
Expired plans are displayed without approval or execution buttons.

Approvers can review independent approvals but cannot request or execute plans;
operators must switch to their own independently authenticated account to
request and execute approved plans.
Existing production blocks, scope checks, signed approvals, password step-up
and zero-cost gates are unchanged. Migration 008 adds a session kind with a
backward-compatible issued-token default; previous migration checksums remain
unchanged. Apply and verify the migration on the target database before release.
