# FORGE consolidated completion candidate

Baseline: Mac commit 561dc90, reconstructed by checking the staged closeout patch byte-for-byte against its delivered SHA-256. No remote repository or paid cloud resources were modified.

## Scope and status

50 immutable features and 250 immutable capability IDs. 103 local acceptance passed, 121 implemented/partial and unverified, 6 specified, 20 externally blocked. 224 is the count of capabilities with some implementation, NOT 224 accepted capabilities. No live provider acceptance was performed. The remaining specified capabilities are FORGE-0047, 0050, 0053, 0100 (external workflow/pipeline/Argo mutations), 0191 (live provider billing retrieval), 0205 (approved optimization with measured outcome). Cost-bearing provider mutations remain disabled.

New targeted evidence: 9 passed, two opt-in PostgreSQL WAL runtime drills skipped. Real local chart archive, Git commits, loopback HTTP measurement, secret verifier rotation and scoped analysis tested. Argo and Kubernetes mutation/discovery responses use explicit fixtures, not a real cluster. Release image scan, browser acceptance and current PostgreSQL migrations are not verified by this increment.

## Private configuration

All profiles are operator-provided private 0600 JSON files, outside Git, keyed by tenant/project/name. Use canonical absolute paths. Do not put credentials in the files except the actual separately protected credential source in the secret-provider case. No external action is enabled by default.

- FORGE_HELM_PROFILES: list of objects with tenant, project, name, packages (list of path, sha256). GET /api/v1/enterprise/operations/helm-repositories/{profile} checks actual digest-pinned packaged Chart.yaml fields, limits archive expansion and rejects traversal. Supports simple unquoted scalar chart identity fields only. No remote repository fetch or Helm install.
- Existing FORGE_REPOSITORY_PROFILES: GET /operations/git-review/{profile}?base=FULL_SHA&head=FULL_SHA computes actual Git diff digest and changed paths for an ancestor-to-descendant review; rejects detected credential patterns, not a comprehensive secret scanner. No remote branch or PR created.
- FORGE_LOAD_PROFILES: tenant, project, name, port, zero_cost_verified=true. POST /operations/local-load/{profile}?count=4 requires operator/admin step-up; actual requests to 127.0.0.1 /health, two waves of 2–16 requests, concurrency up to four. Per-process concurrent-run guard; use dedicated local target. Reports latency and throughput, not autoscaling proof.
- FORGE_ARGO_PROFILES: tenant, project, name, host, port, ca_file, credential_env (FORGE_ARGO_SECRET_*), argo_project, applications (1–10 exact names), git_sources (credential-free HTTPS URLs), zero_cost_verified=true. GET /operations/argo/{profile} uses verified TLS, normalized status and strict source/project allowlists. No remote registration or sync; live Argo acceptance pending.
- FORGE_SECRET_PROFILES: tenant, project, name, path to private 0600 file containing a 32–4096 byte credential. Admin step-up GET /operations/secret-candidate/{name} returns keyed candidate verifier and base version (never raw secret). Submit development plan secret.rotate with returned name/base_version/candidate_verifier; independent approval then execute. POST /operations/secret-check/{name} with {"value":"..."} requires admin step-up and checks the current local verifier. Raw bytes not returned or persisted; use a secure local client (not terminal history), file must be purpose-specific high entropy. This rotates FORGE-local verifier only, not an external provider secret. Migration 006 adds signed rows and PostgreSQL RLS; live PostgreSQL migration still pending.
- Existing Kubernetes profile: GET /operations/network-inventory/{profile} returns scoped ingress routes and network policy summaries; not effective network verification.
- FORGE_INGRESS_PROFILES: tenant, project, name, host strictly 127.0.0.1, port, ca_file, credential_env (FORGE_KUBE_SECRET_*), namespace, ingress, hostname ending .test, backend, backend_port, zero_cost_verified=true, disposable_local_cluster=true. Dedicated disposable cluster only, never production. Pre-existing single-rule Ingress and ClusterIP Service must bear forge.tenant and forge.project labels matching profile. No annotations/TLS/default backend. Submit infra job ingress.review with profile, then independently approved ingress.apply with source_id. ResourceVersion and before-spec digest protect against stale review, UID and backend resourceVersion checked, post-update readback; no actual traffic or certificate proof. Real Kubernetes transport unverified in this increment; no cloud controller should be present.
- Existing evidence profile: GET /operations/capacity-options/{profile}?service_name=api&monthly_cents=10000 computes alternatives from declared monthly costs and bounded CPU/memory/requests observations under linear-price/steady-load assumptions. Zero-request candidate is not proof of an unused resource. Never executes resize or spending.

## Mac acceptance

Download and apply patch on clean 561dc90, then use the existing runtime variables and make check. To exercise the two new WAL drills on a non-root Mac with matching PostgreSQL installations:

    export FORGE_DR_BINDIR="$(pg_config --bindir)"
    export FORGE_RUN_WAL_TESTS=1
    PYTHONPATH=portal/forge-api .venv/bin/python -m pytest portal/forge-api/tests/test_completion.py -q -rs

WAL tests create their own temporary private Unix-socket-only PostgreSQL clusters. They never accept external database or host names and do not listen on TCP. PITR checks a named restore point excluding a later committed row. Failover stops the disposable old primary before promotion and verifies a write on the promoted standby. Local process fencing is not distributed fencing. These are candidate scripts, runtime execution pending; they are not enabled by default.

Preserve the strict release gates. No production readiness claim.

Integrated local regression: **432 passed, 27 skipped, 0 failed, 459 collected**. Opt-in runtime skips are listed in the integrated JUnit report. Mac can run its previously enabled runtimes and separately opt into WAL tests. Ruff and JavaScript syntax passed. No capability status was promoted solely because a regression test passed.
