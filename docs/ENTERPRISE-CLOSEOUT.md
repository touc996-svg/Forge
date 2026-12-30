# FORGE consolidated closeout candidate

Baseline: Mac commit b0ea079, equivalent reconstructed source from the Batch 03 archive and subsequently delivered patches. No remote repository or paid infrastructure was modified.

## Registry and evidence

50 features / 250 immutable capabilities. Status after this increment: 100 local acceptance passed, 105 implemented or partially implemented awaiting verification, 25 specified, 20 blocked externally. This is NOT enterprise release acceptance. The 205 count combines implemented/unverified and accepted; it must not be described as 205 accepted capabilities.

New tests: 7 passing, 1 optional Docker runtime test skipped. Integrated local suite: 423 passing, 25 skipped, zero failures (448 total). See evidence/closeout/*.xml. Docker, Helm, disposable Kubernetes and PostgreSQL recovery, and other opt-in infrastructure tests are not validated by this run. No new production image scan, PostgreSQL live run, browser acceptance or provider validation was performed.

## New operations

- Staging plans require independent administrator approval, checked again at execution; development policy unchanged; production execution remains denied. This covers the plan environment, not every environment field of historical operational records.
- Register an approved python-api template via Governed Records. Submit a development plan dev.lease with name, template, version, digest, ttl_seconds (60–86400). After approval execute it; GET /api/v1/enterprise/operations/dev-leases lists metadata; /dev-leases/{id}/archive retrieves the ZIP. dev.release clears archive on approved release. Expiration blocks retrieval immediately; scoped sweeps logically remove expired archive data on list or mutation. This is a source workspace only, not a process/VM/container; existing backups may retain bytes. Publication action artifact.publish copies the exact reviewed archive into an immutable scoped local artifact registry. /local-artifacts and /local-artifacts/{name}/{version}/archive list/retrieve; no push to external/OCI registry.
- Docker: place a private (0600) JSON file outside Git and set FORGE_CONTAINER_PROFILES to its canonical absolute path in API and worker environments. Each object has tenant, project, name, socket (canonical absolute local Unix socket), containers (explicit full 64-character IDs), zero_cost_verified (true ONLY if operator verified zero cost). Use a dedicated local daemon and trusted existing images. Docker socket grants extensive control over host; never mount it into the internet-facing API or share it with an untrusted worker. API needs visibility of the approved socket metadata; run in a controlled environment. GET /api/v1/enterprise/infra/container-profiles exposes profile names only. Submit container.inspect with profile name. Review result, then container.start or container.stop with source_id and container_id. Existing worker approval/queue controls apply. Starts are vetoed unless strict local config checks pass; post-action state is verified. Out-of-band daemon changes can race checks; this is not an isolation guarantee. No create, image pull, build or registry push is available.
- Existing Kubernetes TLS profile with cluster_read and metrics API permission: GET /operations/kube-metrics/{profile}. Metrics quantities only, not percentage without capacity. GET /operations/kube-logs/{profile}/{pod}/{container}?tail=50 requires step-up and pod namespace/identity check. Only timestamp and heuristic severity are returned; raw application messages omitted.
- Existing scoped FORGE_EVIDENCE_PROFILES: GET /operations/capacity-advice/{profile}. It requires at least six distinct paired CPU/memory samples over five minutes, fresh and bounded-gap, and reports a conservative review recommendation, not a resource change or financial quote. Source authenticity is not independently certified.
- New migrations 005 apply to SQLite and PostgreSQL; PostgreSQL RLS policies are configured but not live-tested in this increment.

## Mac validation

Use the previous verified full local runtime setup, then run:

    export FORGE_RUN_INFRA_TESTS=1
    export FORGE_TERRAFORM_BIN="$(command -v terraform)"
    export FORGE_ANSIBLE_PLAYBOOK_BIN="$PWD/.venv/bin/ansible-playbook"
    export FORGE_RUN_HELM_TESTS=1
    export FORGE_HELM_BIN="$(command -v helm)"
    make check

Optional Docker test, only on a disposable trusted local daemon with a pre-existing Alpine-compatible image:

    export FORGE_RUN_DOCKER_TESTS=1
    export FORGE_DOCKER_TEST_SOCKET="$HOME/.docker/run/docker.sock"
    export FORGE_DOCKER_TEST_IMAGE="alpine:latest"
    PYTHONPATH=portal/forge-api .venv/bin/python -m pytest portal/forge-api/tests/test_closeout.py -q -rs

Use the actual local socket path if different. The Docker test creates one disposable network-disabled container from the already installed image, starts/stops it, then removes that container. No pulls. Do not use a shared or production daemon.

External triggers, external registry publication, full running dev leases, Argo sync, provider billing and mutation, database PITR and fenced failover remain incomplete or externally gated. Registry statuses are deliberately conservative.
