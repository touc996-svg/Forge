#!/usr/bin/env bash
# Use only a disposable forge_test PostgreSQL database and installed local tools.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${FORGE_TEST_POSTGRES_URL:?Provide a disposable loopback forge_test database}"
: "${FORGE_TERRAFORM_BIN:?Provide verified local Terraform}"
: "${FORGE_ANSIBLE_PLAYBOOK_BIN:?Provide verified local Ansible}"
: "${FORGE_HELM_BIN:?Provide verified local Helm}"
: "${KUBE_APISERVER_BIN:?Provide verified disposable kube-apiserver}"
: "${KUBECTL_BIN:?Provide verified kubectl}"
: "${ETCD_BIN:?Provide verified etcd}"
: "${FORGE_DR_PORT:?Provide disposable PostgreSQL port}"
: "${FORGE_DR_USER:?Provide disposable PostgreSQL backup role}"
: "${FORGE_DR_BINDIR:?Provide pg_dump and pg_restore directory}"
PYTHON="${FORGE_TEST_PYTHON:-.venv/bin/python}"
export HELM_BIN="$FORGE_HELM_BIN"
OUT="${FORGE_ACCEPTANCE_OUTPUT:-.forge/acceptance}"
mkdir -p "$OUT"
export PYTHONPATH=portal/forge-api FORGE_RUN_INFRA_TESTS=1 FORGE_RUN_HELM_TESTS=1 FORGE_RUN_DR_TESTS=1 FORGE_RUN_KUBE_CONTROL_PLANE_TESTS=1 FORGE_RUN_WAL_TESTS=1
PG_URL="$FORGE_TEST_POSTGRES_URL"
unset FORGE_TEST_POSTGRES_URL
"$PYTHON" -m pytest portal/forge-api/tests -q --junitxml="$OUT/sqlite.xml"
export FORGE_TEST_POSTGRES_URL="$PG_URL"
"$PYTHON" -m pytest portal/forge-api/tests -q --junitxml="$OUT/postgres.xml"
"$PYTHON" -m app.registry
"$PYTHON" scripts/acceptance_gate.py --registry portal/forge-api/app/data/registry.json --junit "$OUT/sqlite.xml" "$OUT/postgres.xml" --output "$OUT/engineering-gate.json"
