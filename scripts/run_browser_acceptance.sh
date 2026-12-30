#!/usr/bin/env bash
# Disposable local browser test. Existing operator credentials are never used.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
TESTDIR="$(mktemp -d)"
PYTHON="${FORGE_TEST_PYTHON:-.venv/bin/python}"
BROWSER_PYTHON="${FORGE_BROWSER_PYTHON:-$PYTHON}"
export FORGE_INFRA_ROOT="$TESTDIR/infra"
export FORGE_DATABASE_URL="sqlite:///$TESTDIR/test.db"
export FORGE_AUDIT_KEY="$("$PYTHON" -c 'import secrets;print(secrets.token_hex(32))')"
export FORGE_BROWSER_FIXTURE="$TESTDIR/fixture.json"
export FORGE_BROWSER_EVIDENCE="${FORGE_BROWSER_EVIDENCE:-.forge/browser}"
export PYTHONPATH=portal/forge-api
"$PYTHON" - <<'PY'
import json,os,secrets
from app.governance import Governance
from app.store import DB
g=Governance(DB(os.environ["FORGE_DATABASE_URL"]),os.environ["FORGE_AUDIT_KEY"])
password=secrets.token_urlsafe(32)
tokens={"password":password}
for name,role,tenant in [("admin","admin","browser"),("operator","operator","browser"),("approver","approver","browser"),("other","viewer","other")]:
    _,token=g.create_identity(tenant,"test",name,role,password)
    tokens[name]=token
g.step_up(tokens["admin"],password)
g.budget(tokens["admin"],0)
with open(os.environ["FORGE_BROWSER_FIXTURE"],"w") as f:
    json.dump(tokens,f)
PY
"$PYTHON" -m uvicorn app.main:app --host 127.0.0.1 --port 18083 > "$TESTDIR/server.log" 2>&1 &
PID=$!
trap 'kill "$PID" 2>/dev/null || true; wait "$PID" || true; rm -rf "$TESTDIR"' EXIT
for n in $(seq 1 20); do curl -fs http://127.0.0.1:18083/health >/dev/null && break; sleep 1; done
"$BROWSER_PYTHON" scripts/browser_acceptance.py
