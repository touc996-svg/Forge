"""Provider protocol contract tests. These are not live provider acceptance."""

import json
import time

import pytest
from app import billing_read, container_runtime, provider_actions
from app.governance import canon, sha
from test_enterprise import request
from test_infra_batch02 import approve, foundation_setup, infra, run, submit, switch  # noqa: F401

COMMIT = "a" * 40


@pytest.mark.parametrize("action", sorted(provider_actions.MUTATIONS))
def test_provider_approved_job_and_replay_denied(infra, monkeypatch, tmp_path, action):  # noqa: F811
    spec = {"project": "local", "source": {"repoURL": "https://git.example/demo/repo"}}
    ca = tmp_path / "ca.pem"
    ca.write_text("fixture; no network")
    targets = {
        "github.dispatch": {
            "org": "org",
            "repo": "repo",
            "workflow_id": 4,
            "tag": "v1",
            "commit": COMMIT,
        },
        "github.cancel": {
            "org": "org",
            "repo": "repo",
            "workflow_id": 4,
            "run_id": 7,
            "commit": COMMIT,
        },
        "azure.run": {
            "org": "org",
            "project": "proj",
            "pipeline_id": 4,
            "commit": COMMIT,
            "ref": "refs/heads/main",
        },
        "argo.sync": {
            "host": "localhost",
            "port": 443,
            "ca_file": str(ca),
            "application": "demo",
            "project": "local",
            "repo_url": "https://git.example/demo/repo",
            "commit": COMMIT,
            "spec_digest": sha(canon(spec)),
        },
    }
    profile = {
        "name": "approved",
        "tenant": "t1",
        "project": "p1",
        "action": action,
        "target": targets[action],
        "credential_env": "FORGE_PROVIDER_SECRET_TEST",
        "zero_cost_verified": True,
        "expires": int(time.time()) + 3600,
        "cost_evidence_digest": "d" * 64,
    }
    f = tmp_path / "profiles.json"
    f.write_text(json.dumps([profile]))
    f.chmod(0o600)
    monkeypatch.setenv("FORGE_PROVIDER_ACTION_PROFILES", str(f))
    posts = []

    def transport(p, method, path, payload=None):
        assert p == profile
        if method == "POST":
            posts.append((path, payload))
            return {"id": 7}
        if "/actions/workflows/" in path:
            return {"id": 4, "state": "active"}
        if "/commits/" in path:
            return {"sha": COMMIT}
        if "/actions/runs/" in path:
            return {
                "id": 7,
                "workflow_id": 4,
                "head_sha": COMMIT,
                "status": "completed" if posts else "in_progress",
                "conclusion": "cancelled" if posts else None,
            }
        if "/runs/" in path:
            return {
                "id": 7,
                "state": "completed",
                "resources": {"repositories": {"self": {"version": COMMIT}}},
            }
        if "/_apis/pipelines/" in path:
            return {"id": 4, "revision": 3}
        return {
            "metadata": {"name": "demo"},
            "spec": spec,
            "status": {
                "operationState": {"phase": "Succeeded"},
                "sync": {"status": "Synced", "revision": COMMIT},
            },
        }

    monkeypatch.setattr(provider_actions, "request", transport)
    source = run(infra, submit(infra, "provider.review", {"profile": "approved"}))
    assert not posts
    job = submit(infra, action, {"source_id": source["id"]})
    assert switch(infra, job, "queue", "operator").status_code == 403
    assert not posts
    approve(infra, job)
    result = run(infra, job)["result"]
    assert result["verified"] and len(posts) == 1
    duplicate = request(
        infra[0],
        "POST",
        "/infra/jobs",
        body={
            "workspace": "demo",
            "action": action,
            "parameters": {"source_id": source["id"]},
        },
    )
    assert duplicate.status_code == 409
    assert len(posts) == 1


def test_billing_usage_contract_and_scope(infra, monkeypatch, tmp_path):  # noqa: F811
    subscription = "12345678-1234-1234-1234-123456789012"
    p = {
        "name": "billing",
        "tenant": "t1",
        "project": "p1",
        "subscription": subscription,
        "credential_env": "FORGE_BILLING_SECRET_TEST",
        "zero_cost_verified": True,
        "expires": int(time.time()) + 1200,
        "cost_evidence_digest": "d" * 64,
    }
    f = tmp_path / "billing.json"
    f.write_text(json.dumps([p]))
    f.chmod(0o600)
    monkeypatch.setenv("FORGE_BILLING_PROFILES", str(f))
    monkeypatch.setattr(
        billing_read,
        "fetch",
        lambda profile, path: {
            "value": [
                {
                    "properties": {
                        "instanceId": "/subscriptions/"
                        + subscription
                        + "/resourceGroups/demo",
                        "pretaxCost": "1.23",
                        "usageQuantity": "2.5",
                        "currency": "USD",
                    }
                }
            ],
            "nextLink": "https://example.invalid",
        },
    )
    job = run(
        infra,
        submit(
            infra,
            "billing.discover",
            {"profile": "billing", "start": "2026-01-01", "end": "2026-01-02"},
        ),
    )
    assert (
        job["result"]["items"][0]["cost"] == "1.23"
        and job["result"]["complete"] is False
    )
    denied = request(
        infra[0],
        "POST",
        "/infra/jobs",
        "other",
        {
            "workspace": "demo",
            "action": "billing.discover",
            "parameters": {
                "profile": "billing",
                "start": "2026-01-01",
                "end": "2026-01-02",
            },
        },
    )
    assert denied.status_code == 403


def test_optimization_measures_limit_and_observed_utilization(monkeypatch):
    cid = "a" * 64
    before = {
        "id": cid,
        "running": True,
        "security": {"allowed": True},
        "nano_cpus": 1_000_000_000,
        "stats": {"cpu_percent": 5, "memory_percent": 12},
        "configuration_digest": "d" * 64,
        "image_id": "sha256:" + "f" * 64,
        "memory_bytes": 32 * 1024 * 1024,
    }
    after = {
        **before,
        "nano_cpus": 750_000_000,
        "stats": {"cpu_percent": 6, "memory_percent": 12},
        "configuration_digest": "e" * 64,
    }
    calls = []

    class Runner:
        def command(self, program, args):
            calls.append((program, args))

    monkeypatch.setattr(
        container_runtime,
        "read",
        lambda runner, p: {"containers": [after if calls else before]},
    )
    p = {"containers": [cid], "socket": "/fixture.sock"}
    result = container_runtime.optimize(Runner(), p, cid, before, 750_000_000)
    assert calls[0][1][-4:] == ["update", "--cpus", "0.750000000", cid]
    assert result["verified"] and result["cpu_limit_delta"] == -250_000_000
    assert result["after"]["stats"]["cpu_percent"] == 6


def test_all_legacy_tables_force_rls(infra):  # noqa: F811
    db = infra[0][1].db
    if not db.pg:
        assert request(infra[0], "GET", "/infra/jobs", "other").json() == []
        return
    submit(infra, "terraform.plan", {"resources": {}})
    tables = (
        "identities",
        "sessions",
        "budgets",
        "plans",
        "catalog",
        "audit",
        "infra_jobs",
        "forge_modules",
        "operations_records",
        "workflow_runs",
        "planning_reservations",
        "dev_leases",
        "local_artifacts",
        "managed_credentials",
    )
    with db.transaction() as tx:
        rows = tx.all(
            "SELECT relname,relrowsecurity,relforcerowsecurity FROM pg_class WHERE relnamespace=current_schema()::regnamespace AND relname IN ("
            + ",".join("?" for _ in tables)
            + ")",
            tables,
        )
        assert len(rows) == len(tables) and all(
            r["relrowsecurity"] and r["relforcerowsecurity"] for r in rows
        )
        for table in tables:
            assert not tx.all("SELECT * FROM " + table)
        tx.set_scope("t1", "p1")
        assert tx.all("SELECT id FROM infra_jobs") and tx.all(
            "SELECT digest FROM sessions"
        )
        tx.set_scope("t2", "p1")
        assert not tx.all("SELECT id FROM infra_jobs")
        assert tx.execute("UPDATE infra_jobs SET status='cancelled'").rowcount == 0
