"""Physical database restart, independent approval, signed evidence and budgets."""

import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
import test_enterprise
from app import durable, evidence_sources, finance, topology
from app.governance import Governance, now
from fastapi import HTTPException
from test_enterprise import approve, budget, execute, propose, request, step, transition
from test_final_operations import create

setup = test_enterprise.setup


def queued(setup, timeout=120):
    budget(setup)
    row = create(
        setup,
        "runbook",
        {
            "steps": [
                {
                    "action": "network.check",
                    "parameters": {"cidrs": ["10.0.0.0/24", "10.0.1.0/24"]},
                },
                {
                    "action": "network.check",
                    "parameters": {"cidrs": ["10.0.2.0/24", "10.0.3.0/24"]},
                },
            ]
        },
    )
    plan = propose(
        setup,
        "workflow.queue",
        {
            "name": row["name"],
            "version": row["version"],
            "digest": row["digest"],
            "timeout_seconds": timeout,
        },
    )
    assert request(setup, "GET", "/operations/workflow-runs").json() == []
    approve(setup, plan)
    return execute(setup, plan)["result"]


def test_workflow_database_restart_and_receipts(setup):
    row = queued(setup)
    _, original, actors = setup
    url = "/operations/workflow-runs/" + row["id"] + "/advance"
    step(setup, "other")
    assert request(setup, "POST", url, "other").status_code == 404
    assert request(setup, "GET", "/operations/workflow-runs", "other").json() == []
    assert request(setup, "POST", url).json()["status"] == "running"
    restarted = Governance(original.db, original.key.hex())
    seen = durable.list_runs(restarted, actors["operator"][1])[0]
    assert seen["status"] == "running" and len(seen["receipts"]) == 1
    result = durable.advance(restarted, actors["operator"][1], row["id"], "advance")
    assert result["status"] == "passed"
    assert [r["index"] for r in result["receipts"]] == [0, 1]
    assert request(setup, "POST", url).status_code == 409


def test_workflow_cancellation_and_tamper(setup):
    row = queued(setup)
    url = "/operations/workflow-runs/" + row["id"] + "/"
    assert request(setup, "POST", url + "advance", "viewer").status_code == 403
    assert request(setup, "POST", url + "cancel").json()["status"] == "cancelled"
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute("UPDATE workflow_runs SET status='queued' WHERE id=?", (row["id"],))
    assert request(setup, "POST", url + "advance").status_code == 409


def test_workflow_expiry(setup, monkeypatch):
    row = queued(setup)
    monkeypatch.setattr(durable, "now", lambda: row["deadline"])
    result = request(
        setup, "POST", "/operations/workflow-runs/" + row["id"] + "/advance"
    ).json()
    assert result["status"] == "timed_out" and result["receipts"] == []


def reserve_params(name, units=6):
    return {
        "name": name,
        "quantity": units,
        "unit_cents": 10,
        "rate_source_digest": "a" * 64,
        "ttl_seconds": 60,
    }


def test_atomic_budget_reservation_and_reconciliation(setup):
    step(setup, "admin")
    assert (
        request(setup, "PUT", "/budget", "admin", {"limit_cents": 100}).status_code
        == 200
    )
    plans = [
        propose(setup, "finance.reserve", reserve_params(n))
        for n in ("first", "second")
    ]
    for plan in plans:
        approve(setup, plan)
    step(setup, "operator")
    barrier = threading.Barrier(2)

    def commit(plan):
        barrier.wait()
        return transition(setup, plan, "execute", "operator").status_code

    with ThreadPoolExecutor(2) as executor:
        assert sorted(executor.map(commit, plans)) == [200, 409]
    assert request(setup, "GET", "/budget").json()["committed_cents"] == 60
    assert (
        request(setup, "PUT", "/budget", "admin", {"limit_cents": 59}).status_code
        == 422
    )
    rows = request(setup, "GET", "/operations/planning-reservations").json()
    assert len(rows) == 1
    assert (
        request(setup, "GET", "/operations/planning-reservations", "other").json() == []
    )
    name = rows[0]["name"]
    cost = create(
        setup,
        "cost",
        {
            "environment": "development",
            "owner": "team",
            "provider": "local",
            "period": "2026-12",
            "cents": 75,
            "source_digest": "b" * 64,
        },
    )
    plan = propose(
        setup,
        "finance.reconcile",
        {"name": name, "cost_record": cost["name"], "cost_digest": cost["digest"]},
    )
    approve(setup, plan)
    result = execute(setup, plan)["result"]
    assert result["actual_cents"] == 75 and result["variance_cents"] == 15
    assert request(setup, "GET", "/budget").json()["committed_cents"] == 75


def test_reservation_expiration_and_declared_cost(setup, monkeypatch):
    step(setup, "admin")
    request(setup, "PUT", "/budget", "admin", {"limit_cents": 100})
    plan = propose(setup, "finance.reserve", reserve_params("one"))
    approve(setup, plan)
    row = execute(setup, plan)["result"]
    monkeypatch.setattr(finance, "now", lambda: row["expires"])
    assert request(setup, "GET", "/budget").json()["committed_cents"] == 0
    result = request(
        setup, "GET", "/operations/cost-estimate?quantity=12&unit_cents=7"
    ).json()
    assert result["estimated_cents"] == 84 and "declared" in result["source"]


def test_network_proposal_independent_approval(setup):
    budget(setup)
    plan = propose(
        setup,
        "network.route.evaluate",
        {
            "networks": [{"name": "a", "cidr": "10.0.0.0/24"}],
            "routes": [
                {"network": "a", "destination": "0.0.0.0/0", "next_hop": "10.1.0.1"}
            ],
        },
    )
    approve(setup, plan)
    result = execute(setup, plan)["result"]
    assert not result["allowed"]
    assert {r["reason"] for r in result["findings"]} == {
        "unreachable_next_hop",
        "default_route_requires_external_review",
    }
    assert topology.proposal(
        {
            "networks": [{"name": "a", "cidr": "10.0.0.0/24"}],
            "routes": [
                {"network": "a", "destination": "10.1.0.0/24", "next_hop": "10.0.0.1"}
            ],
        }
    )["allowed"]


def test_service_graph_scoped_and_unresolved(setup):
    budget(setup)
    for name in ("api", "db"):
        plan = propose(
            setup,
            "catalog.register",
            {
                "name": name,
                "owner": "team",
                "repository": "https://github.com/example/demo",
                "lifecycle": "active",
            },
        )
        approve(setup, plan)
        execute(setup, plan)
    create(
        setup,
        "service",
        {
            "owner": "team",
            "dependencies": ["db"],
            "documentation": "https://github.com/example/demo",
            "lifecycle": "active",
        },
        "api",
    )
    response = request(setup, "GET", "/operations/service-graph").json()
    assert response["edges"][0]["resolved"] is False
    create(
        setup,
        "service",
        {
            "owner": "team",
            "dependencies": [],
            "documentation": "https://github.com/example/demo",
            "lifecycle": "active",
        },
        "db",
    )
    assert (
        request(setup, "GET", "/operations/service-graph").json()["edges"][0][
            "resolved"
        ]
        is True
    )
    assert (
        request(setup, "GET", "/operations/service-graph", "other").json()["nodes"]
        == []
    )


def test_source_linked_graph():
    graph = topology.network_graph(
        [
            {
                "snapshot_id": "source",
                "provider": "aws",
                "observed_at": 1,
                "resources": [
                    {"id": "vpc", "relationships": []},
                    {"id": "vm", "relationships": ["vpc", "missing"]},
                ],
            }
        ]
    )[0]
    assert graph["edges"] == [{"from": "vm", "to": "vpc"}]
    assert graph["unresolved"] == [{"from": "vm", "to": "missing"}]
    assert graph["snapshot_id"] == "source"


def test_structured_evidence_search_correlation_and_trends(
    setup, tmp_path, monkeypatch
):
    trace_id = "1" * 32
    source = tmp_path / "events.jsonl"
    at = now() - 10
    events = [
        {
            "kind": "log",
            "service": "api",
            "at": at,
            "trace_id": trace_id,
            "level": "error",
            "code": "TIMEOUT",
            "message": "private arbitrary body",
        }
        for _ in range(2)
    ]
    events += [
        {
            "kind": "metric",
            "service": "api",
            "at": at + i,
            "trace_id": trace_id,
            "metric": "cpu_pct",
            "value": value,
        }
        for i, value in enumerate([10, 11, 12, 40, 45, 50])
    ]
    events += [
        {
            "kind": "trace",
            "service": "api",
            "at": at,
            "trace_id": trace_id,
            "duration_ms": 4,
            "status": "error",
        }
    ]
    source.write_text("\n".join(map(json.dumps, events)))
    source.chmod(0o600)
    profiles = tmp_path / "profiles.json"
    profiles.write_text(
        json.dumps(
            [
                {
                    "name": "local",
                    "tenant": "t1",
                    "project": "p1",
                    "services": ["api"],
                    "path": str(source),
                }
            ]
        )
    )
    profiles.chmod(0o600)
    monkeypatch.setenv("FORGE_EVIDENCE_PROFILES", str(profiles))
    path = "/operations/evidence-report/local?trace_id=" + trace_id
    resp = request(setup, "GET", path)
    assert resp.status_code == 200, resp.text
    assert "private arbitrary body" not in resp.text
    report = resp.json()
    assert report["recurring_errors"][0]["count"] == 2
    assert report["trends"][0]["increase_flag"]
    assert report["traces"][0]["trace_id"] == report["logs"][0]["trace_id"]
    assert request(setup, "GET", path, "other").status_code == 404
    assert request(setup, "GET", path, "viewer").status_code == 403
    assert request(setup, "GET", path + "&source_service=outside").status_code == 403
    source.chmod(0o644)
    assert request(setup, "GET", path).status_code == 503


def test_evidence_rejects_foreign_service(tmp_path):
    source = tmp_path / "events"
    source.write_text('{"kind":"log","service":"outside"}')
    source.chmod(0o600)
    with pytest.raises(HTTPException):
        evidence_sources.observations({"path": str(source), "services": ["api"]})


@pytest.mark.parametrize(
    "profile",
    [
        {
            "provider": "aws",
            "account": "123456789012",
            "region": "us-east-1",
            "cli_profile": "demo",
        },
        {
            "provider": "azure",
            "subscription": "12345678-1234-1234-1234-123456789abc",
            "directory": "22345678-1234-1234-1234-123456789abc",
        },
        {
            "provider": "gcp",
            "cloud_project": "forge-test",
            "account": "user@example.invalid",
        },
    ],
)
def test_provider_configuration_validation(profile):
    from app.cloud_read import validate_profile
    from app.infra_runner import InfraError

    validate_profile(profile)
    with pytest.raises(InfraError):
        validate_profile({**profile, "provider": "unknown"})
    keys = {"aws": "account", "azure": "subscription", "gcp": "cloud_project"}
    with pytest.raises(InfraError):
        validate_profile({**profile, keys[profile["provider"]]: None})


def test_actual_tracked_repository_secret_scan_without_value_exposure(
    setup, tmp_path, monkeypatch
):
    import subprocess

    root = tmp_path / "private-repo"
    root.mkdir(mode=0o700)
    subprocess.run(["git", "init", str(root)], check=True, capture_output=True)
    synthetic = "ghp_" + "x" * 36
    (root / "demo.txt").write_text("credential = " + synthetic + "\n")
    (root / "untracked.txt").write_text("ghp_" + "z" * 36)
    subprocess.run(["git", "-C", str(root), "add", "demo.txt"], check=True)
    profile = tmp_path / "repo-profiles"
    profile.write_text(
        json.dumps(
            [{"name": "demo", "tenant": "t1", "project": "p1", "root": str(root)}]
        )
    )
    profile.chmod(0o600)
    monkeypatch.setenv("FORGE_REPOSITORY_PROFILES", str(profile))
    url = "/operations/repository-scan/demo"
    assert request(setup, "POST", url).status_code == 403
    step(setup, "operator")
    response = request(setup, "POST", url)
    assert response.status_code == 200, response.text
    assert synthetic not in response.text and "demo.txt" not in response.text
    result = response.json()
    assert result["tracked_files"] == 1 and len(result["findings"]) == 1
    assert result["findings"][0]["rule"] == "github_token_shape"
    step(setup, "other")
    assert request(setup, "POST", url, "other").status_code == 404
