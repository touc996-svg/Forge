import os

import pytest
import test_enterprise
from app.operations import cost_report, dora, reliability, validate
from fastapi import HTTPException
from test_enterprise import (
    approve,
    budget,
    execute,
    propose,
    request,
    transition,
)

setup = test_enterprise.setup

COST = {
    "environment": "development",
    "owner": "platform",
    "provider": "local",
    "period": "2026-01",
    "cents": 100,
    "source_digest": "a" * 64,
}


def create(setup, kind, data, name="demo", base=0):
    plan = propose(
        setup, "operations." + kind, {"name": name, "base_version": base, "data": data}
    )
    approve(setup, plan)
    return execute(setup, plan)["result"]


def test_approved_cost_persistence_and_isolation(setup):
    budget(setup)
    row = create(setup, "cost", COST)
    assert row["version"] == 1
    assert request(setup, "GET", "/operations/cost-report").json()["total_cents"] == 100
    for who in ("project", "other"):
        assert request(setup, "GET", "/operations/records/cost", who).json() == []
        assert (
            request(setup, "GET", "/operations/cost-report", who).json()["total_cents"]
            == 0
        )
    assert request(setup, "GET", "/operations/records/cost", None).status_code == 401


def test_duplicate_billing_source_rejected(setup):
    budget(setup)
    create(setup, "cost", COST)
    plan = propose(
        setup, "operations.cost", {"name": "another", "base_version": 0, "data": COST}
    )
    approve(setup, plan)
    assert transition(setup, plan, "execute", "operator").status_code == 409


def test_revision_stale_and_history(setup):
    budget(setup)
    finding = {
        "owner": "team",
        "control": "AC-2",
        "severity": "high",
        "state": "open",
        "evidence": [],
    }
    create(setup, "finding", finding)
    create(
        setup, "finding", {**finding, "state": "fixed", "evidence": ["test-1"]}, base=1
    )
    result = request(setup, "GET", "/operations/records/finding?history=true").json()
    assert [x["version"] for x in result] == [2, 1]
    plan = propose(
        setup,
        "operations.finding",
        {"name": "demo", "base_version": 1, "data": finding},
    )
    approve(setup, plan)
    assert transition(setup, plan, "execute", "operator").status_code == 409


def test_database_rls_denies_unscoped_and_other_scope(setup):
    budget(setup)
    create(setup, "cost", COST)
    db = setup[1].db
    if not db.pg:
        assert not os.getenv("FORGE_TEST_POSTGRES_URL")
        return
    import psycopg

    with db.transaction() as tx:
        assert tx.all("SELECT * FROM operations_records") == []
        tx.set_scope("t2", "p1")
        assert tx.all("SELECT * FROM operations_records") == []
        assert (
            tx.execute("UPDATE operations_records SET payload='tampered'").rowcount == 0
        )
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            tx.execute(
                "INSERT INTO operations_records SELECT 't1','p1','cost','x',1,'{}','x','x','x',1"
            )
        tx.conn.rollback()
    with db.transaction() as tx:
        tx.set_scope("t1", "p1")
        assert len(tx.all("SELECT * FROM operations_records")) == 1


def test_tampered_record_is_rejected(setup):
    budget(setup)
    create(setup, "cost", COST)
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute("UPDATE operations_records SET payload='{}'")
    assert request(setup, "GET", "/operations/records/cost").status_code == 409


@pytest.mark.parametrize(
    "field,value",
    [
        ("environment", "prod"),
        ("environment", None),
        ("owner", "../team"),
        ("owner", []),
        ("provider", "unknown"),
        ("provider", {}),
        ("period", "2026-13"),
        ("period", "2026-00"),
        ("period", "26-01"),
        ("period", None),
        ("cents", -1),
        ("cents", True),
        ("cents", 1.5),
        ("cents", 10**12 + 1),
        ("source_digest", "x" * 64),
        ("source_digest", "A" * 64),
        ("source_digest", None),
    ],
)
def test_cost_rejects_invalid_fields(field, value):
    with pytest.raises(HTTPException) as e:
        validate(
            "cost", {"name": "demo", "base_version": 0, "data": {**COST, field: value}}
        )
    assert e.value.status_code == 422


@pytest.mark.parametrize(
    "total,failed,target,minimum,expected",
    [
        (0, 0, 999000, 10, "insufficient_data"),
        (9, 0, 999000, 10, "insufficient_data"),
        (10, 0, 999000, 10, "healthy"),
        (10, 1, 999000, 10, "breached"),
        (1000, 1, 999000, 1, "healthy"),
        (1000, 2, 999000, 1, "breached"),
        (100, 10, 900000, 1, "healthy"),
        (100, 11, 900000, 1, "breached"),
    ],
)
def test_slo_math(total, failed, target, minimum, expected):
    value = reliability(total, failed, target, minimum)
    assert value["status"] == expected
    assert value["release_allowed"] == (expected == "healthy")


def test_cost_allocation_and_anomaly():
    rows = [
        {
            "payload": {
                **COST,
                "period": f"2026-0{i}",
                "cents": v,
                "source_digest": str(i) * 64,
            }
        }
        for i, v in enumerate([100, 100, 100, 500], 1)
    ]
    result = cost_report(rows)
    assert result["total_cents"] == 800
    assert result["anomalies"] == [
        {"period": "2026-04", "cents": 500, "baseline_cents": 100}
    ]
    assert result["allocation"][0]["cents"] == 800


def test_dora_complete_observations():
    result = dora(
        [
            {"deployed": 10, "committed": 5, "status": "success", "rework": False},
            {
                "deployed": 20,
                "committed": 10,
                "status": "failed",
                "recovered": 30,
                "rework": True,
            },
        ],
        0,
        86400,
    )
    assert result["deployments_per_day"] == 2
    assert result["median_lead_seconds"] == 7.5
    assert result["median_failed_recovery_seconds"] == 10
    assert result["change_failure_rate"] == 0.5
    assert result["deployment_rework_rate"] == 0.5


def test_dora_missing_is_not_zero():
    result = dora([], 0, 86400)
    assert result["deployments"] == 0
    assert all(
        result[k] is None
        for k in (
            "median_lead_seconds",
            "median_failed_recovery_seconds",
            "change_failure_rate",
            "deployment_rework_rate",
        )
    )


@pytest.mark.parametrize(
    "kind,data",
    [
        (
            "slo",
            {
                "service": "x",
                "target_ppm": 1000000,
                "window_seconds": 3600,
                "minimum_requests": 1,
            },
        ),
        (
            "slo",
            {
                "service": "x",
                "target_ppm": 999999,
                "window_seconds": 1,
                "minimum_requests": 1,
            },
        ),
        (
            "incident",
            {
                "service": "x",
                "severity": "critical",
                "state": "resolved",
                "evidence": [],
            },
        ),
        (
            "finding",
            {
                "owner": "team",
                "control": "AC-2",
                "severity": "high",
                "state": "fixed",
                "evidence": [],
            },
        ),
        (
            "environment",
            {
                "service": "x",
                "environment": "development",
                "image_digest": "test:latest",
                "replicas": 1,
            },
        ),
        (
            "environment",
            {
                "service": "x",
                "environment": "development",
                "image_digest": "test@sha256:" + "a" * 64,
                "replicas": 0,
            },
        ),
        (
            "service",
            {
                "owner": "team",
                "dependencies": ["demo"],
                "documentation": "https://github.com/x/y",
                "lifecycle": "active",
            },
        ),
        (
            "service",
            {
                "owner": "team",
                "dependencies": [],
                "documentation": "https://user:pw@github.com/x/y",
                "lifecycle": "active",
            },
        ),
        ("runbook", {"steps": [{"action": "shell", "parameters": {}}]}),
        ("runbook", {"steps": []}),
    ],
)
def test_operational_validation(kind, data):
    with pytest.raises(HTTPException):
        validate(kind, {"name": "demo", "base_version": 0, "data": data})


def test_approved_runbook_executes_checks_and_stops_on_failure(setup):
    budget(setup)
    data = {
        "steps": [
            {
                "action": "network.check",
                "parameters": {"cidrs": ["10.0.0.0/24", "10.0.1.0/24"]},
            },
            {
                "action": "network.check",
                "parameters": {"cidrs": ["10.0.0.0/24", "10.0.0.0/25"]},
            },
            {
                "action": "network.check",
                "parameters": {"cidrs": ["10.0.0.0/24", "10.0.2.0/24"]},
            },
        ]
    }
    row = create(setup, "runbook", data)
    plan = propose(
        setup,
        "operations.runbook.execute",
        {"name": "demo", "version": 1, "digest": row["digest"]},
    )
    approve(setup, plan)
    result = execute(setup, plan)["result"]
    assert result["status"] == "blocked"
    assert len(result["steps"]) == 2
    assert result["steps"][0]["result"]["valid"]
    assert not result["steps"][1]["result"]["valid"]


def test_runbook_digest_mismatch_fails(setup):
    budget(setup)
    create(
        setup,
        "runbook",
        {
            "steps": [
                {
                    "action": "network.check",
                    "parameters": {"cidrs": ["10.0.0.0/24", "10.0.1.0/24"]},
                }
            ]
        },
    )
    plan = propose(
        setup,
        "operations.runbook.execute",
        {"name": "demo", "version": 1, "digest": "a" * 64},
    )
    approve(setup, plan)
    assert transition(setup, plan, "execute", "operator").status_code == 409


def test_golden_path_requires_approved_template_and_scoped_service(setup, tmp_path):
    import importlib.util
    import io
    import zipfile

    from fastapi.testclient import TestClient

    budget(setup)
    request_path = "/operations/scaffold/python/1/demo-service"
    assert request(setup, "GET", request_path).status_code == 404
    service = propose(
        setup,
        "catalog.register",
        {
            "name": "demo-service",
            "owner": "platform",
            "repository": "https://github.com/example/demo",
            "lifecycle": "experimental",
        },
    )
    approve(setup, service)
    execute(setup, service)
    create(setup, "template", {"template": "python-api", "revision": 1}, name="python")
    response = request(setup, "GET", request_path)
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert request(setup, "GET", request_path, "viewer").status_code == 403
    assert request(setup, "GET", request_path, "other").status_code == 404
    with zipfile.ZipFile(io.BytesIO(response.content)) as z:
        assert "demo-service/.github/workflows/ci.yml" in z.namelist()
        assert (
            "ignore-unfixed: false"
            in z.read("demo-service/.github/workflows/ci.yml").decode()
        )
        assert "USER 10001:10001" in z.read("demo-service/Dockerfile").decode()
        source = tmp_path / "generated_app.py"
        source.write_bytes(z.read("demo-service/app.py"))
        spec = importlib.util.spec_from_file_location("generated_app", source)
        generated = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(generated)
        assert TestClient(generated.app).get("/health").json() == {"status": "healthy"}


@pytest.mark.parametrize(
    "value",
    [
        "../escape",
        "/absolute",
        "name/child",
        'name.."',
        "name\\child",
        "name with spaces",
        "",
        "x" * 64,
    ],
)
def test_scaffold_rejects_unsafe_name(value):
    from app.scaffold import python_api

    with pytest.raises(HTTPException):
        python_api(value)


def register_demo(setup):
    plan = propose(
        setup,
        "catalog.register",
        {
            "name": "demo",
            "owner": "team",
            "repository": "https://github.com/example/demo",
            "lifecycle": "active",
        },
    )
    approve(setup, plan)
    execute(setup, plan)


def test_scoped_dora_report_all_five_imported_metrics(setup):
    budget(setup)
    register_demo(setup)
    data = {
        "service": "demo",
        "environment": "staging",
        "deployed": 100,
        "committed": 90,
        "status": "success",
        "recovered": None,
        "rework": False,
        "source_digest": "a" * 64,
    }
    create(setup, "deployment", data, name="one")
    create(
        setup,
        "deployment",
        {
            **data,
            "deployed": 110,
            "committed": 90,
            "status": "failed",
            "recovered": 130,
            "rework": True,
            "source_digest": "b" * 64,
        },
        name="two",
    )
    result = request(setup, "GET", "/operations/dora-report?start=0&end=86400").json()
    assert result["deployments_per_day"] == 2
    assert result["median_lead_seconds"] == 15
    assert result["median_failed_recovery_seconds"] == 20
    assert result["change_failure_rate"] == 0.5
    assert result["deployment_rework_rate"] == 0.5
    assert "imported" in result["source"]
    assert (
        request(
            setup, "GET", "/operations/dora-report?start=0&end=86400", "other"
        ).json()["deployments"]
        == 0
    )


def test_slo_and_incident_use_server_observation_records(setup, monkeypatch):
    import time

    from app import network_security

    budget(setup)
    register_demo(setup)
    create(
        setup,
        "slo",
        {
            "service": "demo",
            "target_ppm": 999000,
            "window_seconds": 3600,
            "minimum_requests": 1,
        },
    )
    create(
        setup,
        "incident",
        {"service": "demo", "severity": "high", "state": "open", "evidence": []},
        name="incident",
    )
    assert (
        request(setup, "GET", "/operations/slo-report/demo").json()["status"]
        == "insufficient_data"
    )
    monkeypatch.setattr(
        network_security,
        "profiles",
        lambda tenant, project: (
            {"demo": {"name": "demo"}} if tenant == "t1" and project == "p1" else {}
        ),
    )
    monkeypatch.setattr(
        network_security,
        "probe",
        lambda profile: {
            "profile": profile["name"],
            "verified": False,
            "available": False,
            "reason": "certificate_verification_failed",
            "observed_at": time.time(),
        },
    )
    result = request(setup, "GET", "/operations/tls/demo")
    assert result.status_code == 200
    obs = result.json()["observation"]
    report = request(setup, "GET", "/operations/slo-report/demo").json()
    assert report["status"] == "breached" and report["source_ids"] == [obs]
    context = request(setup, "GET", "/operations/incident/incident/context").json()
    assert context["hypotheses"][0]["supporting_observations"] == [obs]
    assert (
        request(setup, "GET", "/operations/records/observation", "other").json() == []
    )
    assert (
        request(
            setup,
            "POST",
            "/plans",
            body={
                "environment": "development",
                "action": "operations.observation",
                "parameters": {"name": "fake", "base_version": 0, "data": {}},
            },
        ).status_code
        == 422
    )


def test_compliance_export_scoped_signature_and_tamper(setup):
    import hashlib
    import hmac

    from app.governance import canon

    budget(setup)
    create(setup, "cost", COST)
    response = request(setup, "GET", "/operations/compliance-evidence").json()
    expected = hmac.new(
        setup[1].key, canon(response["payload"]).encode(), hashlib.sha256
    ).hexdigest()
    assert hmac.compare_digest(response["signature"], expected)
    assert response["payload"]["records"][0]["name"] == "demo"
    assert (
        request(setup, "GET", "/operations/compliance-evidence", "other").json()[
            "payload"
        ]["records"]
        == []
    )
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute(
            "UPDATE audit SET payload='{}' WHERE tenant='t1' AND project='p1' AND seq=1"
        )
    assert request(setup, "GET", "/operations/compliance-evidence").status_code == 409


def test_service_metadata_requires_registered_dependencies(setup):
    budget(setup)
    register_demo(setup)
    data = {
        "owner": "platform",
        "dependencies": ["missing"],
        "documentation": "https://github.com/example/demo",
        "lifecycle": "active",
    }
    plan = propose(
        setup, "operations.service", {"name": "demo", "base_version": 0, "data": data}
    )
    approve(setup, plan)
    assert transition(setup, plan, "execute", "operator").status_code == 422
    other = propose(
        setup,
        "catalog.register",
        {
            "name": "dependency",
            "owner": "team",
            "repository": "https://github.com/example/dependency",
            "lifecycle": "active",
        },
    )
    approve(setup, other)
    execute(setup, other)
    row = create(setup, "service", {**data, "dependencies": ["dependency"]})
    assert row["payload"]["dependencies"] == ["dependency"]
    updated = create(
        setup,
        "service",
        {**data, "dependencies": ["dependency"], "lifecycle": "retired"},
        base=1,
    )
    assert updated["version"] == 2
    assert request(setup, "GET", "/operations/records/service", "other").json() == []
