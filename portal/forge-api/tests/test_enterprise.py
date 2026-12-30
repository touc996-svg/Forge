import json
import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from app.enterprise import get_service
from app.governance import Governance, canon, plan_digest
from app.main import app
from app.registry import validate_registry
from app.store import DB
from fastapi.testclient import TestClient

PASSWORD = "synthetic-long-password"
KEY = "12" * 32


@pytest.fixture
def setup(tmp_path):
    url = os.getenv("FORGE_TEST_POSTGRES_URL")
    schema = None
    if url:
        import psycopg
        from psycopg import sql
        from psycopg.conninfo import conninfo_to_dict, make_conninfo

        info = conninfo_to_dict(url)
        assert info.get("dbname") == "forge_test", (
            "Use a disposable forge_test database"
        )
        assert info.get("host") in ("127.0.0.1", "localhost", "::1"), (
            "Only disposable local PostgreSQL is supported"
        )
        schema = "test_" + uuid.uuid4().hex
        with psycopg.connect(url, autocommit=True) as connection:
            connection.execute(
                sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema))
            )
        # DB accepts a PostgreSQL URL, preserve original URI and append an encoded option.
        from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

        parts = urlsplit(url)
        query = dict(parse_qsl(parts.query))
        query["options"] = "-csearch_path=" + schema
        db_url = urlunsplit(parts._replace(query=urlencode(query)))
        assert make_conninfo(db_url)
    else:
        db_url = "sqlite:///" + str(tmp_path / "forge.db")
    service = Governance(DB(db_url), KEY)
    actors = {}
    for name, role, tenant, project in [
        ("admin", "admin", "t1", "p1"),
        ("operator", "operator", "t1", "p1"),
        ("approver", "approver", "t1", "p1"),
        ("viewer", "viewer", "t1", "p1"),
        ("other", "admin", "t2", "p1"),
        ("project", "admin", "t1", "p2"),
    ]:
        actors[name] = service.create_identity(tenant, project, name, role, PASSWORD)
    app.dependency_overrides[get_service] = lambda: service
    with TestClient(app) as client:
        yield client, service, actors
    app.dependency_overrides.clear()
    if schema:
        with psycopg.connect(url, autocommit=True) as connection:
            connection.execute(
                sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema))
            )


def request(setup, method, path, who="operator", body=None):
    client, _, actors = setup
    headers = {"Authorization": "Bearer " + actors[who][1]} if who else {}
    return client.request(
        method, "/api/v1/enterprise" + path, headers=headers, json=body
    )


def step(setup, who):
    assert (
        request(setup, "POST", "/step-up", who, {"password": PASSWORD}).status_code
        == 200
    )


def budget(setup):
    step(setup, "admin")
    assert (
        request(setup, "PUT", "/budget", "admin", {"limit_cents": 0}).status_code == 200
    )


def propose(setup, action="network.check", parameters=None, who="operator"):
    if parameters is None:
        parameters = {"cidrs": ["10.0.0.0/24", "10.0.0.0/25"]}
    r = request(
        setup,
        "POST",
        "/plans",
        who,
        {"environment": "development", "action": action, "parameters": parameters},
    )
    assert r.status_code == 201, r.text
    return r.json()


def transition(setup, plan, verb, who):
    return request(
        setup, "POST", f"/plans/{plan['id']}/{verb}", who, {"digest": plan["digest"]}
    )


def approve(setup, plan):
    step(setup, "approver")
    assert transition(setup, plan, "approve", "approver").status_code == 200


def execute(setup, plan):
    step(setup, "operator")
    r = transition(setup, plan, "execute", "operator")
    assert r.status_code == 200, r.text
    return r.json()


def test_no_auth(setup):
    assert request(setup, "GET", "/me", None).status_code == 401


def test_invalid_token(setup):
    assert (
        setup[0]
        .get("/api/v1/enterprise/me", headers={"Authorization": "Bearer " + "A" * 43})
        .status_code
        == 401
    )


def test_viewer_denied(setup):
    budget(setup)
    r = request(
        setup,
        "POST",
        "/plans",
        "viewer",
        {
            "environment": "development",
            "action": "network.check",
            "parameters": {"cidrs": ["10.0.0.0/24", "10.0.1.0/24"]},
        },
    )
    assert r.status_code == 403
    step(setup, "viewer")
    assert (
        request(setup, "PUT", "/budget", "viewer", {"limit_cents": 0}).status_code
        == 403
    )


def test_budget_authorization(setup):
    assert request(setup, "GET", "/budget").json()["limit_cents"] is None
    assert (
        request(setup, "PUT", "/budget", "admin", {"limit_cents": 0}).status_code == 403
    )
    budget(setup)
    assert request(setup, "GET", "/budget").json() == {
        "limit_cents": 0,
        "committed_cents": 0,
    }


def test_unknown_action_and_budget(setup):
    body = {
        "environment": "development",
        "action": "network.check",
        "parameters": {"cidrs": ["10.0.0.0/24", "10.0.1.0/24"]},
    }
    assert request(setup, "POST", "/plans", body=body).status_code == 409
    budget(setup)
    body["action"] = "aws.provision"
    assert request(setup, "POST", "/plans", body=body).status_code == 422
    body["action"] = "network.check"
    body["environment"] = "production"
    assert request(setup, "POST", "/plans", body=body).status_code == 403


def test_scope_isolation(setup):
    budget(setup)
    p = propose(setup)
    for who in ("other", "project"):
        step(setup, who)
        assert request(setup, "GET", "/plans", who).json() == []
        assert request(setup, "GET", "/catalog", who).json() == []
        assert request(setup, "GET", "/budget", who).json()["limit_cents"] is None
        assert transition(setup, p, "approve", who).status_code == 404


def test_self_approval_denied(setup):
    budget(setup)
    p = propose(setup, who="admin")
    assert transition(setup, p, "approve", "admin").status_code == 409


def test_network_overlap(setup):
    budget(setup)
    p = propose(setup)
    approve(setup, p)
    result = execute(setup, p)["result"]
    assert result == {"overlaps": [["10.0.0.0/24", "10.0.0.0/25"]], "valid": False}


def test_network_non_overlap_ipv6(setup):
    budget(setup)
    p = propose(
        setup, parameters={"cidrs": ["2001:db8::/64", "2001:db8:1::/64", "10.0.0.0/24"]}
    )
    approve(setup, p)
    assert execute(setup, p)["result"] == {"overlaps": [], "valid": True}


def test_invalid_network(setup):
    budget(setup)
    for cidrs in [
        ["10.0.0.1/24", "10.0.0.0/24"],
        ["; whoami", "10.0.0.0/24"],
        ["10.0.0.0/24"],
    ]:
        r = request(
            setup,
            "POST",
            "/plans",
            body={
                "environment": "development",
                "action": "network.check",
                "parameters": {"cidrs": cidrs},
            },
        )
        assert r.status_code == 422


def test_catalog_end_to_end(setup):
    budget(setup)
    p = propose(
        setup,
        "catalog.register",
        {
            "name": "payments",
            "owner": "team-a",
            "repository": "https://github.com/example/payments",
            "lifecycle": "active",
        },
    )
    approve(setup, p)
    result = execute(setup, p)["result"]
    records = request(setup, "GET", "/catalog", "viewer").json()
    assert len(records) == 1 and records[0]["id"] == result["id"]
    assert records[0]["owner"] == "team-a" and records[0]["repository"].endswith(
        "/payments"
    )
    assert request(setup, "GET", "/catalog", "other").json() == []


def test_catalog_url_rejects_credentials(setup):
    budget(setup)
    r = request(
        setup,
        "POST",
        "/plans",
        body={
            "environment": "development",
            "action": "catalog.register",
            "parameters": {
                "name": "a",
                "owner": "b",
                "repository": "https://user:secret@github.com/a/b",
                "lifecycle": "active",
            },
        },
    )
    assert r.status_code == 422


def test_artifact_digest_redaction(setup):
    budget(setup)
    p = propose(setup, "artifact.digest", {"content": "secret synthetic artifact"})
    import hashlib

    expected = hashlib.sha256(b"secret synthetic artifact").hexdigest()
    assert p["review"]["sha256"] == expected
    assert "secret synthetic artifact" not in json.dumps(p)
    approve(setup, p)
    assert execute(setup, p)["result"]["sha256"] == expected
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        assert (
            "secret synthetic artifact"
            not in tx.one("SELECT parameters FROM plans WHERE id=?", (p["id"],))[
                "parameters"
            ]
        )
    assert "secret synthetic artifact" not in request(setup, "GET", "/audit").text


def test_policy_failure(setup):
    budget(setup)
    p = propose(
        setup,
        "policy.workload",
        {
            "run_as_non_root": False,
            "read_only_root": False,
            "allow_privilege_escalation": True,
            "drop_all": False,
            "image": "app:latest",
        },
    )
    approve(setup, p)
    result = execute(setup, p)["result"]
    assert not result["allowed"] and len(result["violations"]) == 5


def test_policy_success(setup):
    budget(setup)
    p = propose(
        setup,
        "policy.workload",
        {
            "run_as_non_root": True,
            "read_only_root": True,
            "allow_privilege_escalation": False,
            "drop_all": True,
            "image": "app@sha256:" + "a" * 64,
        },
    )
    approve(setup, p)
    assert execute(setup, p)["result"]["allowed"] is True


def test_step_up_lockout(setup):
    for _ in range(5):
        assert (
            request(
                setup, "POST", "/step-up", "admin", {"password": "wrong-long-password"}
            ).status_code
            == 401
        )
    assert (
        request(setup, "POST", "/step-up", "admin", {"password": PASSWORD}).status_code
        == 429
    )


def test_step_up_expiry(setup):
    step(setup, "admin")
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute(
            "UPDATE sessions SET stepped=1 WHERE identity_id=?",
            (setup[2]["admin"][0]["id"],),
        )
    assert (
        request(setup, "PUT", "/budget", "admin", {"limit_cents": 10}).status_code
        == 403
    )


def test_plan_before_approval(setup):
    budget(setup)
    p = propose(setup)
    step(setup, "operator")
    assert transition(setup, p, "execute", "operator").status_code == 409


def test_wrong_digest(setup):
    budget(setup)
    p = propose(setup)
    step(setup, "approver")
    assert (
        transition(setup, {**p, "digest": "0" * 64}, "approve", "approver").status_code
        == 409
    )


def test_tampered_plan(setup):
    budget(setup)
    p = propose(setup)
    approve(setup, p)
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute(
            "UPDATE plans SET parameters=? WHERE id=?",
            (canon({"cidrs": ["10.0.0.0/24", "10.0.1.0/24"]}), p["id"]),
        )
    step(setup, "operator")
    assert transition(setup, p, "execute", "operator").status_code == 409


def test_rehashed_tampering(setup):
    budget(setup)
    p = propose(setup)
    approve(setup, p)
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        row = tx.one("SELECT * FROM plans WHERE id=?", (p["id"],))
        row["parameters"] = canon({"cidrs": ["10.0.0.0/24", "10.0.1.0/24"]})
        digest = plan_digest(row)
        tx.execute(
            "UPDATE plans SET parameters=?,digest=? WHERE id=?",
            (row["parameters"], digest, p["id"]),
        )
    step(setup, "operator")
    assert (
        transition(setup, {**p, "digest": digest}, "execute", "operator").status_code
        == 409
    )


def test_replay_and_cancel(setup):
    budget(setup)
    p = propose(setup)
    approve(setup, p)
    execute(setup, p)
    assert transition(setup, p, "execute", "operator").status_code == 409
    other = propose(setup)
    assert (
        transition(setup, other, "cancel", "operator").json()["status"] == "cancelled"
    )
    assert transition(setup, other, "approve", "approver").status_code == 409


def test_approval_expiration(setup):
    budget(setup)
    p = propose(setup)
    approve(setup, p)
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute("UPDATE plans SET approval_expires=1 WHERE id=?", (p["id"],))
    step(setup, "operator")
    assert transition(setup, p, "execute", "operator").status_code == 409


def test_revoke_invalidates_approval(setup):
    budget(setup)
    p = propose(setup)
    approve(setup, p)
    identity = setup[2]["approver"][0]["id"]
    assert (
        request(setup, "POST", f"/identities/{identity}/revoke", "admin").status_code
        == 200
    )
    assert request(setup, "GET", "/me", "approver").status_code == 401
    step(setup, "operator")
    assert transition(setup, p, "execute", "operator").status_code == 409


def test_audit_tampering(setup):
    budget(setup)
    p = propose(setup)
    approve(setup, p)
    assert request(setup, "GET", "/audit").json()["valid"] is True
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute(
            "UPDATE audit SET payload='{}' WHERE tenant='t1' AND project='p1' AND event='plan.proposed'"
        )
    assert request(setup, "GET", "/audit").json()["valid"] is False


def test_restart_durability(setup):
    budget(setup)
    p = propose(setup)
    approve(setup, p)
    reopened = Governance(DB(setup[1].db.url), KEY)
    app.dependency_overrides[get_service] = lambda: reopened
    assert execute(setup, p)["status"] == "executed"


def test_concurrent_execute_single_effect(setup):
    budget(setup)
    p = propose(
        setup,
        "catalog.register",
        {
            "name": "race",
            "owner": "ops",
            "repository": "https://github.com/example/race",
            "lifecycle": "active",
        },
    )
    approve(setup, p)
    step(setup, "operator")
    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(
            pool.map(
                lambda _: transition(setup, p, "execute", "operator").status_code,
                range(2),
            )
        )
    assert sorted(statuses) == [200, 409]
    assert len(request(setup, "GET", "/catalog").json()) == 1


def test_registry_exact(setup):
    data = request(setup, "GET", "/registry").json()
    assert len(validate_registry(data, Path(__file__).resolve().parents[3])) == 250
    data["domains"][0]["features"][0]["capabilities"][1]["id"] = "FORGE-0001"
    with pytest.raises(AssertionError):
        validate_registry(data)


def test_frontend_csp_and_assets(setup):
    response = setup[0].get("/")
    assert (
        response.status_code == 200
        and "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    )
    assert setup[0].get("/workspace-assets/workspace.js").status_code == 200
    assert "localStorage" not in setup[0].get("/workspace-assets/workspace.js").text


def test_oversized_body(setup):
    r = setup[0].post("/api/v1/enterprise/plans", content=b"x" * 400001)
    assert r.status_code == 413


def test_validation_no_secret_echo(setup):
    r = request(
        setup,
        "POST",
        "/step-up",
        body={"password": "sensitive-" * 30, "unexpected": "secret"},
    )
    assert r.status_code == 422 and "sensitive" not in r.text and "secret" not in r.text


def test_no_configuration_fail_closed(monkeypatch):
    monkeypatch.delenv("FORGE_DATABASE_URL", raising=False)
    monkeypatch.delenv("FORGE_AUDIT_KEY", raising=False)
    with TestClient(app) as client:
        assert (
            client.get(
                "/api/v1/enterprise/me", headers={"Authorization": "Bearer " + "A" * 43}
            ).status_code
            == 503
        )
        assert client.get("/health").status_code == 200


def test_offline_session_rotation(setup):
    _, service, actors = setup
    identity, token = service.renew_identity(
        "t1", "p1", "operator", "operator", PASSWORD
    )
    assert identity["id"] == actors["operator"][0]["id"]
    assert request(setup, "GET", "/me", "operator").status_code == 401
    actors["operator"] = (identity, token)
    assert request(setup, "GET", "/me", "operator").status_code == 200


def test_browser_disconnect_revokes_only_active_session(setup):
    client, service, actors = setup
    budget(setup)
    plan = propose(setup)
    approve(setup, plan)
    step(setup, "operator")
    assert request(setup, "POST", "/session/connect", None).status_code == 401
    assert request(setup, "POST", "/session/disconnect").status_code == 403
    issued = actors["operator"][1]
    result = request(setup, "POST", "/session/connect")
    assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
    browser = result.json()["token"]
    assert browser != issued
    headers = {"Authorization": "Bearer " + browser}

    def use(method, path, body=None):
        return client.request(
            method, "/api/v1/enterprise" + path, headers=headers, json=body
        )

    assert use("GET", "/me").json()["role"] == "operator"
    assert use("POST", "/session/connect").status_code == 403
    assert (
        use(
            "POST", f"/plans/{plan['id']}/execute", {"digest": plan["digest"]}
        ).status_code
        == 403
    )
    assert use("POST", "/step-up", {"password": PASSWORD}).status_code == 200
    assert use("POST", "/session/disconnect").json() == {"revoked": True}
    assert use("GET", "/me").status_code == 401
    assert (
        use(
            "POST", f"/plans/{plan['id']}/execute", {"digest": plan["digest"]}
        ).status_code
        == 401
    )
    assert service.me(issued)["role"] == "operator"
    assert request(setup, "POST", "/session/connect").json()["token"] != browser
    assert "session.browser_disconnected" in str(request(setup, "GET", "/audit").json())
    assert browser not in str(request(setup, "GET", "/audit").json())


def test_browser_role_and_parent_rotation(setup):
    client, service, _actors = setup
    budget(setup)
    plan = propose(setup)
    token = request(setup, "POST", "/session/connect", "approver").json()["token"]
    headers = {"Authorization": "Bearer " + token}
    assert (
        client.post(
            "/api/v1/enterprise/step-up", headers=headers, json={"password": PASSWORD}
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/enterprise/plans",
            headers=headers,
            json={
                "environment": "development",
                "action": "network.check",
                "parameters": {"cidrs": ["10.0.0.0/24"]},
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/enterprise/plans/{plan['id']}/approve",
            headers=headers,
            json={"digest": plan["digest"]},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/enterprise/plans/{plan['id']}/execute",
            headers=headers,
            json={"digest": plan["digest"]},
        ).status_code
        == 403
    )
    _, renewed = service.renew_identity("t1", "p1", "approver", "approver", PASSWORD)
    assert client.get("/api/v1/enterprise/me", headers=headers).status_code == 401
    assert service.me(renewed)["role"] == "approver"
    assert request(setup, "GET", "/me", "approver").status_code == 401
