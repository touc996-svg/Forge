import os

import pytest
import test_enterprise
from app import cloud_read
from app.infra_jobs import Jobs
from app.infra_runner import InfraError
from test_enterprise import budget, request, step

foundation_setup = test_enterprise.setup

RUNTIME = pytest.mark.skipif(
    os.getenv("FORGE_RUN_INFRA_TESTS") != "1",
    reason="Explicit disposable infrastructure runtimes required",
)


@pytest.fixture
def infra(foundation_setup, monkeypatch, tmp_path):
    setup = foundation_setup
    root = tmp_path / "infra"
    monkeypatch.setenv("FORGE_INFRA_ROOT", str(root))
    budget(setup)
    return setup, Jobs(setup[1], root)


def submit(infra, action, params, workspace="demo", who="operator"):
    r = request(
        infra[0],
        "POST",
        "/infra/jobs",
        who,
        {"workspace": workspace, "action": action, "parameters": params},
    )
    assert r.status_code == 201, r.text
    return r.json()


def switch(infra, job, verb, who):
    return request(
        infra[0],
        "POST",
        f"/infra/jobs/{job['id']}/{verb}",
        who,
        {"digest": job["digest"]},
    )


def lookup(infra, job):
    return next(
        x
        for x in request(infra[0], "GET", "/infra/jobs").json()
        if x["id"] == job["id"]
    )


def run(infra, job, timeout=120):
    assert infra[1].run_once(timeout=timeout) == job["id"]
    result = lookup(infra, job)
    assert result["status"] == "succeeded", result.get("error")
    return result


def approve(infra, job):
    step(infra[0], "approver")
    assert switch(infra, job, "approve", "approver").status_code == 200
    step(infra[0], "operator")
    assert switch(infra, job, "queue", "operator").status_code == 200


def test_jobs_role_and_scope(infra):
    j = submit(infra, "terraform.plan", {"resources": {"demo": "value"}})
    assert request(infra[0], "GET", "/infra/jobs", "other").json() == []
    assert request(infra[0], "GET", "/infra/jobs", "project").json() == []
    step(infra[0], "other")
    assert switch(infra, j, "cancel", "other").status_code == 404
    assert (
        request(
            infra[0],
            "POST",
            "/infra/jobs",
            "viewer",
            {
                "workspace": "demo",
                "action": "terraform.plan",
                "parameters": {"resources": {}},
            },
        ).status_code
        == 403
    )


def test_job_path_and_command_validation(infra):
    for workspace, action, params in [
        ("../escape", "terraform.plan", {"resources": {}}),
        ("demo", "terraform.apply", {"source_id": "bad"}),
        ("demo", "terraform.plan", {"resources": {"x": "a"}, "command": "sh"}),
        ("demo", "terraform.plan", {"resources": {"invalid-name": "a"}}),
        ("demo", "aws.create", {}),
    ]:
        assert (
            request(
                infra[0],
                "POST",
                "/infra/jobs",
                body={"workspace": workspace, "action": action, "parameters": params},
            ).status_code
            == 422
        )


def test_cloud_disabled_without_verified_profile(infra):
    assert request(infra[0], "GET", "/infra/profiles").json() == []
    assert (
        request(
            infra[0],
            "POST",
            "/infra/jobs",
            body={
                "workspace": "cloud",
                "action": "cloud.discover",
                "parameters": {"profile": "aws"},
            },
        ).status_code
        == 403
    )


def test_job_budget_required(infra):
    with infra[0][1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute("DELETE FROM budgets WHERE tenant=? AND project=?", ("t1", "p1"))
    assert (
        request(
            infra[0],
            "POST",
            "/infra/jobs",
            body={
                "workspace": "demo",
                "action": "terraform.plan",
                "parameters": {"resources": {}},
            },
        ).status_code
        == 409
    )


def test_queued_job_survives_service_restart(infra):
    j = submit(infra, "terraform.plan", {"resources": {}})
    reopened = Jobs(infra[0][1], infra[1].root)
    claimed = reopened.claim("worker")
    assert claimed["id"] == j["id"] and claimed["status"] == "running"


def test_abandoned_job_not_replayed(infra):
    j = submit(infra, "terraform.plan", {"resources": {}})
    infra[1].claim("worker")
    with infra[0][1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute("UPDATE infra_jobs SET heartbeat=1 WHERE id=?", (j["id"],))
    assert infra[1].recover() == 1
    assert lookup(infra, j)["status"] == "interrupted"
    assert infra[1].claim("other") is None


def test_cancel_queued_job(infra):
    j = submit(infra, "terraform.plan", {"resources": {}})
    step(infra[0], "operator")
    assert switch(infra, j, "cancel", "operator").json()["status"] == "cancelled"
    assert infra[1].claim("worker") is None


def test_cancel_running_job(infra):
    j = submit(infra, "terraform.plan", {"resources": {}})
    row = infra[1].claim("worker")
    step(infra[0], "operator")
    assert switch(infra, j, "cancel", "operator").json()["cancel_requested"] == 1
    assert infra[1].poll(row)


def test_database_job_tampering_rejected(infra):
    j = submit(infra, "terraform.plan", {"resources": {}})
    with infra[0][1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute(
            "UPDATE infra_jobs SET parameters=? WHERE id=?",
            ('{"resources":{"other":"bad"}}', j["id"]),
        )
    assert infra[1].claim("worker") is None
    with infra[0][1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        assert (
            tx.one("SELECT status FROM infra_jobs WHERE id=?", (j["id"],))["status"]
            == "failed"
        )


def test_cloud_snapshot_diff():
    a = {"provider": "aws", "kind": "ec2", "id": "i-one", "status": "running"}
    b = {**a, "status": "stopped"}
    c = {"provider": "azure", "kind": "vm", "id": "vm-one"}
    assert cloud_read.compare([a], [b, c]) == {
        "added": [c],
        "removed": [],
        "changed": [{"before": a, "after": b}],
    }


def test_runner_timeout_actual_subprocess(tmp_path):
    import sys

    from app.infra_runner import Runner

    lock = os.open(tmp_path / "lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        # The runner is exercised with a trusted test runtime path, not an API action.
        os.environ["FORGE_PYTHON_BIN"] = sys.executable
        runner = Runner(tmp_path, lambda: False, lock, timeout=0.25)
        with pytest.raises(InfraError, match="deadline"):
            runner.command("python", ["-c", "import time;time.sleep(20)"])
    finally:
        os.environ.pop("FORGE_PYTHON_BIN", None)
        os.close(lock)


@RUNTIME
def test_real_terraform_plan_apply_backup_restore(infra):
    plan = run(
        infra,
        submit(
            infra,
            "terraform.plan",
            {"resources": {"demo": "value", "literal": '${file("/etc/passwd")}'}},
        ),
    )
    assert plan["result"]["has_changes"]
    assert {c["address"] for c in plan["result"]["changes"]} == {
        "terraform_data.demo",
        "terraform_data.literal",
    }
    apply = submit(infra, "terraform.apply", {"source_id": plan["id"]})
    assert switch(infra, apply, "queue", "operator").status_code == 403
    approve(infra, apply)
    result = run(infra, apply)
    assert "terraform_data.demo" in result["result"]["resource_addresses"]
    state = infra[1].root / "t1" / "p1" / "demo" / "terraform.tfstate"
    from app.infra_vault import MAGIC, unseal

    assert state.read_bytes().startswith(MAGIC)
    raw = unseal(
        infra[0][1].key,
        {"tenant": "t1", "project": "p1", "workspace": "demo"},
        state.name,
        state.read_bytes(),
    )
    assert b"root:x:" not in raw
    assert b"terraform_data" not in state.read_bytes()
    backup = run(infra, submit(infra, "terraform.backup", {}))
    sealed = state.parent / (backup["id"] + ".state")
    assert sealed.read_bytes().startswith(b"FORGE1")
    assert b"terraform_data" not in sealed.read_bytes()
    assert sealed.stat().st_mode & 0o077 == 0
    restore = submit(
        infra, "terraform.restore", {"source_id": backup["id"]}, workspace="recovery"
    )
    approve(infra, restore)
    restored = run(infra, restore)
    assert restored["result"]["lineage"] == backup["result"]["lineage"]
    assert (infra[1].root / "t1" / "p1" / "recovery" / "terraform.tfstate").exists()


@RUNTIME
def test_real_terraform_tampered_plan_blocked(infra):
    plan = run(
        infra, submit(infra, "terraform.plan", {"resources": {"demo": "before"}})
    )
    job = submit(infra, "terraform.apply", {"source_id": plan["id"]})
    approve(infra, job)
    path = infra[1].root / "t1" / "p1" / "demo" / (plan["id"] + ".tfplan")
    path.write_bytes(path.read_bytes() + b"tampered")
    infra[1].run_once()
    result = lookup(infra, job)
    assert result["status"] == "failed" and "changed" in result["error"]
    assert not (path.parent / "terraform.tfstate").exists()


@RUNTIME
def test_real_terraform_state_change_and_stale_plan(infra):
    first = run(
        infra, submit(infra, "terraform.plan", {"resources": {"demo": "first"}})
    )
    second = run(
        infra, submit(infra, "terraform.plan", {"resources": {"demo": "second"}})
    )
    job = submit(infra, "terraform.apply", {"source_id": first["id"]})
    approve(infra, job)
    infra[1].run_once()
    assert lookup(infra, job)["status"] == "failed"
    good = submit(infra, "terraform.apply", {"source_id": second["id"]})
    approve(infra, good)
    run(infra, good)
    drift = run(
        infra, submit(infra, "terraform.plan", {"resources": {"demo": "third"}})
    )
    assert drift["result"]["changes"][0]["actions"] == ["update"]


@RUNTIME
def test_real_ansible_check_apply_idempotence(infra):
    text = "configuration with literal {{ lookup('pipe','id') }}"
    plan = run(
        infra, submit(infra, "ansible.check", {"content": text}, workspace="ansible")
    )
    assert plan["result"]["changes"] == 1
    target = infra[1].root / "t1" / "p1" / "ansible" / "managed.txt"
    assert not target.exists()
    job = submit(infra, "ansible.apply", {"source_id": plan["id"]}, workspace="ansible")
    approve(infra, job)
    result = run(infra, job)
    assert result["result"]["verified"] and target.read_text() == text
    repeat = run(
        infra, submit(infra, "ansible.check", {"content": text}, workspace="ansible")
    )
    assert repeat["result"]["changes"] == 0


@RUNTIME
def test_real_ansible_tamper_blocked(infra):
    plan = run(
        infra,
        submit(
            infra, "ansible.check", {"content": "configuration"}, workspace="ansible"
        ),
    )
    job = submit(infra, "ansible.apply", {"source_id": plan["id"]}, workspace="ansible")
    approve(infra, job)
    path = infra[1].root / "t1" / "p1" / "ansible" / (plan["id"] + ".play.json")
    path.write_text("[]")
    infra[1].run_once()
    assert lookup(infra, job)["status"] == "failed"


@RUNTIME
def test_independent_approval_revoked_before_worker(infra):
    plan = run(infra, submit(infra, "terraform.plan", {"resources": {}}))
    job = submit(infra, "terraform.apply", {"source_id": plan["id"]})
    approve(infra, job)
    assert (
        request(
            infra[0],
            "POST",
            "/identities/" + infra[0][2]["approver"][0]["id"] + "/revoke",
            "admin",
        ).status_code
        == 200
    )
    assert infra[1].run_once() is None
    assert lookup(infra, job)["status"] == "failed"


def test_module_registry_immutable_version_and_diff(infra):
    step(infra[0], "admin")
    data = {"name": "local", "version": "1.0.0", "variables": ["one"]}
    assert request(infra[0], "POST", "/infra/modules", "admin", data).status_code == 201
    assert request(infra[0], "POST", "/infra/modules", "admin", data).status_code == 409
    assert (
        request(
            infra[0],
            "POST",
            "/infra/modules",
            "admin",
            {**data, "version": "2.0.0", "variables": ["two"]},
        ).status_code
        == 201
    )
    assert request(
        infra[0], "GET", "/infra/modules/local/compare?old=1.0.0&new=2.0.0"
    ).json() == {"added": ["two"], "removed": ["one"], "unchanged": []}
    assert request(infra[0], "GET", "/infra/modules", "other").json() == []


def test_module_exact_dependency_and_interface(infra):
    step(infra[0], "admin")
    assert (
        request(
            infra[0],
            "POST",
            "/infra/modules",
            "admin",
            {"name": "local", "version": "1.0.0", "variables": ["one"]},
        ).status_code
        == 201
    )
    for version, inputs in [
        ("^1.0.0", {"one": "value"}),
        ("1.0.0", {"wrong": "value"}),
    ]:
        assert (
            request(
                infra[0],
                "POST",
                "/infra/jobs",
                body={
                    "workspace": "demo",
                    "action": "terraform.plan",
                    "parameters": {
                        "name": "local",
                        "version": version,
                        "inputs": inputs,
                    },
                },
            ).status_code
            == 422
        )


@RUNTIME
def test_real_terraform_pinned_local_module(infra):
    step(infra[0], "admin")
    assert (
        request(
            infra[0],
            "POST",
            "/infra/modules",
            "admin",
            {"name": "local", "version": "1.0.0", "variables": ["one"]},
        ).status_code
        == 201
    )
    plan = run(
        infra,
        submit(
            infra,
            "terraform.plan",
            {"name": "local", "version": "1.0.0", "inputs": {"one": "value"}},
        ),
    )
    assert (
        plan["result"]["changes"][0]["address"] == "module.approved.terraform_data.one"
    )
    apply = submit(infra, "terraform.apply", {"source_id": plan["id"]})
    approve(infra, apply)
    run(infra, apply)
    state = infra[1].root / "t1" / "p1" / "demo" / "terraform.tfstate"
    from app.infra_vault import unseal

    assert b"module.approved" in unseal(
        infra[0][1].key,
        {"tenant": "t1", "project": "p1", "workspace": "demo"},
        state.name,
        state.read_bytes(),
    )


def test_module_source_injection_forbidden(infra):
    step(infra[0], "admin")
    response = request(
        infra[0],
        "POST",
        "/infra/modules",
        "admin",
        {"name": "local", "version": "1.0.0", "variables": ["source"]},
    )
    assert response.status_code == 422


@RUNTIME
def test_real_terraform_decommission_requires_approval(infra):
    plan = run(infra, submit(infra, "terraform.plan", {"resources": {"demo": "value"}}))
    job = submit(infra, "terraform.apply", {"source_id": plan["id"]})
    approve(infra, job)
    run(infra, job)
    removal = run(infra, submit(infra, "terraform.plan", {"resources": {}}))
    assert removal["result"]["changes"][0]["actions"] == ["delete"]
    destroy = submit(infra, "terraform.apply", {"source_id": removal["id"]})
    assert destroy["status"] == "pending"
    approve(infra, destroy)
    assert run(infra, destroy)["result"]["resource_addresses"] == []


def test_migration_ledger_idempotent_and_checked(infra):
    db = infra[0][1].db
    db.migrate()
    with db.transaction() as tx:
        assert [
            r["version"]
            for r in tx.all(
                "SELECT version FROM forge_schema_migrations ORDER BY version"
            )
        ] == (
            [
                "001.sql",
                "002.sql",
                "003.pg.sql",
                "003.sql",
                "004.pg.sql",
                "004.sql",
                "005.pg.sql",
                "005.sql",
                "006.pg.sql",
                "006.sql",
                "007.pg.sql",
                "008.sql",
            ]
            if db.pg
            else [
                "001.sql",
                "002.sql",
                "003.sql",
                "004.sql",
                "005.sql",
                "006.sql",
                "008.sql",
            ]
        )
        tx.execute(
            "UPDATE forge_schema_migrations SET checksum='changed' WHERE version='002.sql'"
        )
    with pytest.raises(RuntimeError, match="checksum"):
        db.migrate()


def test_cloud_profile_scope_and_cost_attestation(infra, monkeypatch, tmp_path):
    import json

    path = tmp_path / "profiles.json"
    profile = {
        "tenant": "t1",
        "project": "p1",
        "name": "read",
        "provider": "aws",
        "account": "123456789012",
        "region": "us-east-1",
        "cli_profile": "test",
        "read_cost_verified_zero": True,
    }
    path.write_text(
        json.dumps(
            [
                profile,
                {**profile, "name": "unknown-cost", "read_cost_verified_zero": False},
            ]
        )
    )
    path.chmod(0o600)
    monkeypatch.setenv("FORGE_CLOUD_PROFILES", str(path))
    assert request(infra[0], "GET", "/infra/profiles").json() == [
        {"name": "read", "provider": "aws"}
    ]
    assert request(infra[0], "GET", "/infra/profiles", "other").json() == []
    j = submit(infra, "cloud.discover", {"profile": "read"})
    path.write_text(json.dumps([{**profile, "region": "us-west-2"}]))
    infra[1].run_once()
    assert lookup(infra, j)["status"] == "failed"
    assert request(infra[0], "GET", "/infra/inventory").json() == []


def test_worker_workspace_lock(infra):
    import fcntl

    j = submit(infra, "terraform.plan", {"resources": {"demo": "value"}})
    path = infra[1].workspace(j)
    fd = os.open(path / ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        infra[1].run_once()
        assert lookup(infra, j)["error"] == "Workspace locked by another execution"
    finally:
        os.close(fd)


def test_real_subprocess_cancellation(tmp_path, monkeypatch):
    import sys
    import time

    from app.infra_runner import Cancelled, Runner

    monkeypatch.setenv("FORGE_PYTHON_BIN", sys.executable)
    fd = os.open(tmp_path / "lock", os.O_CREAT | os.O_RDWR, 0o600)
    started = time.monotonic()
    try:
        runner = Runner(
            tmp_path, lambda: time.monotonic() - started > 0.25, fd, timeout=10
        )
        with pytest.raises(Cancelled):
            runner.command("python", ["-c", "import time;time.sleep(20)"])
        assert time.monotonic() - started < 5
    finally:
        os.close(fd)


def test_frontend_infrastructure_controls(infra):
    page = infra[0][0].get("/")
    assert page.status_code == 200
    for control in [
        "infra-submit",
        "infra-step",
        "infra-jobs",
        "infra-search",
        "module-form",
        "module-diff",
    ]:
        assert f'id="{control}"' in page.text
    script = infra[0][0].get("/workspace-assets/workspace.js").text
    assert (
        "/infra/jobs" in script
        and "/infra/modules" in script
        and "/infra/inventory" in script
    )
