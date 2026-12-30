import hashlib
import io
import zipfile

import pytest
import test_enterprise
from app import container_runtime, dev_leases, kube_read
from app.infra_runner import InfraError
from test_enterprise import approve, budget, execute, propose, request, step, transition
from test_final_operations import create

setup = test_enterprise.setup


def run(setup, action, params):
    plan = propose(setup, action, params)
    approve(setup, plan)
    return execute(setup, plan)["result"]


def workspace(setup, name="demo-app"):
    ref = create(setup, "template", {"template": "python-api", "revision": 1})
    return run(
        setup,
        "dev.lease",
        {
            "name": name,
            "template": ref["name"],
            "version": ref["version"],
            "digest": ref["digest"],
            "ttl_seconds": 60,
        },
    )


def test_actual_workspace_and_artifact_lifecycle(setup, monkeypatch):
    budget(setup)
    row = workspace(setup)
    url = f"/operations/dev-leases/{row['id']}/archive"
    response = request(setup, "GET", url)
    assert response.status_code == 200, response.text
    data = response.content
    assert hashlib.sha256(data).hexdigest() == row["digest"]
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        assert "demo-app/app.py" in z.namelist()
        assert b"FastAPI" in z.read("demo-app/app.py")
    for who in ("other", "project"):
        assert request(setup, "GET", url, who).status_code == 404
        assert request(setup, "GET", "/operations/dev-leases", who).json() == []
    params = {"id": row["id"], "name": "demo", "version": "v1", "digest": row["digest"]}
    artifact = run(setup, "artifact.publish", params)
    assert artifact["digest"] == row["digest"]
    duplicate = propose(setup, "artifact.publish", params)
    approve(setup, duplicate)
    assert transition(setup, duplicate, "execute", "operator").status_code == 409
    monkeypatch.setattr(dev_leases, "now", lambda: row["expires"] + 1)
    assert request(setup, "GET", url).status_code == 410
    assert (
        request(setup, "GET", "/operations/dev-leases").json()[0]["status"] == "expired"
    )
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        assert (
            tx.one("SELECT archive FROM dev_leases WHERE id=?", (row["id"],))["archive"]
            is None
        )
    artifact_url = "/operations/local-artifacts/demo/v1/archive"
    assert request(setup, "GET", artifact_url).content == data
    assert request(setup, "GET", artifact_url, "other").status_code == 404


def test_workspace_release_and_tampering(setup):
    budget(setup)
    row = workspace(setup)
    result = run(setup, "dev.release", {"id": row["id"]})
    assert result["status"] == "released"
    url = f"/operations/dev-leases/{row['id']}/archive"
    assert request(setup, "GET", url).status_code == 410
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        tx.execute("UPDATE dev_leases SET expires=expires+1 WHERE id=?", (row["id"],))
    assert request(setup, "GET", url).status_code == 409


def test_staging_requires_independent_admin(setup):
    budget(setup)
    r = request(
        setup,
        "POST",
        "/plans",
        body={
            "environment": "staging",
            "action": "network.check",
            "parameters": {"cidrs": ["10.0.0.0/24", "10.0.1.0/24"]},
        },
    )
    assert r.status_code == 201, r.text
    plan = r.json()
    step(setup, "approver")
    assert transition(setup, plan, "approve", "approver").status_code == 403
    step(setup, "admin")
    assert transition(setup, plan, "approve", "admin").status_code == 200
    assert execute(setup, plan)["status"] == "executed"


def fixture_container():
    cid = "a" * 64
    profile = {
        "name": "local",
        "tenant": "t1",
        "project": "p1",
        "socket": "/tmp/docker.sock",
        "containers": [cid],
    }
    raw = [
        {
            "Id": cid,
            "Image": "sha256:" + "b" * 64,
            "Config": {
                "User": "10001:10001",
                "Labels": {"forge.tenant": "t1", "forge.project": "p1"},
                "Env": ["PASSWORD=synthetic"],
            },
            "HostConfig": {
                "Privileged": False,
                "ReadonlyRootfs": True,
                "CapDrop": ["ALL"],
                "SecurityOpt": ["no-new-privileges"],
                "NetworkMode": "none",
                "PidMode": "",
                "IpcMode": "private",
                "Memory": 64 * 1024 * 1024,
                "NanoCpus": 500000000,
                "PidsLimit": 32,
                "RestartPolicy": {"Name": "no"},
            },
            "State": {"Running": False},
            "Mounts": [],
        }
    ]
    return cid, profile, raw


def test_container_fixture_security_and_scope():
    cid, p, raw = fixture_container()
    row = container_runtime.normalize(raw, p, cid)
    assert row["security"]["allowed"]
    assert "synthetic" not in str(row)
    raw[0]["HostConfig"]["Privileged"] = True
    assert not container_runtime.normalize(raw, p, cid)["security"]["allowed"]
    raw[0]["Config"]["Labels"]["forge.project"] = "other"
    with pytest.raises(InfraError, match="ownership"):
        container_runtime.normalize(raw, p, cid)


def test_container_fixture_stale_review_veto():
    cid, p, raw = fixture_container()
    reviewed = container_runtime.normalize(raw, p, cid)

    class FixtureRunner:
        def json(self, *args):
            return raw

        def command(self, *args):
            pytest.fail("Must not execute a stale or unsafe action")

    raw[0]["HostConfig"]["Privileged"] = True
    with pytest.raises(InfraError, match="changed"):
        container_runtime.change(FixtureRunner(), p, cid, reviewed, "start")
    reviewed = container_runtime.normalize(raw, p, cid)
    with pytest.raises(InfraError, match="denied"):
        container_runtime.change(FixtureRunner(), p, cid, reviewed, "start")


def test_kube_fixture_bounded_logs_and_metrics(monkeypatch):
    from fastapi import HTTPException

    p = {"name": "local", "namespace": "staging", "cluster_read": True}

    def fake(profile, path, **kwargs):
        if "metrics.k8s.io" in path:
            return {
                "items": [
                    {
                        "metadata": {"name": "node-1"},
                        "usage": {"cpu": "105m", "memory": "300Mi"},
                        "timestamp": "2026-01-01T01:01:00Z",
                        "window": "30s",
                    }
                ]
            }
        if "/log?" in path:
            assert "tailLines=2" in path and kwargs["text"]
            return "2026-01-01T01:01:00Z ERROR synthetic-secret\n"
        return {
            "metadata": {"namespace": "staging", "name": "pod-1"},
            "spec": {"containers": [{"name": "app"}]},
        }

    monkeypatch.setattr(kube_read, "fetch", fake)
    assert kube_read.node_metrics(p)["items"][0]["cpu_quantity"] == "105m"
    result = kube_read.workload_logs(p, "pod-1", "app", 2)
    assert result["lines"][0]["level"] == "error"
    assert "synthetic-secret" not in str(result)
    with pytest.raises(HTTPException):
        kube_read.workload_logs(p, "pod-1", "app", 201)
    with pytest.raises(HTTPException):
        kube_read.node_metrics({**p, "cluster_read": False})


def test_capacity_advice_from_scoped_file(setup, tmp_path, monkeypatch):
    import json
    import time

    now = int(time.time())
    rows = []
    for i in range(6):
        for metric, value in (("cpu_pct", 18), ("memory_pct", 25)):
            rows.append(
                {
                    "kind": "metric",
                    "service": "api",
                    "at": now - 300 + i * 60,
                    "metric": metric,
                    "value": value,
                }
            )
    source = tmp_path / "events.jsonl"
    source.write_text("\n".join(json.dumps(r) for r in rows))
    source.chmod(0o600)
    profiles = tmp_path / "profiles.json"
    profiles.write_text(
        json.dumps(
            [
                {
                    "tenant": "t1",
                    "project": "p1",
                    "name": "local",
                    "services": ["api"],
                    "path": str(source),
                }
            ]
        )
    )
    profiles.chmod(0o600)
    monkeypatch.setenv("FORGE_EVIDENCE_PROFILES", str(profiles))
    url = "/operations/capacity-advice/local"
    response = request(setup, "GET", url)
    assert response.status_code == 200, response.text
    result = response.json()["recommendations"][0]
    assert result["status"] == "review_underutilization"
    assert result["suggested_max_reduction_pct"] == 25
    assert result["unused"] == "not_established"
    assert request(setup, "GET", url, "other").status_code == 404
    rows.append({**rows[0], "value": 99})
    source.write_text("\n".join(json.dumps(r) for r in rows))
    assert request(setup, "GET", url).json()["recommendations"][0]["status"] == "retain"
    source.write_text(json.dumps(rows[0]))
    assert (
        request(setup, "GET", url).json()["recommendations"][0]["status"]
        == "insufficient_data"
    )


def test_actual_local_docker_lifecycle(tmp_path):
    import os
    import subprocess
    from pathlib import Path

    from app.infra_runner import Runner, executable

    if os.getenv("FORGE_RUN_DOCKER_TESTS") != "1":
        pytest.skip("Explicit disposable local Docker runtime required")
    socket = str(Path(os.environ["FORGE_DOCKER_TEST_SOCKET"]).resolve())
    image = os.environ["FORGE_DOCKER_TEST_IMAGE"]
    cli = [executable("docker"), "--host", "unix://" + socket]

    def docker(*args):
        return subprocess.check_output([*cli, *args], text=True, timeout=30).strip()

    # Resolve a pre-existing image; never pull from a registry.
    image_id = docker("image", "inspect", "--format", "{{.Id}}", image)
    cid = docker(
        "create",
        "--pull",
        "never",
        "--network",
        "none",
        "--read-only",
        "--user",
        "10001:10001",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--memory",
        "64m",
        "--cpus",
        "0.5",
        "--pids-limit",
        "32",
        "--ipc",
        "private",
        "--restart",
        "no",
        "--label",
        "forge.tenant=t1",
        "--label",
        "forge.project=p1",
        "--entrypoint",
        "/bin/sleep",
        image_id,
        "120",
    )
    profile = {
        "name": "local",
        "tenant": "t1",
        "project": "p1",
        "socket": socket,
        "containers": [cid],
    }
    lock = os.open(tmp_path / "runner.lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        runner = Runner(tmp_path, lambda: False, lock, timeout=60)
        row = container_runtime.read(runner, profile)["containers"][0]
        assert not row["running"] and row["security"]["allowed"]
        assert container_runtime.change(runner, profile, cid, row, "start")["after"][
            "running"
        ]
        running = container_runtime.read(runner, profile)["containers"][0]
        assert running["stats"] is not None
        optimized = container_runtime.optimize(
            runner, profile, cid, running, 400_000_000
        )
        assert optimized["verified"] and optimized["after"]["nano_cpus"] == 400_000_000
        assert optimized["after"]["stats"] is not None
        running = optimized["after"]
        assert not container_runtime.change(runner, profile, cid, running, "stop")[
            "after"
        ]["running"]
    finally:
        os.close(lock)
        docker("rm", "-f", cid)
