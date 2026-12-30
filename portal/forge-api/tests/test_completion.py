import hashlib
import io
import json
import subprocess
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import test_enterprise
from app import argo_read, network_inventory, release_sources
from fastapi import HTTPException
from test_enterprise import request, step

setup = test_enterprise.setup
from test_infra_batch02 import foundation_setup, infra  # noqa: F401


def profile(tmp_path, monkeypatch, env, **values):
    p = tmp_path / (env + ".json")
    p.write_text(
        json.dumps([{"tenant": "t1", "project": "p1", "name": "local", **values}])
    )
    p.chmod(0o600)
    monkeypatch.setenv(env, str(p))


def test_helm_actual_archive_inventory(setup, tmp_path, monkeypatch):
    archive = tmp_path / "demo-1.0.0.tgz"
    data = b"apiVersion: v2\nname: demo\nversion: 1.0.0\n"
    with tarfile.open(archive, "w:gz") as tf:
        entry = tarfile.TarInfo("demo/Chart.yaml")
        entry.size = len(data)
        tf.addfile(entry, io.BytesIO(data))
    archive.chmod(0o600)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    profile(
        tmp_path,
        monkeypatch,
        "FORGE_HELM_PROFILES",
        packages=[{"path": str(archive), "sha256": digest}],
    )
    url = "/operations/helm-repositories/local"
    response = request(setup, "GET", url)
    assert response.status_code == 200, response.text
    assert response.json()["charts"] == [
        {
            "name": "demo",
            "version": "1.0.0",
            "api_version": "v2",
            "sha256": digest,
            "bytes": archive.stat().st_size,
        }
    ]
    assert request(setup, "GET", url, "other").status_code == 404
    archive.write_bytes(b"tampered")
    assert request(setup, "GET", url).status_code == 409


def test_helm_archive_traversal_denied(tmp_path):
    p = tmp_path / "unsafe.tgz"
    with tarfile.open(p, "w:gz") as tf:
        entry = tarfile.TarInfo("../Chart.yaml")
        entry.size = 1
        tf.addfile(entry, io.BytesIO(b"x"))
    p.chmod(0o600)
    with pytest.raises(HTTPException) as e:
        release_sources.helm_inventory(
            {
                "name": "local",
                "packages": [
                    {
                        "path": str(p),
                        "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                    }
                ],
            }
        )
    assert e.value.status_code == 409


def test_git_review_actual_commits(setup, tmp_path, monkeypatch):
    repo = tmp_path / "repository"
    repo.mkdir(mode=0o700)

    def git(*args):
        return subprocess.check_output(
            ["git", "-C", str(repo), *args], text=True
        ).strip()

    git("init", "-q")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.com")
    (repo / "hello.txt").write_text("hello\n")
    git("add", ".")
    git("commit", "-qm", "base")
    base = git("rev-parse", "HEAD")
    (repo / "hello.txt").write_text("hello world\n")
    git("commit", "-qam", "head")
    head = git("rev-parse", "HEAD")
    profile(tmp_path, monkeypatch, "FORGE_REPOSITORY_PROFILES", root=str(repo))
    url = f"/operations/git-review/local?base={base}&head={head}"
    response = request(setup, "GET", url)
    assert response.status_code == 200, response.text
    assert response.json()["changed_paths"] == ["hello.txt"]
    assert (
        response.json()["patch_sha256"]
        == hashlib.sha256(
            subprocess.check_output(
                [
                    "git",
                    "-C",
                    str(repo),
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--no-renames",
                    "--binary",
                    base,
                    head,
                    "--",
                ]
            )
        ).hexdigest()
    )
    assert request(setup, "GET", url, "other").status_code == 404
    assert (
        request(
            setup, "GET", f"/operations/git-review/local?base={head}&head={base}"
        ).status_code
        == 409
    )


def test_actual_bounded_local_load(setup, tmp_path, monkeypatch):
    observed = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            observed.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        profile(
            tmp_path,
            monkeypatch,
            "FORGE_LOAD_PROFILES",
            port=server.server_port,
            zero_cost_verified=True,
        )
        url = "/operations/local-load/local?count=4"
        assert request(setup, "POST", url).status_code == 403
        step(setup, "operator")
        response = request(setup, "POST", url)
        assert response.status_code == 200, response.text
        assert len(observed) == 8 and set(observed) == {"/health"}
        assert [w["successes"] for w in response.json()["waves"]] == [4, 4]
        assert (
            request(setup, "POST", "/operations/local-load/local?count=99").status_code
            == 422
        )
        assert len(observed) == 8
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_argo_fixture_scope_and_status(tmp_path, monkeypatch):
    ca = tmp_path / "ca.pem"
    ca.write_text("fixture; transport mocked")
    p = {
        "name": "local",
        "host": "127.0.0.1",
        "port": 443,
        "ca_file": str(ca),
        "credential_env": "FORGE_ARGO_SECRET_FIXTURE",
        "argo_project": "dev",
        "applications": ["demo"],
        "git_sources": ["https://github.com/example/demo"],
        "zero_cost_verified": True,
    }
    monkeypatch.setenv("FORGE_ARGO_SECRET_FIXTURE", "fixture")
    doc = {
        "metadata": {"name": "demo"},
        "spec": {"project": "dev", "source": {"repoURL": p["git_sources"][0]}},
        "status": {
            "sync": {"status": "Synced", "revision": "a" * 40},
            "health": {"status": "Healthy"},
        },
    }

    def fetch(profile, path):
        assert path == "/api/v1/applications/demo?project=dev"
        return doc

    monkeypatch.setattr(argo_read, "fetch", fetch)
    assert argo_read.discover(p)["applications"][0]["sync"] == "Synced"
    doc["spec"]["project"] = "other"
    with pytest.raises(HTTPException):
        argo_read.discover(p)


def test_kube_network_fixture_namespace(monkeypatch):
    item = {
        "metadata": {"namespace": "demo", "name": "web"},
        "spec": {
            "rules": [
                {
                    "host": "example.test",
                    "http": {
                        "paths": [
                            {
                                "path": "/",
                                "backend": {
                                    "service": {"name": "web", "port": {"number": 80}}
                                },
                            }
                        ]
                    },
                }
            ]
        },
    }

    def fetch(profile, path):
        return {"metadata": {}, "items": [item] if "/ingresses?" in path else []}

    monkeypatch.setattr(network_inventory, "fetch", fetch)
    p = {"name": "local", "namespace": "demo"}
    result = network_inventory.discover(p)
    assert result["collections"]["ingresses"]["items"][0]["routes"][0]["port"] == 80
    item["metadata"]["namespace"] = "other"
    with pytest.raises(HTTPException):
        network_inventory.discover(p)


def test_actual_approved_secret_verifier_rotation(setup, tmp_path, monkeypatch):
    from test_enterprise import approve, budget, execute, propose, transition

    source = tmp_path / "private-secret"
    first = "fixture-credential-" + ("a" * 32)
    second = "fixture-credential-" + ("b" * 32)
    source.write_text(first)
    source.chmod(0o600)
    profile(tmp_path, monkeypatch, "FORGE_SECRET_PROFILES", path=str(source))
    budget(setup)
    step(setup, "admin")
    url = "/operations/secret-candidate/local"
    check = "/operations/secret-check/local"
    response = request(setup, "GET", url, "admin")
    assert response.status_code == 200, response.text
    assert first not in response.text
    plan = propose(setup, "secret.rotate", response.json())
    approve(setup, plan)
    assert execute(setup, plan)["result"]["version"] == 1
    assert request(setup, "POST", check, "admin", {"value": first}).json()["matches"]
    source.write_text(second)
    reviewed = request(setup, "GET", url, "admin").json()
    stale = propose(setup, "secret.rotate", reviewed)
    approve(setup, stale)
    source.write_text("fixture-credential-" + ("c" * 32))
    assert transition(setup, stale, "execute", "operator").status_code == 409
    source.write_text(second)
    plan = propose(setup, "secret.rotate", reviewed)
    approve(setup, plan)
    assert execute(setup, plan)["result"]["version"] == 2
    assert not request(setup, "POST", check, "admin", {"value": first}).json()[
        "matches"
    ]
    assert request(setup, "POST", check, "admin", {"value": second}).json()["matches"]
    with setup[1].db.transaction() as tx:
        tx.set_scope("t1", "p1")
        row = tx.one("SELECT * FROM managed_credentials WHERE name=?", ("local",))
        assert first not in str(row) and second not in str(row)
    step(setup, "other")
    assert request(setup, "GET", url, "other").status_code == 404


def test_capacity_cost_tradeoffs_from_scoped_observations(setup, tmp_path, monkeypatch):
    import time

    source = tmp_path / "capacity.jsonl"
    now = int(time.time())
    events = [
        {
            "kind": "metric",
            "service": "api",
            "at": now - 300 + i * 60,
            "metric": metric,
            "value": value,
        }
        for i in range(6)
        for metric, value in (("cpu_pct", 10), ("memory_pct", 20), ("requests", 0))
    ]
    source.write_text("\n".join(json.dumps(e) for e in events))
    source.chmod(0o600)
    profile(
        tmp_path,
        monkeypatch,
        "FORGE_EVIDENCE_PROFILES",
        path=str(source),
        services=["api"],
    )
    url = "/operations/capacity-options/local?service_name=api&monthly_cents=10000"
    response = request(setup, "GET", url)
    assert response.status_code == 200, response.text
    r = response.json()
    assert r["zero_request_review_candidate"] and not r["unused_proven"]
    assert r["options"][-1]["projected_monthly_cents"] == 7500
    assert request(setup, "GET", url, "other").status_code == 404
    events.append({**events[-1], "value": 1})
    source.write_text("\n".join(json.dumps(e) for e in events))
    assert not request(setup, "GET", url).json()["zero_request_review_candidate"]


def test_ingress_approved_worker_fixture(infra, tmp_path, monkeypatch):  # noqa: F811
    import copy

    from app import ingress_control
    from test_infra_batch02 import approve, lookup, run, submit

    ca = tmp_path / "ca.pem"
    ca.write_text("fixture; transport mocked")
    ownership = {"forge.tenant": "t1", "forge.project": "p1"}
    profile(
        tmp_path,
        monkeypatch,
        "FORGE_INGRESS_PROFILES",
        host="127.0.0.1",
        port=16443,
        ca_file=str(ca),
        credential_env="FORGE_KUBE_SECRET_FIXTURE",
        namespace="demo",
        ingress="web",
        hostname="web.test",
        backend="new",
        backend_port=80,
        zero_cost_verified=True,
        disposable_local_cluster=True,
    )
    old = {
        "metadata": {
            "name": "web",
            "namespace": "demo",
            "uid": "ingress-uid",
            "resourceVersion": "1",
            "labels": ownership,
        },
        "spec": {
            "rules": [
                {
                    "host": "web.test",
                    "http": {
                        "paths": [
                            {
                                "path": "/",
                                "pathType": "Prefix",
                                "backend": {
                                    "service": {"name": "old", "port": {"number": 80}}
                                },
                            }
                        ]
                    },
                }
            ]
        },
    }
    svc = {
        "metadata": {
            "name": "new",
            "namespace": "demo",
            "uid": "service-uid",
            "resourceVersion": "1",
            "labels": ownership,
        },
        "spec": {"type": "ClusterIP", "ports": [{"port": 80}]},
    }
    writes = []

    def fetch(p, path):
        return copy.deepcopy(old if "/ingresses/" in path else svc)

    def put(p, path, obj):
        assert obj["metadata"]["resourceVersion"] == old["metadata"]["resourceVersion"]
        writes.append(obj)
        old["spec"] = obj["spec"]
        old["metadata"]["resourceVersion"] = "2"
        return old

    monkeypatch.setattr(ingress_control, "fetch", fetch)
    monkeypatch.setattr(ingress_control, "put", put)
    source = run(infra, submit(infra, "ingress.review", {"profile": "local"}))
    job = submit(infra, "ingress.apply", {"source_id": source["id"]})
    assert job["status"] == "pending" and not writes
    approve(infra, job)
    result = run(infra, job)["result"]
    assert (
        len(writes) == 1
        and result["verified_config"]
        and not result["traffic_or_tls_verified"]
    )
    source = run(infra, submit(infra, "ingress.review", {"profile": "local"}))
    job = submit(infra, "ingress.apply", {"source_id": source["id"]})
    approve(infra, job)
    old["metadata"]["resourceVersion"] = "3"
    infra[1].run_once()
    assert lookup(infra, job)["status"] == "failed"
    assert len(writes) == 1


@pytest.mark.parametrize("mode", ["pitr", "failover"])
def test_disposable_pg_wal_drill(mode):
    import os
    import runpy
    from pathlib import Path

    if os.getenv("FORGE_RUN_WAL_TESTS") != "1":
        pytest.skip("Explicit disposable local PostgreSQL WAL drill required")
    module = runpy.run_path(
        str(Path(__file__).resolve().parents[3] / "scripts/pg_wal_drill.py")
    )
    result = module["drill"](os.environ["FORGE_DR_BINDIR"], mode)
    assert result["mode"] == mode
    assert result.get("later_row_excluded") or result.get("promoted_write_verified")
