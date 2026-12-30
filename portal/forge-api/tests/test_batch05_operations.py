"""Batch 05: actual TLS measurements, governed mapping and real Terraform backup."""

import datetime
import ipaddress
import json
import os
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import test_enterprise
from app import backup_policy, predictive
from app.governance import now
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException
from test_enterprise import approve, budget, execute, propose, request, transition
from test_final_operations import create
from test_infra_batch02 import (
    RUNTIME,
    foundation_setup,  # noqa: F401
    infra,  # noqa: F401
    lookup,
    run,
    submit,
)
from test_infra_batch02 import approve as approve_job

setup = test_enterprise.setup


def test_control_mapping_scoped_immutable_reference(setup):
    budget(setup)
    row = create(setup, "backup-policy", {"interval_hours": 24, "retention_hours": 168})
    ref = {k: row[k] for k in ("kind", "name", "version", "digest")}
    mapping = {"framework": "internal", "requirement": "backup-01", "references": [ref]}
    create(setup, "control-mapping", mapping, "mapping")
    result = request(setup, "GET", "/operations/control-mappings").json()
    assert result["mappings"][0]["all_current"]
    create(
        setup, "backup-policy", {"interval_hours": 12, "retention_hours": 48}, base=1
    )
    result = request(setup, "GET", "/operations/control-mappings").json()
    assert result["mappings"][0]["references"][0]["superseded"]
    for who in ("other", "project"):
        assert (
            request(setup, "GET", "/operations/control-mappings", who).json()[
                "mappings"
            ]
            == []
        )
    plan = propose(
        setup,
        "operations.control-mapping",
        {
            "name": "wrong",
            "base_version": 0,
            "data": {**mapping, "references": [{**ref, "digest": "f" * 64}]},
        },
    )
    approve(setup, plan)
    assert transition(setup, plan, "execute", "operator").status_code == 409


@pytest.mark.parametrize(
    "data",
    [
        {"interval_hours": 0, "retention_hours": 24},
        {"interval_hours": 24, "retention_hours": 23},
        {"interval_hours": True, "retention_hours": 24},
        {"interval_hours": 24, "retention_hours": 9000},
        {"interval_hours": 24, "retention_hours": 168, "delete": True},
    ],
)
def test_backup_policy_bounds(data):
    with pytest.raises(HTTPException):
        backup_policy.validate(data)


def test_backup_schedule_requires_approval(infra):  # noqa: F811
    setup, _ = infra
    url = "/infra/backup-report/demo"
    assert request(setup, "GET", url).json()["backup_due"] is None
    plan = propose(
        setup,
        "operations.backup-policy",
        {
            "name": "demo",
            "base_version": 0,
            "data": {"interval_hours": 1, "retention_hours": 2},
        },
    )
    assert request(setup, "GET", url).json()["policy"] is None
    approve(setup, plan)
    execute(setup, plan)
    assert request(setup, "GET", url).json()["backup_due"] is True
    assert request(setup, "GET", url, "project").json()["policy"] is None
    assert request(setup, "GET", url, "viewer").status_code == 403


@RUNTIME
def test_real_backup_eligibility_tamper_and_retention(infra):  # noqa: F811
    setup, jobs = infra
    create(setup, "backup-policy", {"interval_hours": 1, "retention_hours": 2})
    plan = run(infra, submit(infra, "terraform.plan", {"resources": {"demo": "x"}}))
    apply = submit(infra, "terraform.apply", {"source_id": plan["id"]})
    approve_job(infra, apply)
    run(infra, apply)
    backup = run(infra, submit(infra, "terraform.backup", {}))
    url = "/infra/backup-report/demo"
    report = request(setup, "GET", url).json()
    assert report["backup_due"] is False
    assert (
        report["backups"][0]["integrity_verified"] and report["backups"][0]["eligible"]
    )
    with jobs.g.db.transaction() as tx:
        tx.set_scope("t1", "p1")
        source = jobs.scoped(tx, backup, backup["id"])
        result = jobs.result(source)
        expired = backup_policy.eligible(
            jobs, tx, source, result, at=source["created"] + 7201
        )
        assert expired["expired"] and not expired["eligible"]
    restore = submit(
        infra, "terraform.restore", {"source_id": backup["id"]}, workspace="recovery"
    )
    approve_job(infra, restore)
    artifact = jobs.root / "t1/p1/demo" / (backup["id"] + ".state")
    content = artifact.read_bytes()
    artifact.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
    report = request(setup, "GET", url).json()
    assert report["backup_due"] is True and not report["backups"][0]["eligible"]
    assert jobs.run_once() is None
    assert lookup(infra, restore)["status"] == "failed"
    artifact.write_bytes(content)
    restore2 = submit(
        infra, "terraform.restore", {"source_id": backup["id"]}, workspace="recovery-ok"
    )
    approve_job(infra, restore2)
    assert run(infra, restore2)["status"] == "succeeded"


@pytest.fixture
def tls_server(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    at = datetime.datetime.now(datetime.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "FORGE disposable")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(at - datetime.timedelta(minutes=1))
        .not_valid_after(at + datetime.timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    certificate = tmp_path / "cert.pem"
    private = tmp_path / "key.pem"
    certificate.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    private.chmod(0o600)
    state = {"delay": 0.0, "status": 200}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            time.sleep(state["delay"])
            self.send_response(state["status"])
            self.end_headers()

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate, private)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield (
            state,
            {
                "tenant": "t1",
                "project": "p1",
                "name": "demo",
                "host": "127.0.0.1",
                "port": server.server_port,
                "ca_file": str(certificate),
                "zero_cost_verified": True,
            },
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_real_predictive_tls_observations_and_walk_forward(
    setup, tls_server, tmp_path, monkeypatch
):
    state, profile = tls_server
    config = tmp_path / "profiles.json"
    config.write_text(json.dumps([profile]))
    config.chmod(0o600)
    monkeypatch.setenv("FORGE_TLS_PROFILES", str(config))
    path = "/operations/predictive/demo"
    assert request(setup, "GET", path).json()["status"] == "insufficient_data"
    ids = []
    for i in range(9):
        state["delay"] = 0.30 if i == 8 else 0
        result = request(setup, "GET", "/operations/tls/demo").json()
        assert result["verified"] and result["available"]
        ids.append(result["observation"])
    state["status"] = 503
    failure = request(setup, "GET", "/operations/tls/demo").json()
    report = request(setup, "GET", path).json()
    assert report["successful_samples"] == 9 and report["failed_samples"] == 1
    assert report["recent_failures"][0]["id"] == failure["observation"]
    assert report["anomalies"][-1]["observation"] == ids[-1]
    assert report["mae_ms"] > 0
    assert report["prediction"]["empirical_90pct_absolute_error_ms"] is None
    assert len(report["walk_forward"]) == 4
    for sample in report["walk_forward"]:
        assert all(
            ids.index(e) < ids.index(sample["observation"])
            for e in sample["training_ids"]
        )
    assert request(setup, "GET", path, "other").status_code == 404
    assert request(setup, "GET", path, None).status_code == 401
    config.write_text(json.dumps([{**profile, "port": profile["port"] + 1}]))
    assert request(setup, "GET", path).json()["successful_samples"] == 0
    if out := os.getenv("FORGE_BATCH05_PREDICTIVE_EVIDENCE"):
        from pathlib import Path

        Path(out).write_text(json.dumps(report, indent=2) + "\n")


@pytest.mark.parametrize("count", [0, 1, 4, 5, 8, 16, 40])
def test_predictive_insufficient_and_past_only(count):
    rows = [
        {
            "name": f"p{i}",
            "payload": {
                "profile": "demo",
                "observed_at": i + 1,
                "available": True,
                "latency_ms": 12.0,
            },
        }
        for i in range(count)
    ]
    result = predictive.analyze(rows, "demo")
    assert bool(result["prediction"]) == (count >= 5)
    assert len(result["walk_forward"]) == max(0, count - 5)
    if count > 5:
        assert result["mae_ms"] == 0


def test_invalid_signed_latency_is_not_used():
    with pytest.raises(HTTPException):
        predictive.analyze(
            [
                {
                    "name": "p",
                    "payload": {
                        "profile": "demo",
                        "observed_at": now(),
                        "available": True,
                        "latency_ms": float("nan"),
                    },
                }
            ],
            "demo",
        )


@RUNTIME
def test_real_remediation_risk_gate_and_convergence(infra):  # noqa: F811
    from test_enterprise import step
    from test_infra_batch02 import switch

    setup, _ = infra
    source = run(infra, submit(infra, "terraform.plan", {"resources": {"demo": "old"}}))
    url = "/infra/remediation/" + source["id"]
    preview = request(setup, "GET", url).json()
    assert preview["risk"] == "standard"
    assert request(setup, "GET", url, "project").status_code == 404
    assert request(setup, "GET", url, "viewer").status_code == 403
    job = submit(infra, "terraform.remediate", {"source_id": source["id"]})
    assert job["review"]["remediation"] == preview
    step(setup, "operator")
    assert switch(infra, job, "approve", "operator").status_code == 403
    assert switch(infra, job, "queue", "operator").status_code == 409
    approve_job(infra, job)
    result = run(infra, job)["result"]
    assert result["verification"]["converged"]
    assert result["remediation"]["risk"] == "standard"
    assert "terraform_data.demo" in result["resource_addresses"]
    unchanged = run(
        infra, submit(infra, "terraform.plan", {"resources": {"demo": "old"}})
    )
    assert (
        request(setup, "GET", "/infra/remediation/" + unchanged["id"]).status_code
        == 409
    )
    deletion = run(infra, submit(infra, "terraform.plan", {"resources": {}}))
    job = submit(infra, "terraform.remediate", {"source_id": deletion["id"]})
    assert job["review"]["remediation"]["risk"] == "high"
    step(setup, "approver")
    assert switch(infra, job, "approve", "approver").status_code == 403
    step(setup, "admin")
    assert switch(infra, job, "approve", "admin").status_code == 200
    step(setup, "operator")
    assert switch(infra, job, "queue", "operator").status_code == 200
    result = run(infra, job)["result"]
    assert result["verification"]["converged"]
    assert result["resource_addresses"] == []
    if out := os.getenv("FORGE_BATCH05_REMEDIATION_EVIDENCE"):
        from pathlib import Path

        Path(out).write_text(json.dumps(result, indent=2) + "\n")


def test_remediation_allowlist_and_stale_policy(infra, monkeypatch):  # noqa: F811
    from app import infra_local

    setup, jobs = infra
    monkeypatch.setattr(
        infra_local,
        "tf_plan",
        lambda *args: {
            "changes": [{"address": "terraform_data.demo", "actions": ["create"]}],
            "plan_digest": "a" * 64,
            "has_changes": True,
        },
    )
    source = run(infra, submit(infra, "terraform.plan", {"resources": {"demo": "x"}}))
    invalid = request(
        setup,
        "POST",
        "/infra/jobs",
        body={
            "workspace": "demo",
            "action": "terraform.remediate",
            "parameters": {"source_id": source["id"], "command": "echo bypass"},
        },
    )
    assert invalid.status_code == 422
    job = submit(infra, "terraform.remediate", {"source_id": source["id"]})
    approve_job(infra, job)
    create(
        setup,
        "terraform-policy",
        {"max_changes": 0, "max_deletes": 0, "allow_update": False},
    )
    assert jobs.run_once() is None
    assert lookup(infra, job)["status"] == "failed"


def test_actual_tls_finding_recovery_history(setup, tls_server, tmp_path, monkeypatch):
    budget(setup)
    state, profile = tls_server
    config = tmp_path / "profiles.json"
    config.write_text(json.dumps([profile]))
    config.chmod(0o600)
    monkeypatch.setenv("FORGE_TLS_PROFILES", str(config))
    state["status"] = 503
    failed = request(setup, "GET", "/operations/tls/demo").json()["observation"]
    finding = {
        "owner": "platform",
        "control": "tls-availability",
        "severity": "high",
        "state": "open",
        "evidence": [failed],
    }
    create(setup, "finding", finding)
    url = "/operations/finding/demo/history"
    assert request(setup, "GET", url).json()["verification"] == "not_verified"
    create(
        setup,
        "finding",
        {**finding, "state": "fixed", "evidence": ["arbitrary"]},
        base=1,
    )
    assert request(setup, "GET", url).json()["verification"] == "not_verified"
    state["status"] = 200
    recovered = request(setup, "GET", "/operations/tls/demo").json()["observation"]
    create(
        setup, "finding", {**finding, "state": "fixed", "evidence": [recovered]}, base=2
    )
    report = request(setup, "GET", url).json()
    assert report["verification"] == "tls_availability_recovered"
    assert report["verified_pair"]["failure"] == failed
    assert report["verified_pair"]["recovery"] == recovered
    assert request(setup, "GET", url, "other").status_code == 404
